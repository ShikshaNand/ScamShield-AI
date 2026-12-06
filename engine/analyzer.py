"""Hybrid scam analysis orchestrator combining ML, forensics, messaging, guidance, and optional LLM."""

from __future__ import annotations

from bisect import bisect_right
from collections import OrderedDict
import copy
from datetime import datetime, timezone
import threading
import time
from typing import Any

from engine.corpus import CATEGORY_LABELS
from engine.forensics import (
    analyze_email_headers,
    analyze_social_engineering,
    analyze_urls,
)
from engine.guidance import build_explainable_guidance
from engine.llm_enricher import enrich_with_llm, is_llm_env_configured
from engine.messaging_forensics import analyze_messaging_channel
from engine.ml_classifier import get_classifier

FINDING_SEVERITY_RANK = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
}

SPAN_SEVERITY_RANK = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
}

EXPLICIT_CHANNELS = {
    "sms",
    "whatsapp",
    "message",
    "url",
    "email",
    "offer",
    "social",
}

_ANALYSIS_CACHE_MAXSIZE = 128
_ANALYSIS_CACHE: OrderedDict[tuple[str, str, str, str, str, str], dict[str, Any]] = (
    OrderedDict()
)
_ANALYSIS_CACHE_LOCK = threading.Lock()


def clear_analysis_cache() -> None:
    """Clear the bounded offline analysis cache (primarily for tests)."""
    with _ANALYSIS_CACHE_LOCK:
        _ANALYSIS_CACHE.clear()


def _clone_json(obj: Any) -> Any:
    """Fast recursive copy for JSON-like dicts/lists with deepcopy fallback."""
    if isinstance(obj, dict):
        return {k: _clone_json(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_clone_json(item) for item in obj]
    if isinstance(obj, (str, int, float, bool)) or obj is None:
        return obj
    return copy.deepcopy(obj)


def _str_field(payload: dict[str, Any], key: str) -> str:
    val = payload.get(key)
    return val if isinstance(val, str) else ""


def _is_offline_cacheable(llm_config: dict[str, Any] | None) -> bool:
    if llm_config is None:
        return not is_llm_env_configured()
    provider = str(llm_config.get("provider") or "auto").strip().lower()
    if provider == "none":
        return True
    if provider == "auto":
        has_explicit = bool(
            str(llm_config.get("api_key") or "").strip()
            or str(llm_config.get("base_url") or "").strip()
        )
        return not is_llm_env_configured() and not has_explicit
    return False


def _resolve_analyzed_content(
    raw_content: str, raw_url: str, raw_subject: str
) -> str:
    if raw_content.strip():
        return raw_content
    if raw_url.strip():
        return raw_url.strip()
    if raw_subject.strip():
        return raw_subject.strip()
    return ""


def _build_ml_text(
    analyzed_content: str,
    raw_subject: str,
    raw_url: str,
    raw_sender: str,
    raw_reply_to: str,
) -> str:
    parts = [analyzed_content] if analyzed_content.strip() else []
    lowered_body = analyzed_content.lower()

    if raw_subject.strip() and raw_subject.strip().lower() not in lowered_body:
        parts.insert(0, raw_subject.strip())
    if raw_url.strip() and raw_url.strip().lower() not in lowered_body:
        parts.append(raw_url.strip())
    if raw_sender.strip() and raw_sender.strip().lower() not in lowered_body:
        parts.append(f"From: {raw_sender.strip()}")
    if raw_reply_to.strip() and raw_reply_to.strip().lower() not in lowered_body:
        parts.append(f"Reply-To: {raw_reply_to.strip()}")

    return "\n".join(parts).strip()


def _merge_findings(
    url_report: dict[str, Any],
    email_report: dict[str, Any],
    social_report: dict[str, Any],
    messaging_report: dict[str, Any] | None = None,
    extra_findings: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    raw_findings: list[dict[str, Any]] = []
    sources = [url_report, email_report, social_report]
    if messaging_report:
        sources.append(messaging_report)

    for source in sources:
        items = source.get("findings")
        if isinstance(items, list):
            raw_findings.extend(item for item in items if isinstance(item, dict))
    if extra_findings:
        raw_findings.extend(extra_findings)

    by_id: dict[str, dict[str, Any]] = {}
    title_to_key: dict[str, str] = {}

    for item in raw_findings:
        fid = str(item.get("id") or "").strip()
        title = str(item.get("title") or "").strip()
        severity = str(item.get("severity") or "low").lower()
        if severity not in FINDING_SEVERITY_RANK:
            severity = "low"

        norm_item = {
            "id": fid or f"finding_{len(by_id) + 1}",
            "category": str(item.get("category") or "general"),
            "severity": severity,
            "title": title or "Forensic Indicator",
            "explanation": str(item.get("explanation") or ""),
            "evidence": str(item.get("evidence") or ""),
        }

        dedup_key = norm_item["id"]
        norm_title = norm_item["title"].lower()

        existing_key = None
        if dedup_key in by_id:
            existing_key = dedup_key
        elif norm_title in title_to_key:
            existing_key = title_to_key[norm_title]

        if existing_key is not None:
            existing_rank = FINDING_SEVERITY_RANK[by_id[existing_key]["severity"]]
            new_rank = FINDING_SEVERITY_RANK[norm_item["severity"]]
            if new_rank < existing_rank:
                by_id[existing_key] = norm_item
        else:
            by_id[dedup_key] = norm_item
            title_to_key[norm_title] = dedup_key

    merged = list(by_id.values())
    merged.sort(
        key=lambda f: (
            FINDING_SEVERITY_RANK.get(f["severity"], 99),
            f["title"].lower(),
        )
    )
    return merged


def _merge_spans(
    analyzed_content: str,
    url_report: dict[str, Any],
    email_report: dict[str, Any],
    social_report: dict[str, Any],
    messaging_report: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    content_len = len(analyzed_content)
    if content_len == 0:
        return []

    candidates: list[dict[str, Any]] = []
    sources = [url_report, email_report, social_report]
    if messaging_report:
        sources.append(messaging_report)

    for source in sources:
        spans = source.get("spans")
        if not isinstance(spans, list):
            continue
        for span in spans:
            if not isinstance(span, dict):
                continue
            start = span.get("start")
            end = span.get("end")
            text = span.get("text")
            if not (isinstance(start, int) and isinstance(end, int) and isinstance(text, str)):
                continue
            if not (0 <= start < end <= content_len):
                continue
            if analyzed_content[start:end] != text:
                continue
            severity = str(span.get("severity") or "medium").lower()
            if severity not in SPAN_SEVERITY_RANK:
                severity = "medium"
            candidates.append(
                {
                    "start": start,
                    "end": end,
                    "text": text,
                    "label": str(span.get("label") or "Suspicious Indicator"),
                    "severity": severity,
                    "reason": str(span.get("reason") or ""),
                }
            )

    if not candidates:
        return []

    # Priority order: higher severity first, then longer span, then earlier start.
    candidates.sort(
        key=lambda s: (
            -SPAN_SEVERITY_RANK[s["severity"]],
            -(s["end"] - s["start"]),
            s["start"],
        )
    )

    acc_starts: list[int] = []
    acc_ends: list[int] = []
    accepted: list[dict[str, Any]] = []

    for cand in candidates:
        s = cand["start"]
        e = cand["end"]
        idx = bisect_right(acc_starts, s)
        if idx > 0 and acc_ends[idx - 1] > s:
            continue
        if idx < len(acc_starts) and acc_starts[idx] < e:
            continue
        acc_starts.insert(idx, s)
        acc_ends.insert(idx, e)
        accepted.append(cand)

    accepted.sort(
        key=lambda s: (
            s["start"],
            -SPAN_SEVERITY_RANK[s["severity"]],
            -(s["end"] - s["start"]),
        )
    )
    return accepted


def _calibrate_risk_score(
    ml_insights: dict[str, Any],
    url_report: dict[str, Any],
    email_report: dict[str, Any],
    messaging_report: dict[str, Any],
    social_report: dict[str, Any],
    findings: list[dict[str, Any]],
    content_type: str,
    url_only_input: bool,
) -> tuple[int, int]:
    ml_score = float(ml_insights.get("scam_probability", 0.0)) * 100.0
    url_score = float(url_report.get("url_risk_score", 0))
    email_score = float(email_report.get("email_risk_score", 0))
    messaging_score = float(messaging_report.get("messaging_risk_score", 0))
    social_score = float(social_report.get("social_risk_score", 0))
    protective_adj = float(social_report.get("protective_adjustment", 0))
    protective_signals = social_report.get("protective_signals") or []

    has_urls = int(url_report.get("url_count", 0)) > 0 or url_score > 0
    is_email = bool(email_report.get("is_email_like")) or email_score > 0
    is_messaging = bool(messaging_report.get("is_messaging_like")) or messaging_score > 0

    header_summary = email_report.get("header_summary") or {}
    has_email_spoof = bool(
        header_summary.get("reply_to_mismatch")
        or header_summary.get("display_name_spoof")
        or header_summary.get("dangerous_attachments")
        or str(header_summary.get("spf", "")).lower() in {"fail", "softfail"}
        or str(header_summary.get("dkim", "")).lower() == "fail"
        or str(header_summary.get("dmarc", "")).lower() == "fail"
    )

    sender_profile = messaging_report.get("sender_profile") or {}
    scam_archetypes = messaging_report.get("scam_archetypes") or []
    apk_mentions = sender_profile.get("apk_mentions") or []
    has_messaging_danger = bool(
        messaging_score >= 45
        or sender_profile.get("sender_spoof_suspected")
        or apk_mentions
        or scam_archetypes
    )

    critical_count = sum(1 for f in findings if f.get("severity") == "critical")
    high_count = sum(1 for f in findings if f.get("severity") == "high")

    if url_only_input or (
        content_type == "url" and not is_email and not is_messaging and social_score < 15
    ):
        w_ml, w_url, w_email, w_msg, w_social = 0.35, 0.65, 0.0, 0.0, 0.0
    else:
        w_ml = 0.36
        w_social = 0.24
        w_url = 0.25 if (has_urls or content_type == "url") else 0.0
        w_email = 0.25 if (is_email or content_type == "email") else 0.0
        w_msg = (
            0.28
            if (is_messaging or content_type in {"sms", "whatsapp", "message"})
            else 0.0
        )

    total_w = w_ml + w_url + w_email + w_msg + w_social
    blended = (
        w_ml * ml_score
        + w_url * url_score
        + w_email * email_score
        + w_msg * messaging_score
        + w_social * social_score
    ) / total_w

    forensic_peak = max(url_score, email_score, messaging_score, social_score)

    if url_score >= 60:
        blended = max(
            blended, 0.72 * url_score + 0.28 * max(ml_score, url_score * 0.8), 64.0
        )
    if email_score >= 60 or (has_email_spoof and email_score >= 45):
        blended = max(
            blended,
            0.68 * email_score + 0.32 * max(ml_score, social_score, email_score * 0.8),
            64.0,
        )
    if messaging_score >= 60:
        blended = max(
            blended,
            0.70 * messaging_score
            + 0.30 * max(ml_score, social_score, messaging_score * 0.8),
            65.0,
        )
    elif messaging_score >= 45 and ml_score >= 60:
        blended = max(blended, 0.55 * messaging_score + 0.45 * ml_score, 65.0)
    if apk_mentions:
        blended = max(blended, 72.0)
    if social_score >= 60:
        blended = max(
            blended, 0.66 * social_score + 0.34 * max(ml_score, social_score * 0.8), 62.0
        )

    if critical_count >= 1:
        blended = max(blended, 68.0)
    elif high_count >= 2:
        blended = max(blended, 62.0)

    no_malicious_channels = (
        url_score < 25
        and email_score < 25
        and not has_email_spoof
        and not has_messaging_danger
        and critical_count == 0
    )

    applied_protective = 0
    if protective_adj < 0 and no_malicious_channels:
        applied_protective = int(round(protective_adj))
        blended += protective_adj
        if protective_signals and social_score < 35 and messaging_score < 25 and ml_score < 70:
            blended = min(blended, 24.0)
    elif (
        forensic_peak < 15
        and not findings
        and not has_email_spoof
        and not has_messaging_danger
        and ml_score < 72
    ):
        blended = min(blended, 0.34 * ml_score + 0.25 * forensic_peak)
    elif ml_score >= 78 and forensic_peak >= 25:
        blended = max(
            blended, 0.68 * ml_score + 0.32 * max(forensic_peak, 40.0), 62.0
        )
    elif ml_score >= 88 and not protective_signals:
        blended = max(blended, 0.72 * ml_score + 0.28 * forensic_peak, 62.0)

    return int(round(max(0.0, min(100.0, blended)))), applied_protective


def _verdict_from_score(risk_score: int) -> tuple[str, str]:
    if risk_score <= 24:
        return "safe", "Low Risk — Likely Safe"
    if risk_score <= 49:
        return "caution", "Suspicious — Verify Carefully"
    if risk_score <= 74:
        return "high_risk", "High Risk — Likely Scam"
    return "critical", "Critical Scam Threat"


def _determine_primary_category(
    verdict_tier: str,
    ml_insights: dict[str, Any],
    url_report: dict[str, Any],
    email_report: dict[str, Any],
    messaging_report: dict[str, Any],
    social_report: dict[str, Any],
    content_type: str,
    url_only_input: bool,
) -> tuple[str, str]:
    if verdict_tier == "safe":
        cat = "legitimate"
        return cat, CATEGORY_LABELS.get(cat, "Legitimate / Benign Content")

    ml_cat = str(ml_insights.get("predicted_category") or "legitimate")
    url_score = int(url_report.get("url_risk_score", 0))
    email_score = int(email_report.get("email_risk_score", 0))
    messaging_score = int(messaging_report.get("messaging_risk_score", 0))
    social_score = int(social_report.get("social_risk_score", 0))
    radar = social_report.get("tactics_radar") or {}
    header_summary = email_report.get("header_summary") or {}
    has_email_spoof = bool(
        header_summary.get("reply_to_mismatch")
        or header_summary.get("display_name_spoof")
        or header_summary.get("dangerous_attachments")
        or str(header_summary.get("spf", "")).lower() in {"fail", "softfail"}
        or str(header_summary.get("dmarc", "")).lower() == "fail"
    )

    if (
        email_score >= 55
        and email_score >= url_score
        and (email_score >= social_score or has_email_spoof)
    ):
        cat = "suspicious_email"
    elif url_only_input or (content_type == "url" and url_score >= 40):
        cat = "fraudulent_website"
    elif (
        url_score >= 70
        and social_score < 25
        and email_score < 25
        and messaging_score < 40
    ):
        cat = "fraudulent_website"
    elif ml_cat != "legitimate" and ml_cat in CATEGORY_LABELS:
        cat = ml_cat
    elif email_score >= 40:
        cat = "suspicious_email"
    elif url_score >= 45:
        cat = "fraudulent_website"
    elif int(radar.get("lure_greed", 0)) >= 45:
        cat = "fake_offer"
    elif messaging_score >= 45:
        archetypes = " ".join(messaging_report.get("scam_archetypes") or []).lower()
        if "digital arrest" in archetypes or "hijack" in archetypes or social_score >= 55:
            cat = "social_engineering"
        else:
            cat = "phishing_message"
    elif social_score >= 40:
        cat = "social_engineering"
    else:
        cat = "phishing_message"

    return cat, CATEGORY_LABELS.get(cat, "Phishing Message")


def _detect_channel(
    content_type: str,
    primary_category: str,
    url_only_input: bool,
    email_report: dict[str, Any],
    messaging_report: dict[str, Any],
    url_report: dict[str, Any],
    analyzed_content: str,
    raw_reply_to: str,
    raw_subject: str,
) -> str:
    if content_type in EXPLICIT_CHANNELS:
        return content_type
    if email_report.get("is_email_like") or raw_reply_to or raw_subject:
        return "email"
    platform = str(messaging_report.get("detected_platform") or "none")
    if platform in {"whatsapp", "sms"}:
        return platform
    if url_only_input or primary_category == "fraudulent_website":
        return "url"
    if (
        int(url_report.get("url_count", 0)) > 0
        and len(analyzed_content.strip().split()) <= 3
    ):
        return "url"
    if primary_category == "fake_offer":
        return "offer"
    if primary_category == "social_engineering":
        return "social"
    if primary_category == "suspicious_email":
        return "email"
    if platform == "chat":
        return "whatsapp"
    return "message"


def _compute_confidence(
    risk_score: int,
    ml_insights: dict[str, Any],
    url_report: dict[str, Any],
    email_report: dict[str, Any],
    messaging_report: dict[str, Any],
    social_report: dict[str, Any],
) -> int:
    ml_prob = float(ml_insights.get("scam_probability", 0.5)) * 100.0
    forensic_peak = float(
        max(
            url_report.get("url_risk_score", 0),
            email_report.get("email_risk_score", 0),
            messaging_report.get("messaging_risk_score", 0),
            social_report.get("social_risk_score", 0),
        )
    )
    distance_from_mid = abs(risk_score - 45)
    agreement = 100.0 - abs(ml_prob - forensic_peak)
    conf = 58.0 + 0.55 * distance_from_mid + 0.14 * agreement
    return int(round(max(55.0, min(99.0, conf))))


def analyze_content(payload: dict[str, Any]) -> dict[str, Any]:
    """Run full hybrid ML + forensic + messaging + guidance + optional LLM analysis."""
    t0 = time.perf_counter()
    data = payload if isinstance(payload, dict) else {}

    raw_content = _str_field(data, "content")
    raw_url = _str_field(data, "url").strip()
    raw_sender = _str_field(data, "sender").strip()
    raw_reply_to = _str_field(data, "reply_to").strip()
    raw_subject = _str_field(data, "subject").strip()
    content_type = _str_field(data, "content_type").strip().lower() or "auto"
    llm_config = (
        data.get("llm_config") if isinstance(data.get("llm_config"), dict) else None
    )

    cacheable = _is_offline_cacheable(llm_config)
    cache_key = (
        raw_content,
        content_type,
        raw_sender,
        raw_reply_to,
        raw_subject,
        raw_url,
    )

    if cacheable:
        cached_hit = None
        with _ANALYSIS_CACHE_LOCK:
            entry = _ANALYSIS_CACHE.get(cache_key)
            if entry is not None:
                _ANALYSIS_CACHE.move_to_end(cache_key)
                cached_hit = _clone_json(entry)
        if cached_hit is not None:
            cached_hit["cached"] = True
            cached_hit["timestamp"] = (
                datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
            )
            cached_hit["latency_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
            return cached_hit

    url_only_input = not raw_content.strip() and bool(raw_url)
    analyzed_content = _resolve_analyzed_content(raw_content, raw_url, raw_subject)
    ml_text = _build_ml_text(
        analyzed_content, raw_subject, raw_url, raw_sender, raw_reply_to
    )

    classifier = get_classifier()
    ml_insights = classifier.predict(ml_text)

    url_report = analyze_urls(analyzed_content, standalone_url=raw_url)
    email_report = analyze_email_headers(
        analyzed_content,
        sender=raw_sender,
        reply_to=raw_reply_to,
        subject=raw_subject,
    )
    messaging_report = analyze_messaging_channel(
        analyzed_content,
        sender=raw_sender,
        content_type=content_type,
    )
    social_report = analyze_social_engineering(analyzed_content)

    preliminary_findings = _merge_findings(
        url_report, email_report, social_report, messaging_report=messaging_report
    )

    risk_score, applied_protective = _calibrate_risk_score(
        ml_insights=ml_insights,
        url_report=url_report,
        email_report=email_report,
        messaging_report=messaging_report,
        social_report=social_report,
        findings=preliminary_findings,
        content_type=content_type,
        url_only_input=url_only_input,
    )
    verdict_tier, verdict_label = _verdict_from_score(risk_score)

    primary_category, primary_category_label = _determine_primary_category(
        verdict_tier=verdict_tier,
        ml_insights=ml_insights,
        url_report=url_report,
        email_report=email_report,
        messaging_report=messaging_report,
        social_report=social_report,
        content_type=content_type,
        url_only_input=url_only_input,
    )

    extra_findings: list[dict[str, Any]] = []
    scam_prob = float(ml_insights.get("scam_probability", 0.0))
    if verdict_tier != "safe" and scam_prob >= 0.70:
        top_tokens = [
            t.get("token", "")
            for t in (ml_insights.get("top_risk_tokens") or [])[:4]
            if isinstance(t, dict) and t.get("token")
        ]
        evidence_str = (
            ", ".join(top_tokens)
            if top_tokens
            else ml_insights.get("predicted_category_label", "")
        )
        extra_findings.append(
            {
                "id": "ml_language_pattern_match",
                "category": primary_category,
                "severity": "high" if scam_prob >= 0.85 else "medium",
                "title": f"ML Pattern Match: {ml_insights.get('predicted_category_label', 'Scam Language')}",
                "explanation": (
                    f"The calibrated text classifier assigned {round(scam_prob * 100)}% scam probability "
                    f"matching known {ml_insights.get('predicted_category_label', 'scam')} patterns."
                ),
                "evidence": evidence_str,
            }
        )

    findings = _merge_findings(
        url_report,
        email_report,
        social_report,
        messaging_report=messaging_report,
        extra_findings=extra_findings,
    )
    annotated_spans = _merge_spans(
        analyzed_content,
        url_report,
        email_report,
        social_report,
        messaging_report=messaging_report,
    )

    detected_channel = _detect_channel(
        content_type=content_type,
        primary_category=primary_category,
        url_only_input=url_only_input,
        email_report=email_report,
        messaging_report=messaging_report,
        url_report=url_report,
        analyzed_content=analyzed_content,
        raw_reply_to=raw_reply_to,
        raw_subject=raw_subject,
    )

    confidence = _compute_confidence(
        risk_score,
        ml_insights,
        url_report,
        email_report,
        messaging_report,
        social_report,
    )

    guidance_report = build_explainable_guidance(
        verdict_tier=verdict_tier,
        risk_score=risk_score,
        primary_category=primary_category,
        findings=findings,
        url_report=url_report,
        email_report=email_report,
        social_report=social_report,
        messaging_report=messaging_report,
    )
    knowledge_cards = list(guidance_report.get("knowledge_cards") or [])

    forensic_context = {
        "risk_score": risk_score,
        "verdict_tier": verdict_tier,
        "primary_category": primary_category,
        "detected_channel": detected_channel,
        "ml_scam_probability": ml_insights.get("scam_probability"),
        "url_risk_score": url_report.get("url_risk_score"),
        "email_risk_score": email_report.get("email_risk_score"),
        "messaging_risk_score": messaging_report.get("messaging_risk_score"),
        "social_risk_score": social_report.get("social_risk_score"),
        "top_findings": [f.get("title") for f in findings[:5]],
        "protective_signals": social_report.get("protective_signals") or [],
    }
    llm_analysis = enrich_with_llm(
        analyzed_content, forensic_context, llm_config=llm_config
    )

    url_analysis = {
        "url_count": int(url_report.get("url_count", 0)),
        "url_risk_score": int(url_report.get("url_risk_score", 0)),
        "urls": list(url_report.get("urls") or []),
    }
    email_analysis = {
        "is_email_like": bool(email_report.get("is_email_like", False)),
        "email_risk_score": int(email_report.get("email_risk_score", 0)),
        "header_summary": dict(email_report.get("header_summary") or {}),
    }
    messaging_analysis = {
        "is_messaging_like": bool(messaging_report.get("is_messaging_like", False)),
        "detected_platform": str(messaging_report.get("detected_platform") or "none"),
        "messaging_risk_score": int(messaging_report.get("messaging_risk_score", 0)),
        "sender_profile": dict(messaging_report.get("sender_profile") or {}),
        "scam_archetypes": list(messaging_report.get("scam_archetypes") or []),
    }
    score_breakdown = {
        "ml_score": int(round(scam_prob * 100.0)),
        "url_score": int(url_report.get("url_risk_score", 0)),
        "email_score": int(email_report.get("email_risk_score", 0)),
        "messaging_score": int(messaging_report.get("messaging_risk_score", 0)),
        "social_score": int(social_report.get("social_risk_score", 0)),
        "protective_adjustment": int(applied_protective),
    }
    guidance = {
        "do_not_actions": list(guidance_report.get("do_not_actions") or []),
        "safe_next_steps": list(guidance_report.get("safe_next_steps") or []),
        "verification_checklist": list(
            guidance_report.get("verification_checklist") or []
        ),
        "damage_control": dict(guidance_report.get("damage_control") or {}),
        "knowledge_cards": knowledge_cards,
    }

    result = {
        "risk_score": risk_score,
        "verdict_tier": verdict_tier,
        "verdict_label": verdict_label,
        "confidence": confidence,
        "primary_category": primary_category,
        "primary_category_label": primary_category_label,
        "detected_channel": detected_channel,
        "analyzed_content": analyzed_content,
        "executive_summary": str(guidance_report.get("executive_summary") or ""),
        "why_risky_bullets": list(guidance_report.get("why_risky_bullets") or []),
        "findings": findings,
        "protective_signals": list(social_report.get("protective_signals") or []),
        "annotated_spans": annotated_spans,
        "tactics_radar": dict(social_report.get("tactics_radar") or {}),
        "url_analysis": url_analysis,
        "email_analysis": email_analysis,
        "messaging_analysis": messaging_analysis,
        "score_breakdown": score_breakdown,
        "ml_insights": ml_insights,
        "guidance": guidance,
        "knowledge_cards": knowledge_cards,
        "llm_analysis": llm_analysis,
        "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "cached": False,
        "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }

    if cacheable and not llm_analysis.get("enabled"):
        snapshot = _clone_json(result)
        with _ANALYSIS_CACHE_LOCK:
            _ANALYSIS_CACHE[cache_key] = snapshot
            _ANALYSIS_CACHE.move_to_end(cache_key)
            while len(_ANALYSIS_CACHE) > _ANALYSIS_CACHE_MAXSIZE:
                _ANALYSIS_CACHE.popitem(last=False)

    return result
