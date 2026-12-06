"""Explainable risk narration, tailored prevention guidance, and 5-stage recovery triage."""

from __future__ import annotations

_TIER_LABELS = {
    "safe": "Low Risk — Likely Safe",
    "caution": "Suspicious — Verify Carefully",
    "high_risk": "High Risk — Likely Scam",
    "critical": "Critical Scam Threat",
}

_CATEGORY_HUMAN = {
    "phishing_message": "phishing message",
    "fraudulent_website": "fraudulent website or URL",
    "fake_offer": "fake offer or giveaway scam",
    "suspicious_email": "suspicious or spoofed email",
    "social_engineering": "social-engineering attempt",
    "legitimate": "legitimate communication",
}


def _dedup_preserve(items: list[str], limit: int | None = None) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        clean = item.strip()
        if not clean:
            continue
        key = clean.lower()
        if key not in seen:
            seen.add(key)
            out.append(clean)
            if limit is not None and len(out) >= limit:
                break
    return out


def _extract_threat_context(
    primary_category: str,
    findings: list[dict],
    url_report: dict,
    email_report: dict,
    social_report: dict,
) -> dict:
    """Distill structured forensic flags into boolean threat drivers."""
    urls = url_report.get("urls") or []
    header_summary = email_report.get("header_summary") or {}
    tactics = social_report.get("tactics_radar") or {}
    protective_signals = social_report.get("protective_signals") or []

    text_blob = " ".join(
        f"{f.get('id', '')} {f.get('title', '')} {f.get('explanation', '')} {f.get('evidence', '')}"
        for f in findings
    ).lower()

    brands = _dedup_preserve(
        [str(u["impersonated_brand"]).title() for u in urls if u.get("impersonated_brand")]
    )
    dangerous_attachments = list(header_summary.get("dangerous_attachments") or [])

    return {
        "brands": brands,
        "brand_phrase": ", ".join(brands[:2]) if brands else "a trusted organization",
        "url_risk": int(url_report.get("url_risk_score", 0) or 0),
        "email_risk": int(email_report.get("email_risk_score", 0) or 0),
        "social_risk": int(social_report.get("social_risk_score", 0) or 0),
        "has_url_threat": int(url_report.get("url_risk_score", 0) or 0) >= 25,
        "has_email_spoof": (
            int(email_report.get("email_risk_score", 0) or 0) >= 25
            or bool(header_summary.get("reply_to_mismatch"))
            or bool(header_summary.get("display_name_spoof"))
            or header_summary.get("spf") in ("fail", "softfail")
            or header_summary.get("dkim") == "fail"
            or header_summary.get("dmarc") == "fail"
        ),
        "has_auth_fail": (
            header_summary.get("spf") in ("fail", "softfail")
            or header_summary.get("dkim") == "fail"
            or header_summary.get("dmarc") == "fail"
        ),
        "reply_to_mismatch": bool(header_summary.get("reply_to_mismatch")),
        "from_domain": str(header_summary.get("from_domain") or ""),
        "reply_to_domain": str(header_summary.get("reply_to_domain") or ""),
        "dangerous_attachments": dangerous_attachments,
        "has_remote_access": any(
            kw in text_blob for kw in ("anydesk", "teamviewer", "ultraviewer", "quick assist", "remote-access", "remote access", "screen share")
        ),
        "has_gift_card": any(kw in text_blob for kw in ("gift card", "gift-card", "apple card", "google play", "steam card")),
        "has_crypto": any(
            kw in text_blob for kw in ("crypto", "bitcoin", "btc", "usdt", "seed phrase", "recovery phrase", "wallet", "airdrop")
        ),
        "has_wire_bec": any(
            kw in text_blob for kw in ("wire", "iban", "swift", "routing", "bank", "bec", "payroll", "invoice", "remit")
        ) or primary_category == "suspicious_email",
        "has_otp_or_credentials": (
            any(kw in text_blob for kw in ("credential", "password", "otp", "pin", "verification code", "ssn", "cvv", "login"))
            or int(tactics.get("credential_payment_harvest", 0) or 0) >= 35
        ),
        "has_urgency": int(tactics.get("urgency_pressure", 0) or 0) >= 35,
        "has_fear": int(tactics.get("fear_coercion", 0) or 0) >= 35,
        "has_lure": int(tactics.get("lure_greed", 0) or 0) >= 35 or primary_category == "fake_offer",
        "has_secrecy": int(tactics.get("secrecy_isolation", 0) or 0) >= 35,
        "tactics": tactics,
        "protective_signals": list(protective_signals),
    }


def _build_executive_summary(tier: str, risk_score: int, primary_category: str, ctx: dict, findings: list[dict]) -> str:
    cat_label = _CATEGORY_HUMAN.get(primary_category, "suspicious message")

    if tier == "safe":
        if ctx["protective_signals"]:
            return (
                f"Risk Score {risk_score}/100 ({_TIER_LABELS['safe']}): No malicious URLs, spoofed headers, "
                "or coercive harvesting tactics were found, and the message includes legitimate protective security cues. "
                "Even benign-looking reminders should still be verified independently via your official app or card helpline."
            )
        return (
            f"Risk Score {risk_score}/100 ({_TIER_LABELS['safe']}): Automated URL, header, and psychological "
            "forensics found no high-confidence scam indicators in this content. Continue following standard "
            "verification habits before sharing sensitive information."
        )

    drivers: list[str] = []
    if ctx["brands"]:
        drivers.append(f"suspected impersonation of {ctx['brand_phrase']}")
    if ctx["has_auth_fail"] or ctx["reply_to_mismatch"]:
        drivers.append("spoofed email authentication or Reply-To routing")
    if ctx["dangerous_attachments"]:
        drivers.append(f"dangerous attachment ({ctx['dangerous_attachments'][0]})")
    if ctx["has_remote_access"]:
        drivers.append("remote-desktop takeover demands")
    if ctx["has_gift_card"] or ctx["has_crypto"] or ctx["has_wire_bec"]:
        drivers.append("high-risk payment or wire redirection")
    if ctx["has_url_threat"] and not ctx["brands"]:
        drivers.append("deceptive or obfuscated links")
    if not drivers and findings:
        drivers.append(findings[0].get("title", "multiple social-engineering cues").lower())

    driver_str = "; ".join(drivers[:3]) if drivers else "multiple behavioral and forensic anomalies"
    tier_text = _TIER_LABELS.get(tier, _TIER_LABELS["caution"])
    return (
        f"Risk Score {risk_score}/100 ({tier_text}): This submission exhibits strong indicators of a {cat_label}, "
        f"driven by {driver_str}. Do not interact with links, attachments, or payment/code requests until verified out-of-band."
    )


def _build_why_risky(tier: str, findings: list[dict], ctx: dict) -> list[str]:
    if tier == "safe":
        bullets: list[str] = []
        if ctx["protective_signals"]:
            bullets.append(f"Protective cue detected: {ctx['protective_signals'][0]}.")
        if ctx["url_risk"] == 0:
            bullets.append("No lookalike domains, risky TLDs, raw IP links, or deceptive link-masking detected.")
        if ctx["email_risk"] == 0:
            bullets.append("No SPF/DKIM/DMARC authentication failures, Reply-To redirections, or risky attachments detected.")
        if ctx["social_risk"] < 20:
            bullets.append("Language lacks artificial panic, secrecy pressure, or untraceable payment demands.")
        return _dedup_preserve(bullets, limit=4)

    bullets = []
    for f in findings:
        title = str(f.get("title") or "").strip()
        explanation = str(f.get("explanation") or "").strip()
        if title and explanation:
            bullets.append(f"{title}: {explanation}")
        elif title:
            bullets.append(title)

    tactics = ctx["tactics"]
    high_axes = [
        (name.replace("_", " ").title(), int(score))
        for name, score in tactics.items()
        if int(score or 0) >= 45
    ]
    if high_axes and len(bullets) < 5:
        axes_str = ", ".join(f"{name} ({score}/100)" for name, score in sorted(high_axes, key=lambda x: -x[1])[:3])
        bullets.append(f"Elevated psychological manipulation profile: {axes_str}.")

    if not bullets:
        bullets.append("Combined linguistic and forensic patterns elevate the likelihood of deception above safe baselines.")
    return _dedup_preserve(bullets, limit=6)


def _build_do_not_actions(tier: str, ctx: dict) -> list[str]:
    if tier == "safe":
        return [
            "Do NOT share one-time verification codes (OTP), PINs, or passwords with anyone—even if a follow-up call claims to be support.",
            "Do NOT bypass official apps or typed bookmarks if a future message suddenly introduces urgency or payment links.",
        ]

    actions: list[str] = []
    if ctx["has_remote_access"]:
        actions.append("Do NOT install, open, or share session codes for AnyDesk, TeamViewer, Quick Assist, or any remote-access tool.")
    if ctx["has_gift_card"]:
        actions.append("Do NOT purchase gift cards or send photos/PINs of scratch-off card codes—no legitimate agency or executive accepts gift cards.")
    if ctx["has_wire_bec"]:
        actions.append("Do NOT initiate wire transfers, ACH updates, or payroll/vendor bank changes based solely on emailed instructions.")
    if ctx["has_crypto"]:
        actions.append("Do NOT connect your crypto wallet, sign unknown smart-contract approvals, or enter your 12/24-word seed phrase anywhere.")
    if ctx["has_otp_or_credentials"]:
        actions.append("Do NOT enter your password, PIN, card CVV, or read back one-time verification codes (OTP) via links or phone callers.")
    if ctx["has_url_threat"]:
        actions.append("Do NOT click, preview, or copy suspicious/shortened URLs into your browser.")
    if ctx["dangerous_attachments"] or ctx["has_email_spoof"]:
        actions.append("Do NOT open or extract attachments (especially executables, scripts, .iso files, or double extensions) and do NOT reply to the sender.")
    if ctx["has_secrecy"] or ctx["has_urgency"]:
        actions.append("Do NOT obey demands for secrecy or rush decisions—artificial countdowns exist to block second opinions.")

    actions.append("Do NOT call phone numbers listed inside the suspicious message itself; they often route straight to scammers.")
    return _dedup_preserve(actions, limit=6)


def _build_safe_next_steps(tier: str, ctx: dict) -> list[str]:
    if tier == "safe":
        steps = [
            "If you need to review an account alert, open a fresh browser tab and type the official website directly or use your verified mobile app.",
            "Keep phishing-resistant multi-factor authentication (authenticator app or passkey) active on banking and primary email accounts.",
            "If anything about the context feels unexpected (e.g., an unrequested 2FA code), change your password promptly from a trusted bookmark.",
        ]
        return steps

    steps: list[str] = []
    if ctx["brands"]:
        steps.append(
            f"Open your official {ctx['brand_phrase']} app or manually type its known official web address to check your account status independently."
        )
    else:
        steps.append("Verify the claim through an independent, trusted channel—such as the phone number on the back of your bank card or your company directory.")

    if ctx["has_wire_bec"] or ctx["reply_to_mismatch"] or ctx["has_email_spoof"]:
        steps.append("For any invoice, payroll, or bank-detail change, confirm verbally by calling the requester at a previously known trusted phone number.")
    if ctx["has_remote_access"]:
        steps.append("End any phone call or chat session claiming your device is infected or needs a 'support refund' immediately.")
    if ctx["dangerous_attachments"]:
        steps.append("Delete or quarantine the message without downloading attachments; if received on a work computer, notify your IT security team.")
    if ctx["has_lure"]:
        steps.append("Discard unsolicited prize, airdrop, or guaranteed-profit offers—legitimate organizations never require advance fees or wallet connections to claim rewards.")

    steps.append("Report the attempt to your email/SMS provider or the impersonated organization's official phishing-reporting address, then delete and block the sender.")
    return _dedup_preserve(steps, limit=6)


def _build_verification_checklist(tier: str, ctx: dict) -> list[dict]:
    if tier == "safe":
        return [
            {
                "id": "confirm_expected",
                "label": "Confirm you expected this message",
                "detail": "If you did not trigger a login or order update, review recent account activity directly in your official app.",
            },
            {
                "id": "bookmark_navigation",
                "label": "Navigate via saved bookmark or official app",
                "detail": "Always prefer saved bookmarks or typed official domains over links inside messages.",
            },
            {
                "id": "guard_otp",
                "label": "Keep codes and credentials private",
                "detail": "Never share passwords, PINs, or one-time passcodes with anyone over phone, chat, or email.",
            },
        ]

    checklist: list[dict] = [
        {
            "id": "out_of_band",
            "label": "Verify out-of-band using an independent number",
            "detail": "Call the official number on the back of your card, bank statement, or internal directory—never a number inside the message.",
        },
        {
            "id": "inspect_domain",
            "label": "Check exact root domain spelling and TLD",
            "detail": "Look past display names and subdomains (e.g., paypal.com.verify.top belongs to verify.top, not paypal.com).",
        },
    ]
    if ctx["has_email_spoof"] or ctx["email_risk"] > 0:
        checklist.append({
            "id": "email_headers",
            "label": "Verify From, Reply-To, and SPF/DKIM/DMARC headers",
            "detail": "Check whether Reply-To diverts to freemail/external domains or if SPF/DKIM/DMARC failed.",
        })
    if ctx["dangerous_attachments"]:
        checklist.append({
            "id": "check_attachments",
            "label": "Do not open double-extension or script attachments",
            "detail": f"Flagged file(s): {', '.join(ctx['dangerous_attachments'])}. Quarantine or report to IT before previewing.",
        })
    if ctx["has_wire_bec"]:
        checklist.append({
            "id": "dual_approval",
            "label": "Require live voice verification for payment changes",
            "detail": "Confirm any updated bank routing, IBAN, or urgent wire request with two-person approval on a known phone line.",
        })
    checklist.append({
        "id": "spot_pressure",
        "label": "Pause on urgency, fear, secrecy, or gift-card demands",
        "detail": "Scammers fabricate deadlines and isolate targets so you act before verifying.",
    })
    return checklist[:6]


def _build_damage_control(ctx: dict) -> dict:
    brand = ctx["brand_phrase"]
    pay_focus = []
    if ctx["has_wire_bec"]:
        pay_focus.append("Contact your bank's wire/fraud desk immediately to request an urgent wire recall or ACH freeze.")
    if ctx["has_gift_card"]:
        pay_focus.append("Keep card receipts and immediately contact the gift-card issuer's fraud line (e.g., Apple, Google, Steam) to flag compromised codes.")
    if ctx["has_crypto"]:
        pay_focus.append("If you signed a wallet approval or exposed a seed phrase, move remaining funds to a brand-new hardware/software wallet at once and revoke token approvals.")
    if not pay_focus:
        pay_focus.append("Call your bank or card issuer's official fraud hotline immediately using the number on your card to freeze transfers and dispute charges.")

    return {
        "viewed_only": {
            "title": "Only Viewed or Read the Message",
            "urgency": "Low",
            "steps": [
                "Your device and accounts are generally safe if you did not click links, reply, download files, or share codes.",
                "Do not reply or call back—even 'STOP' replies confirm an active target to bulk scammers.",
                "Mark the message as spam/phishing, block the sender, and delete it.",
            ],
        },
        "clicked_link": {
            "title": "Clicked a Link (Did Not Submit Info)",
            "urgency": "Moderate",
            "steps": [
                "Close the browser tab immediately without submitting forms, enabling notifications, or downloading any file.",
                "Clear browser cache/cookies for that site and inspect your Downloads folder to ensure nothing auto-downloaded (especially .exe, .iso, .lnk, .hta, or .js files).",
                "Run an updated antivirus/anti-malware scan and ensure your browser and OS are patched.",
                "If an attachment or download was opened, disconnect from the network and proceed to credential/device containment.",
            ],
        },
        "entered_credentials": {
            "title": "Entered Username, Password, or Personal Info",
            "urgency": "High",
            "steps": [
                f"Using a known-clean device and official app/bookmark, immediately change your password for {brand} and any other account sharing that password.",
                "Log out all active sessions ('Sign out of all devices') in account security settings.",
                "Enable app-based MFA or a hardware passkey, and inspect email settings for unauthorized forwarding rules or linked recovery addresses.",
                "If SSN, ID photos, or card details were entered, place a fraud alert / credit freeze with major credit bureaus and replace your card.",
            ],
        },
        "shared_otp_or_paid": {
            "title": "Shared an OTP Code or Sent Money / Gift Cards / Crypto",
            "urgency": "Immediate / Critical",
            "steps": pay_focus + [
                "If you shared a one-time passcode (OTP), attackers may already be inside your account—immediately lock the account via your bank/provider's emergency fraud line and reset MFA.",
                "Notify your mobile carrier to guard against SIM-swap attacks if your phone number and OTP were targeted.",
                "Preserve screenshots, headers, transaction IDs, and wallet/gift-card receipts to file a police report and fraud report (e.g., IC3.gov / Action Fraud).",
            ],
        },
        "installed_remote_app": {
            "title": "Installed Remote-Access App (AnyDesk / TeamViewer / Quick Assist)",
            "urgency": "Immediate / Critical",
            "steps": [
                "Disconnect the device from Wi-Fi and unplug Ethernet immediately to sever the attacker's live session.",
                "Force-quit and completely uninstall AnyDesk, TeamViewer, UltraViewer, Quick Assist, or any newly installed remote-support utility.",
                "From a SEPARATE clean device (such as your phone on cellular data), immediately change banking, email, and password-manager passwords and freeze bank cards.",
                "Run a full offline/antivirus scan (or have a trusted technician/IT team wipe and reinstall the OS) and review installed programs/startup tasks for persistence.",
            ],
        },
    }


def build_explainable_guidance(
    verdict_tier: str,
    risk_score: int,
    primary_category: str,
    findings: list[dict],
    url_report: dict,
    email_report: dict,
    social_report: dict,
) -> dict:
    """Build tailored executive explanation, prevention steps, checklist, and 5-stage recovery triage."""
    tier = verdict_tier if verdict_tier in _TIER_LABELS else "caution"
    score = max(0, min(100, int(risk_score or 0)))
    findings = list(findings or [])
    url_report = dict(url_report or {})
    email_report = dict(email_report or {})
    social_report = dict(social_report or {})

    ctx = _extract_threat_context(primary_category, findings, url_report, email_report, social_report)

    return {
        "executive_summary": _build_executive_summary(tier, score, primary_category, ctx, findings),
        "why_risky_bullets": _build_why_risky(tier, findings, ctx),
        "do_not_actions": _build_do_not_actions(tier, ctx),
        "safe_next_steps": _build_safe_next_steps(tier, ctx),
        "verification_checklist": _build_verification_checklist(tier, ctx),
        "damage_control": _build_damage_control(ctx),
    }
