"""Comprehensive test suite for ScamShield Hybrid AI backend and Flask API."""

from __future__ import annotations

import os
import unittest
from unittest.mock import MagicMock, patch

from app import app
from engine.analyzer import _merge_findings, _merge_spans, analyze_content
from engine.llm_enricher import enrich_with_llm

REQUIRED_ANALYZE_KEYS = {
    "risk_score",
    "verdict_tier",
    "verdict_label",
    "confidence",
    "primary_category",
    "primary_category_label",
    "detected_channel",
    "analyzed_content",
    "executive_summary",
    "why_risky_bullets",
    "findings",
    "protective_signals",
    "annotated_spans",
    "tactics_radar",
    "url_analysis",
    "email_analysis",
    "ml_insights",
    "guidance",
    "llm_analysis",
    "timestamp",
}

DAMAGE_CONTROL_SCENARIOS = {
    "viewed_only",
    "clicked_link",
    "entered_credentials",
    "shared_otp_or_paid",
    "installed_remote_app",
}

RADAR_AXES = {
    "urgency_pressure",
    "authority_impersonation",
    "fear_coercion",
    "lure_greed",
    "secrecy_isolation",
    "credential_payment_harvest",
}


class ScamShieldBackendTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.client = app.test_client()

    def _assert_valid_spans(self, result: dict) -> None:
        text = result["analyzed_content"]
        spans = result["annotated_spans"]
        self.assertIsInstance(spans, list)
        prev_end = -1
        for span in spans:
            start = span["start"]
            end = span["end"]
            self.assertIsInstance(start, int)
            self.assertIsInstance(end, int)
            self.assertGreaterEqual(start, 0)
            self.assertLess(start, end)
            self.assertLessEqual(end, len(text))
            self.assertEqual(text[start:end], span["text"])
            self.assertGreaterEqual(start, prev_end, f"Overlapping/unsorted span: {span}")
            self.assertIn(span["severity"], {"critical", "high", "medium", "low"})
            prev_end = end

    def _assert_findings_sorted_and_unique(self, findings: list[dict]) -> None:
        rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        seen_ids = set()
        seen_titles = set()
        prev_rank = -1
        for finding in findings:
            sev_rank = rank[finding["severity"]]
            self.assertGreaterEqual(sev_rank, prev_rank)
            prev_rank = sev_rank
            self.assertNotIn(finding["id"], seen_ids)
            self.assertNotIn(finding["title"].strip().lower(), seen_titles)
            seen_ids.add(finding["id"])
            seen_titles.add(finding["title"].strip().lower())

    def test_health_endpoint(self) -> None:
        resp = self.client.get("/api/health")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["status"], "ok")
        self.assertEqual(data["engine"], "ScamShield Hybrid AI v1.0")
        self.assertIsInstance(data["llm_env_configured"], bool)

    def test_samples_endpoint(self) -> None:
        resp = self.client.get("/api/samples")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertIn("samples", data)
        samples = data["samples"]
        self.assertGreaterEqual(len(samples), 8)
        for sample in samples:
            for key in ("id", "title", "badge", "content_type", "expected_risk", "content"):
                self.assertIn(key, sample)

    def test_model_info_endpoint(self) -> None:
        resp = self.client.get("/api/model-info")
        self.assertEqual(resp.status_code, 200)
        card = resp.get_json()
        self.assertTrue(card["strict_split_before_fit"])
        self.assertGreaterEqual(card["corpus_size"], 144)
        self.assertGreater(card["train_size"], 0)
        self.assertGreater(card["val_size"], 0)
        self.assertGreaterEqual(card["selected_model_metrics"]["macro_f1"], 0.80)
        self.assertGreaterEqual(len(card["model_comparison"]), 2)
        matrix = card["confusion_matrix"]["matrix"]
        self.assertEqual(len(matrix), 2)
        self.assertEqual(len(matrix[0]), 2)
        self.assertEqual(len(matrix[1]), 2)

    def test_analyze_empty_and_invalid_json_validation(self) -> None:
        resp_empty = self.client.post("/api/analyze", json={})
        self.assertEqual(resp_empty.status_code, 400)
        self.assertEqual(
            resp_empty.get_json()["error"],
            "Please provide a message, URL, email, or offer to analyze.",
        )

        resp_ws = self.client.post(
            "/api/analyze", json={"content": "   ", "url": "\n", "subject": ""}
        )
        self.assertEqual(resp_ws.status_code, 400)

        resp_bad_json = self.client.post(
            "/api/analyze", data="{not-valid-json", content_type="application/json"
        )
        self.assertEqual(resp_bad_json.status_code, 400)

    def test_phishing_message_high_risk(self) -> None:
        resp = self.client.post(
            "/api/analyze",
            json={
                "content_type": "message",
                "content": (
                    "FINAL NOTICE: Your Chase account has been suspended due to unusual login. "
                    "Verify your identity immediately at http://chase-security-verify.xyz/login "
                    "within 2 hours or permanent closure will follow."
                ),
            },
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertTrue(REQUIRED_ANALYZE_KEYS.issubset(data.keys()))
        self.assertGreaterEqual(data["risk_score"], 60)
        self.assertIn(data["verdict_tier"], {"high_risk", "critical"})
        self.assertEqual(data["detected_channel"], "message")
        self._assert_valid_spans(data)
        self._assert_findings_sorted_and_unique(data["findings"])

    def test_fraudulent_website_url_only(self) -> None:
        target_url = "https://paypa1.com.verify-billing-session.top/auth/login"
        resp = self.client.post(
            "/api/analyze",
            json={"content_type": "auto", "content": "   ", "url": target_url},
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["analyzed_content"], target_url)
        self.assertEqual(data["detected_channel"], "url")
        self.assertGreaterEqual(data["risk_score"], 60)
        self.assertGreaterEqual(data["url_analysis"]["url_count"], 1)
        self.assertGreaterEqual(len(data["annotated_spans"]), 1)
        self._assert_valid_spans(data)

    def test_fake_offer_scam(self) -> None:
        resp = self.client.post(
            "/api/analyze",
            json={
                "content_type": "offer",
                "content": (
                    "CONGRATULATIONS! You were randomly selected to win a $5,000,000 Mega Grant "
                    "and a brand new iPhone 16 Pro! Claim within 15 minutes by paying a $49 "
                    "shipping fee via gift card or USDT wallet at https://bit.ly/win-claim-now"
                ),
            },
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertGreaterEqual(data["risk_score"], 60)
        self.assertEqual(data["detected_channel"], "offer")
        self.assertGreater(data["tactics_radar"]["lure_greed"], 0)
        self._assert_valid_spans(data)

    def test_suspicious_email_rfc822_headers_and_bec(self) -> None:
        raw_email = (
            "From: \"PayPal Billing CEO\" <billing-support@gmail.com>\n"
            "Reply-To: urgent-wires@proton-secure.xyz\n"
            "Subject: URGENT: Confidential Wire Transfer & Updated Bank Routing\n"
            "Authentication-Results: mx.google.com; spf=fail; dkim=fail; dmarc=fail\n\n"
            "Hi Finance Team, I am stuck in a confidential board meeting. Please keep this "
            "strictly confidential, process an urgent $18,500 wire transfer to the updated "
            "vendor account today, and open invoice_overdue.pdf.exe immediately."
        )
        resp = self.client.post(
            "/api/analyze", json={"content_type": "auto", "content": raw_email}
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertGreaterEqual(data["risk_score"], 60)
        self.assertEqual(data["detected_channel"], "email")
        email_info = data["email_analysis"]
        self.assertTrue(email_info["is_email_like"])
        summary = email_info["header_summary"]
        self.assertEqual(summary["spf"], "fail")
        self.assertEqual(summary["dmarc"], "fail")
        self.assertTrue(summary["reply_to_mismatch"])
        self.assertGreaterEqual(len(summary["dangerous_attachments"]), 1)
        self._assert_valid_spans(data)

    def test_social_engineering_tech_support(self) -> None:
        resp = self.client.post(
            "/api/analyze",
            json={
                "content_type": "social",
                "content": (
                    "Microsoft Security Warning: Your computer is infected with a banking trojan "
                    "and your SSN has been compromised. Do NOT hang up or tell anyone at your bank. "
                    "Install AnyDesk immediately so our technician can secure your funds and read "
                    "back the 6-digit OTP verification code sent to your phone."
                ),
            },
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertGreaterEqual(data["risk_score"], 60)
        self.assertEqual(data["detected_channel"], "social")
        self.assertEqual(set(data["tactics_radar"].keys()), RADAR_AXES)
        for val in data["tactics_radar"].values():
            self.assertGreaterEqual(val, 0)
            self.assertLessEqual(val, 100)
        self._assert_valid_spans(data)

    def test_legitimate_casual_message_low_risk(self) -> None:
        resp = self.client.post(
            "/api/analyze",
            json={
                "content": "Hey team, I pushed the updated meeting notes to the shared drive. Let's catch up after lunch around 2 PM."
            },
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertLess(data["risk_score"], 35)
        self.assertEqual(data["primary_category"], "legitimate")
        self._assert_valid_spans(data)

    def test_legitimate_bank_security_notice_hard_negative(self) -> None:
        resp = self.client.post(
            "/api/analyze",
            json={
                "content": (
                    "Chase Security Reminder: Your one-time verification code is 491820. "
                    "Chase will NEVER call, text, or email asking for your PIN, password, or OTP. "
                    "Do not share this code with anyone. If you suspect fraud, call the number on "
                    "the back of your card or visit https://www.chase.com directly."
                )
            },
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertLess(data["risk_score"], 35)
        self.assertGreaterEqual(len(data["protective_signals"]), 1)
        self._assert_valid_spans(data)

    def test_legitimate_official_shipping_receipt(self) -> None:
        resp = self.client.post(
            "/api/analyze",
            json={
                "content": "Your UPS package 1Z999AA10123456784 was delivered to your front porch. View delivery photo at https://www.ups.com/track"
            },
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertLess(data["risk_score"], 35)
        self._assert_valid_spans(data)

    def test_detected_channel_respects_explicit_content_type(self) -> None:
        resp = self.client.post(
            "/api/analyze",
            json={
                "content_type": "email",
                "content": "Please review our team standup agenda for tomorrow morning.",
            },
        )
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.get_json()["detected_channel"], "email")

    def test_guidance_completeness_all_damage_control_scenarios(self) -> None:
        resp = self.client.post(
            "/api/analyze",
            json={
                "content": (
                    "Urgent IRS arrest warrant! Install TeamViewer and buy $500 Apple gift cards "
                    "at http://irs-tax-penalty-resolve.xyz or share your OTP immediately."
                )
            },
        )
        self.assertEqual(resp.status_code, 200)
        guidance = resp.get_json()["guidance"]
        self.assertGreater(len(guidance["do_not_actions"]), 0)
        self.assertGreater(len(guidance["safe_next_steps"]), 0)
        self.assertGreater(len(guidance["verification_checklist"]), 0)
        for item in guidance["verification_checklist"]:
            self.assertIn("id", item)
            self.assertIn("label", item)
            self.assertIn("detail", item)

        damage_control = guidance["damage_control"]
        self.assertEqual(set(damage_control.keys()), DAMAGE_CONTROL_SCENARIOS)
        for key in DAMAGE_CONTROL_SCENARIOS:
            entry = damage_control[key]
            self.assertTrue(entry["title"])
            self.assertTrue(entry["urgency"])
            self.assertGreater(len(entry["steps"]), 0)

    def test_xss_payload_passthrough_safety(self) -> None:
        xss_text = (
            'Click <img src=x onerror=alert(1)> and <script>alert("xss")</script> '
            "to claim your prize at http://192.168.1.50/login?next=steal"
        )
        resp = self.client.post("/api/analyze", json={"content": xss_text})
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["analyzed_content"], xss_text)
        self._assert_valid_spans(data)

    def test_subject_only_submission_handled_cleanly(self) -> None:
        resp = self.client.post(
            "/api/analyze",
            json={
                "content": "",
                "subject": "URGENT: Wire transfer approval needed immediately",
                "sender": "CEO <ceo-office@gmail.com>",
                "reply_to": "wires@external-pay.xyz",
            },
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertTrue(data["analyzed_content"])
        self.assertGreaterEqual(data["risk_score"], 60)
        self._assert_valid_spans(data)

    def test_samples_end_to_end_risk_calibration(self) -> None:
        samples = self.client.get("/api/samples").get_json()["samples"]
        for sample in samples:
            resp = self.client.post(
                "/api/analyze",
                json={
                    "content": sample.get("content", ""),
                    "content_type": sample.get("content_type", "auto"),
                    "sender": sample.get("sender", ""),
                    "reply_to": sample.get("reply_to", ""),
                    "subject": sample.get("subject", ""),
                    "url": sample.get("url", ""),
                },
            )
            self.assertEqual(resp.status_code, 200, f"Sample failed: {sample['id']}")
            data = resp.get_json()
            if sample["expected_risk"] == "safe":
                self.assertLess(
                    data["risk_score"],
                    35,
                    f"Safe sample {sample['id']} scored too high: {data['risk_score']}",
                )
            else:
                self.assertGreaterEqual(
                    data["risk_score"],
                    60,
                    f"Scam sample {sample['id']} scored too low: {data['risk_score']}",
                )
            self._assert_valid_spans(data)

    def test_llm_enricher_offline_and_none_fallback(self) -> None:
        with patch.dict(os.environ, {}, clear=True):
            res_auto = enrich_with_llm("hello", {"risk_score": 10}, {"provider": "auto"})
            self.assertFalse(res_auto["enabled"])
            self.assertEqual(res_auto["provider"], "local-hybrid")
            self.assertIsNone(res_auto["model"])
            self.assertIsNone(res_auto["summary"])
            self.assertEqual(res_auto["nuance_notes"], [])

            res_none = enrich_with_llm(
                "hello", {"risk_score": 10}, {"provider": "none", "api_key": "secret-123456"}
            )
            self.assertFalse(res_none["enabled"])

    def test_llm_enricher_ollama_error_and_success_mock(self) -> None:
        with patch("engine.llm_enricher.requests.post", side_effect=OSError("connection refused")):
            res_err = enrich_with_llm(
                "suspicious link",
                {"risk_score": 80},
                {"provider": "ollama", "base_url": "http://127.0.0.1:11434"},
            )
            self.assertFalse(res_err["enabled"])
            self.assertEqual(res_err["provider"], "local-hybrid")

        mock_resp = MagicMock()
        mock_resp.raise_for_status.return_value = None
        mock_resp.json.return_value = {
            "message": {
                "content": '{"summary": "Strong urgency and spoofed domain cues.", "nuance_notes": ["Verify via official portal."]}'
            }
        }
        with patch("engine.llm_enricher.requests.post", return_value=mock_resp):
            res_ok = enrich_with_llm(
                "suspicious link",
                {"risk_score": 80},
                {"provider": "ollama", "model": "llama3.1"},
            )
            self.assertTrue(res_ok["enabled"])
            self.assertEqual(res_ok["provider"], "ollama")
            self.assertEqual(res_ok["model"], "llama3.1")
            self.assertIn("urgency", res_ok["summary"])
            self.assertEqual(res_ok["nuance_notes"], ["Verify via official portal."])

    def test_llm_enricher_secret_redaction_and_gemini_fallback(self) -> None:
        with patch.dict(os.environ, {"GEMINI_API_KEY": "AIzaSecretTestKey12345"}, clear=False):
            with patch(
                "engine.llm_enricher._call_gemini",
                return_value='{"summary": "Echoed AIzaSecretTestKey12345 leak check.", "nuance_notes": ["Do not share OTP."]}',
            ):
                res = enrich_with_llm("test", {"risk_score": 50}, {"provider": "auto"})
                self.assertTrue(res["enabled"])
                self.assertEqual(res["provider"], "gemini")
                self.assertNotIn("AIzaSecretTestKey12345", res["summary"])
                self.assertIn("[REDACTED]", res["summary"])

    def test_index_route_serves_frontend(self) -> None:
        with self.client.get("/") as resp:
            self.assertEqual(resp.status_code, 200)
            html = resp.get_data(as_text=True)
        self.assertIn("/static/styles.css", html)
        self.assertIn("/static/charts.js", html)
        self.assertIn("/static/app.js", html)

    def test_span_overlap_prefers_higher_severity_and_sorts(self) -> None:
        text = "Urgent verify your account at http://evil.xyz now"
        spans_src = {
            "spans": [
                {"start": 0, "end": 26, "text": text[0:26], "label": "Broad Medium", "severity": "medium", "reason": "m"},
                {"start": 7, "end": 18, "text": text[7:18], "label": "Inner Critical", "severity": "critical", "reason": "c"},
                {"start": 30, "end": 45, "text": text[30:45], "label": "URL High", "severity": "high", "reason": "h"},
                {"start": 0, "end": 10, "text": "WRONG_TEXT", "label": "Mismatch", "severity": "critical", "reason": "bad"},
                {"start": -1, "end": 5, "text": "x", "label": "OutOfBounds", "severity": "critical", "reason": "bad"},
            ]
        }
        merged = _merge_spans(text, spans_src, {}, {})
        self.assertEqual(len(merged), 2)
        self.assertEqual(merged[0]["label"], "Inner Critical")
        self.assertEqual(merged[1]["label"], "URL High")
        self.assertLessEqual(merged[0]["end"], merged[1]["start"])

    def test_findings_dedup_and_severity_ordering(self) -> None:
        src1 = {
            "findings": [
                {"id": "dup_id", "category": "url", "severity": "medium", "title": "Spoofed Domain", "explanation": "m", "evidence": "a"},
                {"id": "low_item", "category": "general", "severity": "low", "title": "Info Note", "explanation": "l", "evidence": "b"},
            ]
        }
        src2 = {
            "findings": [
                {"id": "dup_id", "category": "url", "severity": "critical", "title": "Spoofed Domain", "explanation": "c", "evidence": "a"},
                {"id": "other_id", "category": "email", "severity": "high", "title": "SPF Fail", "explanation": "h", "evidence": "spf=fail"},
            ]
        }
        merged = _merge_findings(src1, src2, {})
        self.assertEqual([f["severity"] for f in merged], ["critical", "high", "low"])
        self.assertEqual(len(merged), 3)

    def test_legitimate_safe_url_and_benign_financial_mention(self) -> None:
        r_url = self.client.post("/api/analyze", json={"content": "", "url": "https://www.ups.com/track"}).get_json()
        self.assertLess(r_url["risk_score"], 35)
        self.assertEqual(r_url["verdict_tier"], "safe")

        r_msg = self.client.post(
            "/api/analyze",
            json={"content": "Hi, I paid my Chase credit card bill this morning and got the confirmation."},
        ).get_json()
        self.assertLess(r_msg["risk_score"], 35)
        self.assertEqual(r_msg["primary_category"], "legitimate")

    def test_llm_enricher_openai_mock_and_non_string_resilience(self) -> None:
        with patch(
            "engine.llm_enricher._call_openai",
            return_value='```json\n{"summary": "Coercive wire request.", "nuance_notes": ["Verify via phone."]}\n```',
        ):
            res = enrich_with_llm(
                "wire money",
                {"risk_score": 85},
                {"provider": "openai", "api_key": "sk-test-key-987654", "model": "gpt-4o-mini"},
            )
            self.assertTrue(res["enabled"])
            self.assertEqual(res["provider"], "openai")
            self.assertEqual(res["model"], "gpt-4o-mini")
            self.assertEqual(res["summary"], "Coercive wire request.")

        res_direct = analyze_content(
            {"content": "See you at lunch tomorrow", "content_type": None, "url": 123, "llm_config": "invalid"}
        )
        self.assertLess(res_direct["risk_score"], 35)


if __name__ == "__main__":
    unittest.main()
