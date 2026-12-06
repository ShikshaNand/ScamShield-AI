"""Explainable risk narration, tailored prevention guidance, educational cards, and 5-stage recovery triage."""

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

_KNOWLEDGE_CATALOG: dict[str, dict[str, str]] = {
    "upi_pin_trap": {
        "id": "upi_pin_trap",
        "title": "UPI PIN = Send Money Only (Never to Receive)",
        "tag": "UPI / Payments",
        "how_it_works": "Buyers or fake support agents send a UPI Collect request or QR code claiming you must enter your UPI PIN to receive a refund, prize, or marketplace payment.",
        "attacker_goal": "Trick you into authorizing an instant outgoing debit from your linked bank account.",
        "golden_rule": "Incoming UPI transfers NEVER require entering a UPI PIN or scanning a QR code—only outgoing payments do.",
    },
    "apk_sideload": {
        "id": "apk_sideload",
        "title": "Fake .APK Wedding, Bank & E-Challan Traps",
        "tag": "Mobile Malware",
        "how_it_works": "Attackers send innocent-looking Android files (e.g., Wedding_Invitation.apk, SBI_Rewardz.apk, RTO_Challan.apk) over WhatsApp or SMS instead of official app stores.",
        "attacker_goal": "Install background spyware that silently reads SMS OTPs, banking logins, and accessibility permissions.",
        "golden_rule": "Never install .apk/.xapk files shared in chats or SMS links—always use Google Play Protect / official bank apps.",
    },
    "digital_arrest": {
        "id": "digital_arrest",
        "title": "'Digital Arrest' Is Always a Scam",
        "tag": "Fake Law Enforcement",
        "how_it_works": "Scammers posing as Police, CBI, NCB, or Mumbai Customs claim your Aadhaar-linked parcel holds drugs and keep you isolated on a Skype or WhatsApp video call.",
        "attacker_goal": "Panic you into transferring life savings into a fake 'RBI safe custody' or 'verification' bank account.",
        "golden_rule": "Real police, CBI, and courts NEVER interrogate suspects or demand bail/verification transfers over WhatsApp or Skype video calls.",
    },
    "dlt_sms_spoof": {
        "id": "dlt_sms_spoof",
        "title": "TRAI DLT Headers vs Personal Mobile Numbers",
        "tag": "SMS Forensics",
        "how_it_works": "Fraudsters text urgent PAN KYC block alerts or power-cut warnings from ordinary 10-digit mobile numbers or foreign VoIP numbers.",
        "attacker_goal": "Make you call a scammer-controlled mobile line or tap a credential-stealing link.",
        "golden_rule": "Legitimate Indian banks and utilities send alerts from registered DLT headers (like AX-HDFCBK-S or VM-SBIBNK-S), never random 10-digit mobile numbers.",
    },
    "utility_sms": {
        "id": "utility_sms",
        "title": "Tonight Power-Disconnection SMS Scams",
        "tag": "Utility Smishing",
        "how_it_works": "An urgent SMS claims your electricity will be disconnected tonight at 9:30 PM due to an unupdated previous bill and tells you to call a personal phone number.",
        "attacker_goal": "Steer you onto a phone call where they demand AnyDesk/TeamViewer remote access or a bogus UPI fee.",
        "golden_rule": "Verify utility bills strictly inside your official electricity board portal or UPI biller history—never call numbers texted in cut-off alerts.",
    },
    "whatsapp_task": {
        "id": "whatsapp_task",
        "title": "WhatsApp Prepaid Task & Review Traps",
        "tag": "Task Scam",
        "how_it_works": "Unknown or foreign (+92/+62) numbers offer ₹3,000–₹8,000 daily for liking YouTube videos or rating hotels, paying small sums first before demanding prepaid 'VIP task' deposits.",
        "attacker_goal": "Lock larger and larger deposits behind fake 'workbench withdrawal fees' until the group vanishes.",
        "golden_rule": "Legitimate employers never ask workers to deposit money or USDT to unlock task commissions.",
    },
    "whatsapp_hijack": {
        "id": "whatsapp_hijack",
        "title": "6-Digit WhatsApp Code Account Hijack",
        "tag": "Account Takeover",
        "how_it_works": "An attacker triggers a WhatsApp SMS login code to your phone and asks you to forward the 6-digit code claiming it was sent 'by mistake'.",
        "attacker_goal": "Register your WhatsApp account on their own device to impersonate you and scam your contacts.",
        "golden_rule": "Never share a 6-digit registration OTP with anyone, and enable WhatsApp Two-Step Verification PIN in Settings.",
    },
    "url_spoof": {
        "id": "url_spoof",
        "title": "Subdomain & Lookalike Domain Traps",
        "tag": "URL Phishing",
        "how_it_works": "Phishing sites place trusted names before a dot (like paypal.com.verify-login.top) or swap letters (paypa1, rnicrosoft, Cyrillic homoglyphs) to fool quick glances.",
        "attacker_goal": "Capture your login password, card PIN, or crypto wallet recovery seed phrase on a clone page.",
        "golden_rule": "Read the domain immediately to the left of the first single '/' (e.g., verify-login.top)—that is the true owner.",
    },
    "email_bec": {
        "id": "email_bec",
        "title": "BEC Wire Spoofs & Reply-To Redirects",
        "tag": "Email / BEC",
        "how_it_works": "Attackers spoof an executive's display name on a freemail or lookalike domain, fail SPF/DKIM/DMARC, or set Reply-To to an external inbox while demanding urgent secrecy.",
        "attacker_goal": "Divert vendor wires, payroll deposits, or gift cards—or trigger malware via double extensions like .pdf.exe.",
        "golden_rule": "Always verify any bank, routing, or urgent wire instruction via a live voice callback to a previously known number.",
    },
    "remote_access": {
        "id": "remote_access",
        "title": "Why Scammers Demand AnyDesk or TeamViewer",
        "tag": "Remote Takeover",
        "how_it_works": "Fake bank fraud agents or tech support claim your device is hacked or a transfer must be reversed, telling you to install AnyDesk/TeamViewer/Quick Assist.",
        "attacker_goal": "Take live remote control of your screen, transfer bank funds while masking your display, and steal OTPs.",
        "golden_rule": "No legitimate bank, utility, or government agent will ever ask you to install screen-sharing software.",
    },
    "safe_dlt_habits": {
        "id": "safe_dlt_habits",
        "title": "Reading Official Bank & DLT Security Notices",
        "tag": "Safe Habits",
        "how_it_works": "Authentic bank alerts use verified DLT headers (ending in -S for Service or -T for Transactional) and clearly state they never ask for PINs, OTPs, or UPI PINs.",
        "attacker_goal": "Benign security reminders help you recognize real alerts without panicking.",
        "golden_rule": "Even on safe notices, always open your bank's official app or call the helpline on the back of your card to verify unexpected alerts.",
    },
    "safe_verify_habits": {
        "id": "safe_verify_habits",
        "title": "The Out-of-Band Verification Golden Rule",
        "tag": "Safe Habits",
        "how_it_works": "Scammers rely on keeping you inside the thread they control (one link, one phone number, or one urgent chat).",
        "attacker_goal": "Breaking out of their thread to check an independent bookmark or official app neutralizes nearly all phishing attempts.",
        "golden_rule": "Keep phishing-resistant 2FA/passkeys active, enable WhatsApp Two-Step PIN, and verify unusual requests independently.",
    },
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
    messaging_report: dict,
) -> dict:
    """Distill structured forensic flags across URL, email, messaging, and social channels."""
    urls = url_report.get("urls") or []
    header_summary = email_report.get("header_summary") or {}
    tactics = social_report.get("tactics_radar") or {}
    protective_signals = social_report.get("protective_signals") or []
    sender_profile = messaging_report.get("sender_profile") or {}
    scam_archetypes = list(messaging_report.get("scam_archetypes") or [])

    text_blob = " ".join(
        f"{f.get('id', '')} {f.get('title', '')} {f.get('explanation', '')} {f.get('evidence', '')}"
        for f in findings
    ).lower()
    arch_blob = " ".join(scam_archetypes).lower()

    brands = _dedup_preserve(
        [str(u["impersonated_brand"]).title() for u in urls if u.get("impersonated_brand")]
    )
    dangerous_attachments = list(header_summary.get("dangerous_attachments") or [])
    apk_mentions = list(sender_profile.get("apk_mentions") or [])
    upi_handles = list(sender_profile.get("upi_handles") or [])

    return {
        "brands": brands,
        "brand_phrase": ", ".join(brands[:2]) if brands else "a trusted organization",
        "url_risk": int(url_report.get("url_risk_score", 0) or 0),
        "email_risk": int(email_report.get("email_risk_score", 0) or 0),
        "messaging_risk": int(messaging_report.get("messaging_risk_score", 0) or 0),
        "social_risk": int(social_report.get("social_risk_score", 0) or 0),
        "detected_platform": str(messaging_report.get("detected_platform") or "none"),
        "is_messaging_like": bool(messaging_report.get("is_messaging_like")),
        "sender_profile": sender_profile,
        "scam_archetypes": scam_archetypes,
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
        "dangerous_attachments": dangerous_attachments,
        "apk_mentions": apk_mentions,
        "upi_handles": upi_handles,
        "has_apk": bool(apk_mentions) or "apk" in arch_blob or "apk" in text_blob,
        "has_upi_trap": "upi" in arch_blob or "upi pin" in text_blob,
        "has_digital_arrest": "digital arrest" in arch_blob or "digital arrest" in text_blob,
        "has_utility_sms": "utility" in arch_blob or "electricity" in text_blob or "bijli" in text_blob,
        "has_task_scam": "task" in arch_blob or "prepaid task" in text_blob,
        "has_wa_hijack": "6-digit" in arch_blob or "hijack" in arch_blob,
        "has_mobile_sender_spoof": bool(sender_profile.get("sender_spoof_suspected")) or "mobile-sender" in arch_blob,
        "has_foreign_voip": "foreign voip" in arch_blob,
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


def _select_knowledge_cards(tier: str, ctx: dict) -> list[dict[str, str]]:
    """Select 2 to 4 crisp educational Know-This-Scam cards tailored to the analysis."""
    keys: list[str] = []

    if tier == "safe":
        if ctx["sender_profile"].get("sender_type") == "dlt_header" or ctx["protective_signals"]:
            keys.append("safe_dlt_habits")
        keys.append("safe_verify_habits")
        if ctx["detected_platform"] == "whatsapp":
            keys.append("whatsapp_hijack")
        elif ctx["detected_platform"] == "sms":
            keys.append("dlt_sms_spoof")
        for fallback in ("safe_dlt_habits", "url_spoof"):
            if len(keys) >= 2:
                break
            if fallback not in keys:
                keys.append(fallback)
        return [dict(_KNOWLEDGE_CATALOG[k]) for k in keys[:3]]

    if ctx["has_upi_trap"]:
        keys.append("upi_pin_trap")
    if ctx["has_apk"]:
        keys.append("apk_sideload")
    if ctx["has_digital_arrest"]:
        keys.append("digital_arrest")
    if ctx["has_utility_sms"]:
        keys.append("utility_sms")
    if ctx["has_mobile_sender_spoof"] or ctx["detected_platform"] == "sms":
        keys.append("dlt_sms_spoof")
    if ctx["has_task_scam"]:
        keys.append("whatsapp_task")
    if ctx["has_wa_hijack"]:
        keys.append("whatsapp_hijack")
    if ctx["has_remote_access"]:
        keys.append("remote_access")
    if ctx["has_email_spoof"] or ctx["has_wire_bec"] or ctx["dangerous_attachments"]:
        keys.append("email_bec")
    if ctx["has_url_threat"] or ctx["brands"]:
        keys.append("url_spoof")

    # Deduplicate and keep 2..4 cards
    deduped: list[str] = []
    for k in keys:
        if k not in deduped:
            deduped.append(k)
    if len(deduped) < 2:
        for fallback in ("url_spoof", "safe_verify_habits"):
            if fallback not in deduped:
                deduped.append(fallback)
    return [dict(_KNOWLEDGE_CATALOG[k]) for k in deduped[:4]]


def _build_executive_summary(tier: str, risk_score: int, primary_category: str, ctx: dict, findings: list[dict]) -> str:
    cat_label = _CATEGORY_HUMAN.get(primary_category, "suspicious message")

    if tier == "safe":
        dlt_cat = ctx["sender_profile"].get("dlt_category")
        if dlt_cat and ctx["protective_signals"]:
            return (
                f"Risk Score {risk_score}/100 ({_TIER_LABELS['safe']}): Originated from a verified TRAI DLT header "
                f"({dlt_cat}) with protective security reminders and zero malicious links or harvesting traps. "
                "Continue verifying unexpected alerts directly inside your official app or helpline."
            )
        if ctx["protective_signals"]:
            return (
                f"Risk Score {risk_score}/100 ({_TIER_LABELS['safe']}): No malicious URLs, spoofed headers, "
                "or coercive harvesting tactics were found, and the message includes legitimate protective security cues. "
                "Even benign-looking reminders should still be verified independently via your official app or card helpline."
            )
        return (
            f"Risk Score {risk_score}/100 ({_TIER_LABELS['safe']}): Automated URL, header, messaging, and psychological "
            "forensics found no high-confidence scam indicators in this content. Continue following standard "
            "verification habits before sharing sensitive information."
        )

    drivers: list[str] = []
    if ctx["scam_archetypes"]:
        drivers.append(ctx["scam_archetypes"][0])
    if ctx["brands"]:
        drivers.append(f"suspected impersonation of {ctx['brand_phrase']}")
    if ctx["has_auth_fail"] or ctx["reply_to_mismatch"]:
        drivers.append("spoofed email authentication or Reply-To routing")
    if ctx["dangerous_attachments"] or ctx["apk_mentions"]:
        pkg = (ctx["apk_mentions"] or ctx["dangerous_attachments"])[0]
        drivers.append(f"dangerous package/attachment ({pkg})")
    if ctx["has_remote_access"]:
        drivers.append("remote-desktop takeover demands")
    if ctx["has_upi_trap"] or ctx["has_gift_card"] or ctx["has_crypto"] or ctx["has_wire_bec"]:
        drivers.append("high-risk payment, UPI PIN, or wire redirection")
    if ctx["has_url_threat"] and not ctx["brands"]:
        drivers.append("deceptive or obfuscated links")
    if not drivers and findings:
        drivers.append(findings[0].get("title", "multiple social-engineering cues").lower())

    driver_str = "; ".join(_dedup_preserve(drivers, limit=3)) if drivers else "multiple behavioral and forensic anomalies"
    tier_text = _TIER_LABELS.get(tier, _TIER_LABELS["caution"])
    return (
        f"Risk Score {risk_score}/100 ({tier_text}): This submission exhibits strong indicators of a {cat_label}, "
        f"driven by {driver_str}. Do not interact with links, .apk/attachments, or payment/PIN/OTP requests until verified out-of-band."
    )


def _build_why_risky(tier: str, findings: list[dict], ctx: dict) -> list[str]:
    if tier == "safe":
        bullets: list[str] = []
        if ctx["sender_profile"].get("sender_type") == "dlt_header":
            bullets.append(
                f"Verified SMS sender format: {ctx['sender_profile'].get('raw_sender')} ({ctx['sender_profile'].get('dlt_category')})."
            )
        if ctx["protective_signals"]:
            bullets.append(f"Protective cue detected: {ctx['protective_signals'][0]}.")
        if ctx["url_risk"] == 0:
            bullets.append("No lookalike domains, risky TLDs, raw IP links, or deceptive link-masking detected.")
        if ctx["email_risk"] == 0 and ctx["messaging_risk"] == 0:
            bullets.append("No SPF/DKIM/DMARC failures, mobile-sender institution spoofs, .apk payloads, or UPI traps detected.")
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
            "Do NOT share one-time verification codes (OTP), PINs, UPI PINs, or passwords with anyone—even if a follow-up caller claims to be support.",
            "Do NOT bypass official apps or typed bookmarks if a future message suddenly introduces urgency, .apk downloads, or payment links.",
        ]

    actions: list[str] = []
    if ctx["has_upi_trap"]:
        actions.append("Do NOT enter your UPI PIN, approve unexpected UPI Collect requests, or scan QR codes to 'receive' money—UPI PIN only sends money out.")
    if ctx["has_apk"]:
        actions.append("Do NOT download or install .apk/.xapk files shared over WhatsApp or SMS—sideloaded apps silently harvest SMS OTPs and banking logins.")
    if ctx["has_digital_arrest"]:
        actions.append("Do NOT stay on WhatsApp/Skype 'interrogation' video calls or transfer funds to any 'safe custody' / 'verification' account.")
    if ctx["has_remote_access"]:
        actions.append("Do NOT install, open, or share session codes for AnyDesk, TeamViewer, Quick Assist, or any remote-access tool.")
    if ctx["has_wa_hijack"]:
        actions.append("Do NOT forward or read back any 6-digit WhatsApp or SMS registration code—doing so hands your account to the attacker.")
    if ctx["has_task_scam"]:
        actions.append("Do NOT deposit money, USDT, or UPI top-ups to unlock prepaid 'VIP tasks' or withdraw fake job commissions.")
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
        return [
            "If you need to review an account alert, open your official banking/service app directly or type its known official website address.",
            "Keep phishing-resistant multi-factor authentication (authenticator app, passkey, and WhatsApp Two-Step Verification PIN) active.",
            "If anything about an alert feels unexpected (e.g., an unrequested OTP or UPI alert), call the official helpline on the back of your card.",
        ]

    steps: list[str] = []
    if ctx["brands"]:
        steps.append(
            f"Open your official {ctx['brand_phrase']} app or manually type its known official web address to check your account status independently."
        )
    else:
        steps.append("Verify the claim through an independent, trusted channel—such as the phone number on the back of your bank card or your company directory.")

    if ctx["has_digital_arrest"]:
        steps.append("Disconnect the video call immediately and report the caller at cybercrime.gov.in or by dialing India's 1930 Cybercrime Helpline (or local police / IC3).")
    if ctx["has_apk"] or ctx["has_mobile_sender_spoof"] or ctx["has_utility_sms"] or ctx["detected_platform"] in ("sms", "whatsapp"):
        steps.append(
            "Report spam/fraud numbers via Sanchar Saathi Chakshu (sancharsaathi.gov.in), TRAI DND 1909, or WhatsApp Report & Block—and enable WhatsApp Two-Step Verification."
        )
    if ctx["has_wire_bec"] or ctx["reply_to_mismatch"] or ctx["has_email_spoof"]:
        steps.append("For any invoice, payroll, or bank-detail change, confirm verbally by calling the requester at a previously known trusted phone number.")
    if ctx["has_remote_access"]:
        steps.append("End any phone call or chat session claiming your device is infected or needs a 'support refund' immediately.")
    if ctx["dangerous_attachments"]:
        steps.append("Delete or quarantine the message without downloading attachments; if received on a work computer, notify your IT security team.")
    if ctx["has_lure"] or ctx["has_task_scam"]:
        steps.append("Exit and block the chat/group immediately—legitimate employers and lotteries never require prepaid deposits or wallet connections.")

    steps.append("Preserve screenshots and sender details, report fraud to 1930 / cybercrime.gov.in or FTC/IC3 (reportfraud.ftc.gov / ic3.gov), and block the sender.")
    return _dedup_preserve(steps, limit=6)


def _build_verification_checklist(tier: str, ctx: dict) -> list[dict]:
    if tier == "safe":
        return [
            {
                "id": "confirm_expected",
                "label": "Confirm you expected this alert or chat",
                "detail": "If you did not trigger a login or payment, review recent activity directly inside your official app.",
            },
            {
                "id": "check_sender_format",
                "label": "Verify sender header vs personal mobile number",
                "detail": "Real Indian banks send SMS from registered DLT headers (like AX-HDFCBK-S), not ordinary 10-digit mobile numbers.",
            },
            {
                "id": "guard_otp",
                "label": "Keep OTPs, UPI PINs, and passwords private",
                "detail": "Never enter a UPI PIN to receive money and never share 6-digit codes over phone, WhatsApp, or SMS.",
            },
        ]

    checklist: list[dict] = [
        {
            "id": "out_of_band",
            "label": "Verify out-of-band using an official app or card helpline",
            "detail": "Call the number on the back of your card, utility bill, or company directory—never a number inside the suspicious message.",
        },
        {
            "id": "inspect_domain",
            "label": "Check exact root domain spelling and TLD",
            "detail": "Look past display names and subdomains (e.g., paypal.com.verify.top belongs to verify.top, not paypal.com).",
        },
    ]
    if ctx["is_messaging_like"]:
        checklist.append({
            "id": "check_dlt_sender",
            "label": "Check SMS DLT header or foreign VoIP country code",
            "detail": "Banks/utilities use registered DLT headers (-S/-T/-G), never +91 personal mobiles or +92/+62 foreign WhatsApp numbers.",
        })
    if ctx["has_upi_trap"] or ctx["has_apk"]:
        checklist.append({
            "id": "check_upi_apk",
            "label": "Confirm zero UPI PIN receive traps or .apk installs",
            "detail": "Receiving money never requires your UPI PIN, and legitimate banks/invites never arrive as .apk files.",
        })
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
        "label": "Pause on urgency, fear, digital arrest, or secrecy demands",
        "detail": "Scammers fabricate deadlines, fake police video calls, and isolation rules so you act before verifying.",
    })
    return checklist[:6]


def _build_damage_control(ctx: dict) -> dict:
    brand = ctx["brand_phrase"]
    pay_focus: list[str] = []
    if ctx["has_upi_trap"] or ctx["upi_handles"]:
        pay_focus.append(
            "Call your bank's fraud hotline AND dial 1930 immediately (or file at cybercrime.gov.in) within the golden hour to freeze the recipient UPI/bank account."
        )
    if ctx["has_wire_bec"]:
        pay_focus.append("Contact your bank's wire/fraud desk immediately to request an urgent wire recall or ACH freeze.")
    if ctx["has_gift_card"]:
        pay_focus.append("Keep card receipts and immediately contact the gift-card issuer's fraud line (e.g., Apple, Google, Steam) to flag compromised codes.")
    if ctx["has_crypto"]:
        pay_focus.append("If you signed a wallet approval or exposed a seed phrase, move remaining funds to a brand-new hardware/software wallet at once and revoke token approvals.")
    if not pay_focus:
        pay_focus.append(
            "Call your bank/UPI provider's emergency fraud line immediately and dial 1930 / file at cybercrime.gov.in (or FTC reportfraud.ftc.gov / FBI ic3.gov) to freeze transfers."
        )

    clicked_steps = [
        "Close the browser tab immediately without submitting forms, enabling notifications, or downloading any file.",
        "Clear browser cache/cookies for that site and inspect your Downloads folder to ensure nothing auto-downloaded (especially .apk, .exe, .iso, .lnk, .hta, or .js files).",
        "Run an updated antivirus / Google Play Protect scan and ensure your browser and OS are patched.",
    ]
    if ctx["has_apk"]:
        clicked_steps.append(
            "If an .apk file was downloaded and installed: turn on Airplane Mode immediately to stop SMS OTP theft, uninstall the app from Settings > Apps (disable Device Admin/Accessibility first if blocked), and freeze bank/UPI access from a clean device."
        )
    else:
        clicked_steps.append(
            "If an attachment or download was opened, disconnect from the network and proceed to credential/device containment."
        )

    return {
        "viewed_only": {
            "title": "Only Viewed or Read the Message",
            "urgency": "Low",
            "steps": [
                "Your device and accounts are generally safe if you did not click links, reply, install .apk/attachments, or share codes.",
                "Do not reply or call back—even 'STOP' replies confirm an active number to bulk scammers.",
                "Report and block the sender (WhatsApp Report & Block, Sanchar Saathi Chakshu, or TRAI DND 1909) and delete the message.",
            ],
        },
        "clicked_link": {
            "title": "Clicked a Link or Downloaded a File",
            "urgency": "Moderate",
            "steps": clicked_steps,
        },
        "entered_credentials": {
            "title": "Entered Password, UPI Details, or WhatsApp Code",
            "urgency": "High",
            "steps": [
                f"Using a known-clean device and official app/bookmark, immediately change your password for {brand} and any account reusing that password.",
                "Log out all active sessions ('Sign out of all devices' / WhatsApp Linked Devices) and enable authenticator-app MFA or WhatsApp Two-Step Verification PIN.",
                "If a 6-digit WhatsApp code was shared, re-register your phone number in WhatsApp immediately to kick the attacker off and warn contacts.",
                "Inspect email/bank settings for unauthorized forwarding rules, linked UPI IDs, or recovery addresses; freeze credit if SSN/Aadhaar/PAN/card details were entered.",
            ],
        },
        "shared_otp_or_paid": {
            "title": "Shared OTP / UPI PIN or Sent Money / Gift Cards / Crypto",
            "urgency": "Immediate / Critical",
            "steps": pay_focus + [
                "If you shared an OTP or entered your UPI PIN, lock mobile/net banking and block UPI immediately via your bank's official 24x7 emergency helpline.",
                "Notify your mobile carrier to guard against SIM-swap attacks if your phone number and OTPs were targeted.",
                "Preserve screenshots, UTR/transaction IDs, UPI handles, headers, and call logs to file with 1930 / cybercrime.gov.in, FTC/IC3, and your bank dispute team.",
            ],
        },
        "installed_remote_app": {
            "title": "Installed .APK Malware or Remote-Access App (AnyDesk / TeamViewer)",
            "urgency": "Immediate / Critical",
            "steps": [
                "Turn on Airplane Mode / disconnect Wi-Fi and unplug Ethernet immediately to sever remote control and block SMS OTP exfiltration.",
                "Uninstall AnyDesk, TeamViewer, UltraViewer, Quick Assist, or any sideloaded .apk app (revoke Accessibility/Device Admin permissions in Settings if needed).",
                "From a SEPARATE clean device, immediately freeze bank accounts/UPI, change banking and email passwords, and dial 1930 / bank fraud support if unauthorized debits occurred.",
                "Run a full offline malware scan—or back up essential photos and perform a factory reset / clean OS reinstall if an .apk spyware payload was granted permissions.",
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
    messaging_report: dict | None = None,
) -> dict:
    """Build tailored executive explanation, Know-This-Scam cards, prevention steps, checklist, and 5-stage recovery triage."""
    tier = verdict_tier if verdict_tier in _TIER_LABELS else "caution"
    score = max(0, min(100, int(risk_score or 0)))
    findings = list(findings or [])
    url_report = dict(url_report or {})
    email_report = dict(email_report or {})
    social_report = dict(social_report or {})
    messaging_report = dict(messaging_report or {})

    ctx = _extract_threat_context(
        primary_category, findings, url_report, email_report, social_report, messaging_report
    )

    return {
        "executive_summary": _build_executive_summary(tier, score, primary_category, ctx, findings),
        "why_risky_bullets": _build_why_risky(tier, findings, ctx),
        "do_not_actions": _build_do_not_actions(tier, ctx),
        "safe_next_steps": _build_safe_next_steps(tier, ctx),
        "verification_checklist": _build_verification_checklist(tier, ctx),
        "knowledge_cards": _select_knowledge_cards(tier, ctx),
        "damage_control": _build_damage_control(ctx),
    }
