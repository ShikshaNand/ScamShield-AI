"""Channel forensics for SMS smishing, TRAI DLT headers, WhatsApp, UPI, APK, and Digital Arrest scams."""

from __future__ import annotations

import re

from engine.forensics import (
    _PROTECTIVE_PATTERNS,
    _make_span,
    _resolve_spans,
    _to_str,
)


# ---------------------------------------------------------------------------
# Module-level compiled patterns & lookup constants
# ---------------------------------------------------------------------------

_DLT_HEADER_RE = re.compile(r"^([A-Z]{2}-[A-Z0-9]{3,8})(?:-([STGP]))?$")
_DLT_INLINE_PREFIX_RE = re.compile(
    r"^\s*([A-Z]{2}-[A-Z0-9]{3,8}(?:-[STGP])?)\s*[:\-]\s+",
)
_DLT_CATEGORIES = {
    "S": "Service/Banking (-S)",
    "T": "Transactional (-T)",
    "G": "Government (-G)",
    "P": "Promotional (-P)",
}

_WA_BRACKET_LINE_RE = re.compile(
    r"^\s*\[(\d{1,2}[/-]\d{1,2}[/-]\d{2,4}),\s*\d{1,2}:\d{2}(?::\d{2})?(?:\s*[APap][Mm])?\]\s*([^:\n]{1,64}):\s*(.+)$",
    re.MULTILINE,
)
_WA_DASH_LINE_RE = re.compile(
    r"^\s*(\d{1,2}[/-]\d{1,2}[/-]\d{2,4}),\s*\d{1,2}:\d{2}(?::\d{2})?(?:\s*[APap][Mm])?\s*[-–]\s*([^:\n]{1,64}):\s*(.+)$",
    re.MULTILINE,
)
_FORWARDED_RE = re.compile(
    r"(?:(?:^|\n|\[|:\s*)\s*forwarded(?:\s+many\s+times)?(?:\s*\]|\s*$|\b)|\bforwarded\s+many\s+times\b)",
    re.IGNORECASE,
)

_PHONE_CANDIDATE_RE = re.compile(r"(\+?\d[\d\s\-().]{3,18}\d)")
_SHORTCODE_RE = re.compile(r"^\d{4,6}$")
_IN_PERSONAL_MOBILE_RE = re.compile(r"^(?:\+91)?[6-9]\d{9}$")
_COUNTRY_CODES = (
    "+855", "+880", "+234", "+254", "+971", "+977",
    "+91", "+92", "+62", "+84", "+63", "+65", "+60", "+61", "+86", "+44",
    "+1", "+7",
)
_HIGH_RISK_VOIP_CODES = frozenset({"+92", "+62", "+84", "+234", "+855", "+880", "+63", "+254"})

# UPI PSP suffixes (explicitly excludes @gmail.com, @chase.com, @proton.me, etc.)
_UPI_HANDLE_RE = re.compile(
    r"\b([A-Za-z0-9._-]{2,}@(?:okaxis|oksbi|okhdfcbank|okicici|ybl|ibl|axl|paytm|upi|apl|"
    r"kotak|fbl|icici|sbi|axisbank|waaxis|wahdfcbank|waicici|wasbi|jupiteraxis|sliceaxis|"
    r"barodampay|pingpay|indus|rbl|yesbank|hsbc|federal|idfcbank|bandhan|pnb|kbl|sib|cbin|"
    r"mahb|unionbank))\b",
    re.IGNORECASE,
)

_APK_DOUBLE_EXT_RE = re.compile(
    r"(?<![A-Za-z0-9_./\\-])([A-Za-z0-9_()\-]+\.(?:pdf|doc|docx|xls|xlsx|jpg|jpeg|png|txt|zip)\.(?:apk|xapk|aab))\b",
    re.IGNORECASE,
)
_APK_SINGLE_RE = re.compile(
    r"(?<![A-Za-z0-9_./\\-])([A-Za-z0-9_()\-]+\.(?:apk|xapk|aab))\b",
    re.IGNORECASE,
)
_APK_URL_RE = re.compile(r"https?://[^\s<>\"']+\.(?:apk|xapk|aab)(?:$|[/?#])", re.IGNORECASE)

_WHATSAPP_SIGNAL_RE = re.compile(
    r"\b(?:whatsapp|wa\.me|forwarded\s+many\s+times|group\s+invite|6[- ]digit\s+whatsapp)\b",
    re.IGNORECASE,
)
_SMS_SIGNAL_RE = re.compile(
    r"\b(?:sms|dlt|pan\s+kyc|e-?challan|fastag|pm-?kisan|bijli|electricity\s+(?:board|power|bill)|"
    r"dear\s+(?:sbi|hdfc|icici|axis|customer)|a/c\s+\*{2,}\d{2,4}|rs\.?\s*\d[\d,]*(?:\.\d{2})?\s+(?:debited|credited))\b",
    re.IGNORECASE,
)
_EMAIL_HEADER_START_RE = re.compile(
    r"^\s*(?:from|reply-to|return-path|authentication-results|received-spf)\s*:",
    re.IGNORECASE | re.MULTILINE,
)

_INSTITUTION_CLAIM_RE = re.compile(
    r"\b(?:sbi|state\s+bank|hdfc|icici|axis\s+bank|kotak|paytm|phonepe|npci|rbi|"
    r"chase|bank\s+of\s+america|wells\s+fargo|paypal|cbi|ncb|narcotics|police|"
    r"customs|cyber\s+cell|rto|parivahan|e-?challan|income\s+tax|uidai|aadhaar|"
    r"pm-?kisan|fastag|electricity\s+(?:board|officer|department)|bijli\s+vibhag|"
    r"india\s+post|delhivery|bluedart|usps|fedex|dhl|ups|trai|jio|airtel)\b",
    re.IGNORECASE,
)

# Archetype patterns
_UPI_PIN_TRAP_RE = re.compile(
    r"(?:(?:enter|type|input|put|confirm|share|dale|daale|bheje)\s+(?:your\s+|the\s+)?upi\s*pin\b[^.!?\n]*"
    r"(?:receive|get|accept|claim|credit|cashback|refund|prize|lena|lene|paise)|"
    r"(?:receive|accept|claim|get|credit)\s+(?:the\s+)?(?:[₹$]\s*\d[\d,]*|rs\.?\s*\d[\d,]*|money|payment|amount|refund|prize)[^.!?\n]{0,80}upi\s*pin|"
    r"upi\s*pin\s+(?:dale|daale|to\s+(?:receive|accept|claim|get))|"
    r"(?:scan|open)\s+(?:this\s+|the\s+)?qr\s*(?:code)?\s+(?:and\s+enter\s+(?:your\s+)?(?:upi\s*)?pin|to\s+(?:receive|accept|claim|get)\s+(?:[₹rs.]*\s*\d+|money|payment))|"
    r"(?:accept|approve)\s+(?:the\s+)?(?:upi\s+)?collect\s+request\s+to\s+(?:receive|get|claim))",
    re.IGNORECASE,
)
_UPI_PIN_MENTION_RE = re.compile(r"\bupi\s*pin\b", re.IGNORECASE)
_RECEIVE_MONEY_CONTEXT_RE = re.compile(
    r"\b(?:receive|claim|accept|collect)\s+(?:your\s+)?(?:[₹]|rs\.?|inr|payment|refund|cashback|prize|₹\s*\d)|\b(?:olx|quikr|buyer|marketplace)\b",
    re.IGNORECASE,
)

_DIGITAL_ARREST_EXPLICIT_RE = re.compile(r"\bdigital\s+arrest\b", re.IGNORECASE)
_LAW_ENFORCEMENT_ENTITY_RE = re.compile(
    r"\b(?:cbi|ncb|narcotics\s+(?:control\s+bureau|department)|mumbai\s+customs|delhi\s+police|"
    r"cyber\s+(?:crime|cell|police)|enforcement\s+directorate|trai|police\s+(?:station|officer|department)|"
    r"customs\s+(?:officer|department)|rbi\s+(?:officer|safe\s+custody))\b",
    re.IGNORECASE,
)
_ARREST_COERCION_CUE_RE = re.compile(
    r"\b(?:aadhaar\s+(?:linked|parcel|seized|misused)|parcel\s+(?:with|containing)\s+(?:drugs|mdma|contraband|passports)|"
    r"money\s+laundering|arrest\s+warrant|video\s+call|skype\s+(?:call|video)|whatsapp\s+video|"
    r"stay\s+on\s+(?:the\s+)?(?:line|video|camera)|camera\s+on\s+rakhe|verification\s+transfer|safe\s+custody\s+account)\b",
    re.IGNORECASE,
)

_PREPAID_TASK_RE = re.compile(
    r"\b(?:like\s+(?:youtube|instagram|tiktok)\s+videos?|subscribe\s+(?:youtube\s+)?channels?|"
    r"rate\s+hotels?|google\s+(?:maps\s+)?reviews?|telegram\s+(?:receptionist|manager|mentor|work\s+group)|"
    r"whatsapp\s+task|prepaid\s+task|vip\s+(?:task|merchant|withdrawal)|"
    r"ghar\s+baithe(?:\s+(?:roz|har\s+din))?(?:\s+[₹rs.]*\s*\d[\d,]*)?\s*kamay?e|"
    r"roz\s+[₹rs.]*\s*\d[\d,]+\s*kamay?e|recharge\s+(?:your\s+)?(?:workbench|vip|task)\s+(?:wallet|account))\b",
    re.IGNORECASE,
)

_UTILITY_DISCONNECT_SUBJECT_RE = re.compile(
    r"\b(?:electricity|power\s+(?:supply|connection)|bijli|gas\s+connection|mseb|bses|tata\s+power|discom)\b",
    re.IGNORECASE,
)
_UTILITY_CUT_CUE_RE = re.compile(
    r"\b(?:will\s+be\s+(?:disconnected|cut\s+off)|kat\s+(?:jayeg[ai]|di\s+jayegi)|"
    r"tonight\s+at\s+\d{1,2}[:.]?\d{0,2}\s*(?:pm)?|aaj\s+raat|previous\s+month\s+bill\s+not\s+updated|"
    r"contact\s+(?:our\s+)?(?:electricity\s+)?officer\s+immediately)\b",
    re.IGNORECASE,
)

_WA_6DIGIT_HIJACK_RE = re.compile(
    r"(?:(?:sent|forwarded)\s+(?:you\s+)?(?:a\s+)?(?:6[- ]digit|whatsapp)\s+(?:verification\s+|registration\s+)?code[^.!?\n]{0,60}(?:by\s+mistake|accidentally|please\s+(?:send|forward|share))|"
    r"(?:send|forward|share|give|tell|read\s+back)\s+(?:me\s+)?(?:the\s+|your\s+)?6[- ]digit\s+(?:whatsapp\s+)?(?:verification|registration)?\s*code)",
    re.IGNORECASE,
)

_FAMILY_EMERGENCY_OPENER_RE = re.compile(
    r"\b(?:hi\s+(?:mom|mum|dad|papa|mummy)|hey\s+(?:mom|mum|dad)|"
    r"(?:lost|dropped|broke)\s+my\s+(?:old\s+)?phone|(?:this\s+is\s+)?my\s+new\s+(?:whatsapp\s+)?number)\b",
    re.IGNORECASE,
)
_FAMILY_URGENT_MONEY_RE = re.compile(
    r"\b(?:urgent(?:ly)?\s+(?:need|transfer|send)|pay\s+(?:a\s+|this\s+)?bill|send\s+(?:me\s+)?(?:money|₹|\$|rs\.?)|"
    r"hospital\s+emergency|stuck\s+and\s+need|bank\s+app\s+isn't\s+working|transfer\s+to\s+this\s+(?:account|upi))\b",
    re.IGNORECASE,
)

_KYC_BLOCK_LURE_RE = re.compile(
    r"\b(?:pan\s*(?:kyc)?\s+(?:update|expired|blocked|suspended|pending)|"
    r"account\s+(?:will\s+be\s+|has\s+been\s+)?blocked|block\s+ho\s+jayeg[ai]|"
    r"rto\s+e-?challan|fastag\s+(?:kyc|blocked|suspended)|pm-?kisan|sim\s+(?:will\s+be\s+)?blocked|"
    r"turant\s+(?:pan|kyc|update))\b",
    re.IGNORECASE,
)

_LOCAL_IMPERSONATION_CONTEXT_RE = re.compile(
    r"\b(?:hr\s+(?:manager|recruiter|team)|part-?time\s+job|earn\s+[₹$]|ghar\s+baithe|"
    r"mumbai\s+customs|delhi\s+police|cbi|ncb|aadhaar|sbi|hdfc|rbi|parcel|customs|mom|dad|new\s+number)\b",
    re.IGNORECASE,
)


def _extract_upi_handles(text: str) -> list[str]:
    seen: set[str] = set()
    handles: list[str] = []
    for m in _UPI_HANDLE_RE.finditer(text):
        h = m.group(1)
        if h.lower() not in seen:
            seen.add(h.lower())
            handles.append(h)
    return handles


def _extract_apk_mentions(text: str) -> list[tuple[str, int, int]]:
    results: list[tuple[str, int, int]] = []
    seen_lower: set[str] = set()
    double_ranges: list[tuple[int, int]] = []

    for m in _APK_DOUBLE_EXT_RE.finditer(text):
        double_ranges.append((m.start(1), m.end(1)))
        name = m.group(1)
        if name.lower() not in seen_lower:
            seen_lower.add(name.lower())
            results.append((name, m.start(1), m.end(1)))

    for m in _APK_SINGLE_RE.finditer(text):
        s, e = m.start(1), m.end(1)
        if any(ds <= s and e <= de for ds, de in double_ranges):
            continue
        name = m.group(1)
        if name.lower() not in seen_lower:
            seen_lower.add(name.lower())
            results.append((name, s, e))

    return results


def _classify_sender(raw_sender: str) -> tuple[str, str | None, str | None]:
    """Return (sender_type, dlt_category, country_code) for a messaging sender string."""
    s = raw_sender.strip()
    if not s or "@" in s:
        return "unknown", None, None

    dlt_m = _DLT_HEADER_RE.match(s)
    if dlt_m:
        suffix = dlt_m.group(2)
        return "dlt_header", _DLT_CATEGORIES.get(suffix, "Standard DLT"), None

    phone_m = _PHONE_CANDIDATE_RE.search(s)
    if phone_m:
        compact = re.sub(r"[\s\-().]", "", phone_m.group(1))
        if _SHORTCODE_RE.match(compact):
            return "shortcode", None, None

        country_code: str | None = None
        for cc in _COUNTRY_CODES:
            if compact.startswith(cc):
                country_code = cc
                break

        if _IN_PERSONAL_MOBILE_RE.match(compact):
            return "personal_mobile", None, country_code
        if country_code and country_code != "+91":
            return "international_number", None, country_code
        if compact.startswith("+"):
            return "international_number", None, country_code
        if len(compact) == 10 and compact.isdigit():
            return "personal_mobile", None, None
        if len(compact) >= 7 and compact.isdigit():
            return "personal_mobile", None, None

    return "alphanumeric", None, None


def _parse_chat_turns(text: str) -> list[tuple[str, str, int, int]]:
    """Extract exported WhatsApp chat turns as (sender, body, start, end)."""
    turns: list[tuple[str, str, int, int]] = []
    for regex in (_WA_BRACKET_LINE_RE, _WA_DASH_LINE_RE):
        for m in regex.finditer(text):
            turns.append((m.group(2).strip(), m.group(3).strip(), m.start(2), m.end(2)))
    turns.sort(key=lambda item: item[2])
    return turns


def _protective_ranges(text: str) -> list[tuple[int, int]]:
    ranges: list[tuple[int, int]] = []
    for pat, _, _ in _PROTECTIVE_PATTERNS:
        for m in pat.finditer(text):
            ranges.append((m.start(), m.end()))
    return ranges


def _inside_any(s: int, e: int, ranges: list[tuple[int, int]]) -> bool:
    return any(rs <= s and e <= re_ for rs, re_ in ranges)


def analyze_messaging_channel(text: str, sender: str = "", content_type: str = "auto") -> dict:
    """Analyze SMS and WhatsApp messages/chats for DLT vs mobile spoofing, UPI/APK/Task/Digital Arrest scams."""
    text = _to_str(text)
    explicit_sender = _to_str(sender).strip()
    ctype = _to_str(content_type).strip().lower() or "auto"

    chat_turns = _parse_chat_turns(text)
    chat_message_count = len(chat_turns)
    forwarded_flag = bool(_FORWARDED_RE.search(text))
    upi_handles = _extract_upi_handles(text)
    apk_tuples = _extract_apk_mentions(text)
    apk_mentions = [t[0] for t in apk_tuples]
    has_apk_url = bool(_APK_URL_RE.search(text))

    # Infer sender from DLT inline prefix or exported WhatsApp turns when param omitted
    inferred_sender = ""
    dlt_inline = _DLT_INLINE_PREFIX_RE.match(text)
    if dlt_inline:
        inferred_sender = dlt_inline.group(1)
    elif chat_turns:
        for turn_sender, _, _, _ in chat_turns:
            if turn_sender.lower() not in ("you", "me"):
                inferred_sender = turn_sender
                break

    raw_sender = explicit_sender or inferred_sender
    sender_type, dlt_category, country_code = _classify_sender(raw_sender)

    # Check if any exported chat participant uses a high-risk foreign VoIP number
    chat_foreign_match: tuple[str, str, int, int] | None = None
    for turn_sender, _, ts, te in chat_turns:
        _, _, t_cc = _classify_sender(turn_sender)
        if t_cc in _HIGH_RISK_VOIP_CODES:
            chat_foreign_match = (turn_sender, t_cc, ts, te)
            if not country_code:
                country_code = t_cc
            break

    has_email_headers = bool(_EMAIL_HEADER_START_RE.search(text))
    has_wa_cues = bool(chat_turns or forwarded_flag or _WHATSAPP_SIGNAL_RE.search(text))
    has_sms_cues = bool(
        sender_type in ("dlt_header", "shortcode")
        or _SMS_SIGNAL_RE.search(text)
        or _UTILITY_DISCONNECT_SUBJECT_RE.search(text)
    )

    if ctype == "whatsapp":
        detected_platform = "whatsapp"
        is_messaging_like = True
    elif ctype == "sms":
        detected_platform = "sms"
        is_messaging_like = True
    elif ctype in ("email", "url") and not has_wa_cues:
        detected_platform = "none"
        is_messaging_like = False
    elif has_wa_cues:
        detected_platform = "whatsapp"
        is_messaging_like = True
    elif has_sms_cues and not has_email_headers:
        detected_platform = "sms"
        is_messaging_like = True
    elif ctype == "message" or (
        not has_email_headers
        and (
            sender_type in ("personal_mobile", "international_number", "alphanumeric")
            or bool(upi_handles)
            or bool(apk_mentions)
            or has_apk_url
            or bool(_DIGITAL_ARREST_EXPLICIT_RE.search(text))
        )
    ):
        detected_platform = "sms" if sender_type == "dlt_header" else "chat"
        is_messaging_like = True
    else:
        detected_platform = "none"
        is_messaging_like = False

    if is_messaging_like and chat_message_count == 0 and text.strip():
        chat_message_count = 1

    claims_institution = bool(_INSTITUTION_CLAIM_RE.search(text))
    sender_spoof_suspected = bool(
        claims_institution
        and sender_type in ("personal_mobile", "international_number")
    )
    if (
        not sender_spoof_suspected
        and claims_institution
        and sender_type == "alphanumeric"
        and _KYC_BLOCK_LURE_RE.search(text)
        and dlt_category is None
    ):
        sender_spoof_suspected = True

    prot_ranges = _protective_ranges(text)
    scam_archetypes: list[str] = []
    findings: list[dict] = []
    raw_spans: list[dict] = []
    score = 0

    def _add_archetype(
        name: str,
        finding_id: str,
        sev: str,
        title: str,
        explanation: str,
        evidence: str,
        points: int,
        span_matches: list[tuple[int, int, str]] | None = None,
    ) -> None:
        nonlocal score
        if name not in scam_archetypes:
            scam_archetypes.append(name)
        score += points
        findings.append({
            "id": finding_id,
            "category": "messaging_forensics",
            "severity": sev,
            "title": title,
            "explanation": explanation,
            "evidence": evidence,
        })
        if span_matches:
            span_sev = sev if sev in ("critical", "high", "medium") else "medium"
            for s, e, lbl in span_matches:
                sp = _make_span(text, s, e, lbl, span_sev, explanation)
                if sp:
                    raw_spans.append(sp)

    # 1. UPI Collect / PIN Receive Trap
    upi_trap_m = _UPI_PIN_TRAP_RE.search(text)
    upi_pin_m = _UPI_PIN_MENTION_RE.search(text)
    is_upi_trap = False
    if upi_trap_m and not _inside_any(upi_trap_m.start(), upi_trap_m.end(), prot_ranges):
        is_upi_trap = True
        span_hits = [(upi_trap_m.start(), upi_trap_m.end(), "UPI PIN Receive Trap")]
        ev = upi_trap_m.group(0)
    elif (
        upi_pin_m
        and not _inside_any(upi_pin_m.start(), upi_pin_m.end(), prot_ranges)
        and _RECEIVE_MONEY_CONTEXT_RE.search(text)
    ):
        is_upi_trap = True
        span_hits = [(upi_pin_m.start(), upi_pin_m.end(), "UPI PIN Receive Trap")]
        ev = upi_pin_m.group(0)
    else:
        span_hits = []
        ev = ""

    if is_upi_trap:
        _add_archetype(
            "UPI Collect / PIN Receive Trap",
            "msg_upi_pin_trap",
            "critical",
            "UPI Collect / PIN Receive Scam",
            "Asks you to enter your UPI PIN or scan a QR code to 'receive' money. UPI PIN is ONLY used to authorize outgoing debits, never incoming payments.",
            ev,
            75,
            span_hits,
        )

    # 2. Malicious APK Sideload / OTP Stealer
    if apk_tuples or has_apk_url:
        apk_ev = ", ".join(apk_mentions) if apk_mentions else "Direct .apk package link"
        apk_spans = [(s, e, "Malicious APK File") for _, s, e in apk_tuples]
        _add_archetype(
            "Malicious APK Sideload / OTP Stealer",
            "msg_malicious_apk",
            "critical",
            "Malicious .APK Sideload / OTP Stealer Lure",
            f"Promotes sideloading an Android installer package ({apk_ev}), which commonly steals SMS OTPs, banking credentials, and device contacts.",
            apk_ev,
            80,
            apk_spans,
        )

    # 3. Digital Arrest / Fake Law Enforcement Video Call
    da_explicit = _DIGITAL_ARREST_EXPLICIT_RE.search(text)
    le_match = _LAW_ENFORCEMENT_ENTITY_RE.search(text)
    coercion_match = _ARREST_COERCION_CUE_RE.search(text)
    if da_explicit or (le_match and coercion_match):
        da_spans: list[tuple[int, int, str]] = []
        if da_explicit:
            da_spans.append((da_explicit.start(), da_explicit.end(), "Digital Arrest Scam"))
        if le_match:
            da_spans.append((le_match.start(), le_match.end(), "Fake Law Enforcement"))
        if coercion_match:
            da_spans.append((coercion_match.start(), coercion_match.end(), "Video-Call / Parcel Coercion"))
        ev_parts = [text[s:e] for s, e, _ in da_spans[:2]]
        _add_archetype(
            "Digital Arrest / Fake Law Enforcement Video Call",
            "msg_digital_arrest",
            "critical",
            "Digital Arrest / Fake Law Enforcement Scam",
            "Threatens 'digital arrest', Aadhaar-linked drug parcels, or Skype/WhatsApp video interrogation. Real police, CBI, and customs NEVER conduct interrogations or demand verification transfers over video calls.",
            "; ".join(ev_parts),
            80,
            da_spans,
        )

    # 4. WhatsApp Prepaid Task / Review Scam
    task_matches = list(_PREPAID_TASK_RE.finditer(text))
    if task_matches:
        t_spans = [(m.start(), m.end(), "Prepaid Task Scam") for m in task_matches[:3]]
        _add_archetype(
            "WhatsApp Prepaid Task / Review Scam",
            "msg_whatsapp_task_scam",
            "high",
            "WhatsApp / Telegram Prepaid Task Scam",
            "Offers inflated daily pay for liking videos or rating hotels before trapping victims into prepaid 'VIP task' deposits.",
            task_matches[0].group(0),
            65,
            t_spans,
        )

    # 5. SMS Utility / Electricity Disconnection Scam
    util_subj = _UTILITY_DISCONNECT_SUBJECT_RE.search(text)
    util_cut = _UTILITY_CUT_CUE_RE.search(text)
    if util_subj and util_cut:
        u_spans = [
            (util_subj.start(), util_subj.end(), "Utility Disconnection Lure"),
            (util_cut.start(), util_cut.end(), "Tonight Cut-Off Threat"),
        ]
        _add_archetype(
            "SMS Utility / Electricity Disconnection Scam",
            "msg_electricity_disconnection",
            "critical",
            "Fake Utility / Electricity Disconnection SMS",
            "Threatens immediate tonight power disconnection unless you call a personal mobile number or install remote-support software.",
            f"{util_subj.group(0)} ... {util_cut.group(0)}",
            75,
            u_spans,
        )

    # 6. SMS Mobile-Sender Institution Spoof
    kyc_m = _KYC_BLOCK_LURE_RE.search(text)
    if sender_spoof_suspected and (detected_platform == "sms" or kyc_m is not None or sender_type == "personal_mobile"):
        sev = "critical" if (kyc_m or apk_tuples or has_apk_url or upi_handles) else "high"
        pts = 70 if sev == "critical" else 55
        s_spans = [(kyc_m.start(), kyc_m.end(), "KYC / Block Spoof")] if kyc_m else []
        _add_archetype(
            "SMS Mobile-Sender Institution Spoof",
            "msg_mobile_sender_spoof",
            sev,
            f"Institution Impersonation from {sender_type.replace('_', ' ').title()} ({raw_sender})",
            f"Message claims to represent a bank, utility, or government authority but originates from '{raw_sender}' instead of an official registered DLT header (e.g., AX-HDFCBK-S).",
            raw_sender,
            pts,
            s_spans,
        )

    # 7. WhatsApp 6-Digit Account Hijack Trap
    hijack_m = _WA_6DIGIT_HIJACK_RE.search(text)
    if hijack_m and not _inside_any(hijack_m.start(), hijack_m.end(), prot_ranges):
        _add_archetype(
            "WhatsApp 6-Digit Account Hijack Trap",
            "msg_wa_code_hijack",
            "critical",
            "WhatsApp 6-Digit Account Hijack Attempt",
            "Tricks you into forwarding your 6-digit SMS/WhatsApp registration OTP so an attacker can take over your account.",
            hijack_m.group(0),
            78,
            [(hijack_m.start(), hijack_m.end(), "Account Hijack Code Request")],
        )

    # 8. Foreign VoIP Impersonation
    if country_code in _HIGH_RISK_VOIP_CODES and _LOCAL_IMPERSONATION_CONTEXT_RE.search(text):
        voip_spans = (
            [(chat_foreign_match[2], chat_foreign_match[3], f"Foreign VoIP ({country_code})")]
            if chat_foreign_match
            else []
        )
        _add_archetype(
            "Foreign VoIP Impersonation",
            "msg_foreign_voip",
            "high",
            f"Foreign Country-Code Impersonation ({country_code})",
            f"Sender uses foreign country code {country_code} while claiming to be a local recruiter, official agency, or domestic contact.",
            raw_sender or (chat_foreign_match[0] if chat_foreign_match else country_code),
            55,
            voip_spans,
        )

    # 9. Impersonation Emergency Money Request ("Hi Mom new number")
    fam_open = _FAMILY_EMERGENCY_OPENER_RE.search(text)
    fam_money = _FAMILY_URGENT_MONEY_RE.search(text)
    if fam_open and fam_money:
        _add_archetype(
            "Impersonation Emergency Money Request",
            "msg_family_emergency_impersonation",
            "high",
            "New-Number Family / Friend Money Impersonation",
            "Claims to be a relative or friend messaging from a new number with an urgent payment or transfer request.",
            f"{fam_open.group(0)} / {fam_money.group(0)}",
            65,
            [
                (fam_open.start(), fam_open.end(), "New-Number Pretext"),
                (fam_money.start(), fam_money.end(), "Urgent Payment Request"),
            ],
        )

    # Ensure zero score on verified DLT service alerts & benign chats with no archetypes
    if not scam_archetypes:
        messaging_risk_score = 0
    else:
        bonus = max(0, (len(scam_archetypes) - 1) * 10)
        messaging_risk_score = max(0, min(100, int(score + bonus)))

    return {
        "is_messaging_like": bool(is_messaging_like),
        "detected_platform": detected_platform,
        "messaging_risk_score": messaging_risk_score,
        "sender_profile": {
            "raw_sender": raw_sender,
            "sender_type": sender_type,
            "dlt_category": dlt_category,
            "country_code": country_code,
            "sender_spoof_suspected": bool(sender_spoof_suspected),
            "upi_handles": upi_handles,
            "apk_mentions": apk_mentions,
            "chat_message_count": int(chat_message_count),
            "forwarded_flag": bool(forwarded_flag),
        },
        "scam_archetypes": scam_archetypes,
        "findings": findings,
        "spans": _resolve_spans(text, raw_spans),
    }
