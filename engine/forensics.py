"""Forensic analyzers for URLs, RFC-822 email headers, and social engineering tactics."""

from __future__ import annotations

from email.utils import parseaddr
import math
import re
import unicodedata
from urllib.parse import unquote, urlsplit


# ---------------------------------------------------------------------------
# Shared helpers & domain intelligence
# ---------------------------------------------------------------------------

_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}

_TWO_LEVEL_PUBLIC_SUFFIXES = frozenset({
    "co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk", "net.uk",
    "com.au", "net.au", "org.au", "gov.au", "edu.au",
    "co.nz", "org.nz", "gov.nz",
    "co.in", "net.in", "org.in", "gov.in", "ac.in",
    "co.jp", "ne.jp", "or.jp", "go.jp",
    "com.br", "net.br", "org.br", "gov.br",
    "com.mx", "org.mx", "gob.mx",
    "com.cn", "net.cn", "org.cn", "gov.cn",
    "com.tw", "com.hk", "com.sg", "com.my", "com.ph",
    "co.za", "com.tr", "co.kr", "com.ar", "com.pl", "co.id",
})

# 50+ high-value brands across banking, tech, shipping, crypto, retail, and gov
BRAND_OFFICIAL_DOMAINS: dict[str, frozenset[str]] = {
    # Banking / Payments / Finance
    "paypal": frozenset({"paypal.com", "paypal.me", "paypalobjects.com"}),
    "chase": frozenset({"chase.com", "jpmorganchase.com", "jpmorgan.com"}),
    "bankofamerica": frozenset({"bankofamerica.com", "bofa.com", "ml.com"}),
    "wellsfargo": frozenset({"wellsfargo.com", "wf.com"}),
    "citibank": frozenset({"citi.com", "citibank.com", "citigroup.com"}),
    "citi": frozenset({"citi.com", "citibank.com", "citigroup.com"}),
    "capitalone": frozenset({"capitalone.com"}),
    "americanexpress": frozenset({"americanexpress.com", "aexp.com", "amex.com"}),
    "amex": frozenset({"americanexpress.com", "aexp.com", "amex.com"}),
    "discover": frozenset({"discover.com", "discovercard.com"}),
    "usbank": frozenset({"usbank.com"}),
    "hsbc": frozenset({"hsbc.com", "hsbc.co.uk", "us.hsbc.com"}),
    "barclays": frozenset({"barclays.co.uk", "barclays.com", "barclaycardus.com"}),
    "santander": frozenset({"santander.com", "santander.co.uk", "santanderbank.com"}),
    "venmo": frozenset({"venmo.com"}),
    "zelle": frozenset({"zellepay.com"}),
    "cashapp": frozenset({"cash.app", "squareup.com", "block.xyz"}),
    "stripe": frozenset({"stripe.com"}),
    "wise": frozenset({"wise.com", "transferwise.com"}),
    "revolut": frozenset({"revolut.com"}),
    "fidelity": frozenset({"fidelity.com"}),
    "schwab": frozenset({"schwab.com"}),
    "intuit": frozenset({"intuit.com", "turbotax.intuit.com", "quickbooks.intuit.com"}),
    "turbotax": frozenset({"turbotax.com", "turbotax.intuit.com", "intuit.com"}),
    # Tech / Cloud / Social / Telecom
    "microsoft": frozenset({
        "microsoft.com", "live.com", "outlook.com", "office.com",
        "office365.com", "microsoftonline.com", "azure.com", "msn.com", "bing.com",
    }),
    "google": frozenset({
        "google.com", "gmail.com", "youtube.com", "googleapis.com", "g.co", "withgoogle.com",
    }),
    "apple": frozenset({"apple.com", "icloud.com", "me.com"}),
    "icloud": frozenset({"icloud.com", "apple.com"}),
    "amazon": frozenset({
        "amazon.com", "amazon.co.uk", "amazon.de", "amazon.ca", "amazon.in", "amzn.to",
    }),
    "facebook": frozenset({"facebook.com", "fb.com", "meta.com", "messenger.com"}),
    "instagram": frozenset({"instagram.com", "meta.com"}),
    "whatsapp": frozenset({"whatsapp.com", "wa.me", "meta.com"}),
    "netflix": frozenset({"netflix.com"}),
    "spotify": frozenset({"spotify.com"}),
    "adobe": frozenset({"adobe.com"}),
    "dropbox": frozenset({"dropbox.com"}),
    "docusign": frozenset({"docusign.com", "docusign.net"}),
    "zoom": frozenset({"zoom.us", "zoom.com"}),
    "slack": frozenset({"slack.com"}),
    "linkedin": frozenset({"linkedin.com", "lnkd.in"}),
    "github": frozenset({"github.com", "github.io"}),
    "cloudflare": frozenset({"cloudflare.com"}),
    "verizon": frozenset({"verizon.com", "vzw.com"}),
    "tmobile": frozenset({"t-mobile.com", "tmobile.com"}),
    "xfinity": frozenset({"xfinity.com", "comcast.com"}),
    # Shipping / Logistics
    "ups": frozenset({"ups.com"}),
    "fedex": frozenset({"fedex.com"}),
    "usps": frozenset({"usps.com"}),
    "dhl": frozenset({"dhl.com", "dhl.de", "dhl.co.uk"}),
    "royalmail": frozenset({"royalmail.com"}),
    # Crypto / Web3
    "coinbase": frozenset({"coinbase.com"}),
    "binance": frozenset({"binance.com", "binance.us"}),
    "kraken": frozenset({"kraken.com"}),
    "metamask": frozenset({"metamask.io"}),
    "ledger": frozenset({"ledger.com"}),
    "trezor": frozenset({"trezor.io"}),
    "trustwallet": frozenset({"trustwallet.com"}),
    "blockchain": frozenset({"blockchain.com"}),
    # Retail
    "walmart": frozenset({"walmart.com"}),
    "target": frozenset({"target.com"}),
    "bestbuy": frozenset({"bestbuy.com"}),
    "ebay": frozenset({"ebay.com", "ebay.co.uk"}),
    "costco": frozenset({"costco.com"}),
    # Government
    "irs": frozenset({"irs.gov"}),
    "hmrc": frozenset({"gov.uk", "hmrc.gov.uk"}),
    "ssa": frozenset({"ssa.gov"}),
    "medicare": frozenset({"medicare.gov"}),
    # Indian & Global Banking, Payments, Telecom, Logistics, Gov & Messaging
    "sbi": frozenset({"onlinesbi.sbi", "sbi.co.in"}),
    "hdfc": frozenset({"hdfcbank.com", "hdfc.com"}),
    "icici": frozenset({"icicibank.com", "icici.com"}),
    "axisbank": frozenset({"axisbank.com", "axisbank.co.in"}),
    "kotak": frozenset({"kotak.com", "kotakbank.com"}),
    "paytm": frozenset({"paytm.com", "paytmbank.com"}),
    "phonepe": frozenset({"phonepe.com"}),
    "npci": frozenset({"npci.org.in", "bhimupi.org.in"}),
    "indiapost": frozenset({"indiapost.gov.in"}),
    "delhivery": frozenset({"delhivery.com"}),
    "bluedart": frozenset({"bluedart.com"}),
    "jio": frozenset({"jio.com"}),
    "airtel": frozenset({"airtel.in", "airtel.com"}),
    "uidai": frozenset({"uidai.gov.in", "myaadhaar.uidai.gov.in"}),
    "parivahan": frozenset({"parivahan.gov.in", "echallan.parivahan.gov.in"}),
    "incometax": frozenset({"incometax.gov.in", "incometaxindia.gov.in"}),
    "irctc": frozenset({"irctc.co.in", "irctc.com"}),
    "flipkart": frozenset({"flipkart.com"}),
    "telegram": frozenset({"telegram.org", "t.me"}),
}

_ALL_OFFICIAL_DOMAINS: frozenset[str] = frozenset().union(*BRAND_OFFICIAL_DOMAINS.values())

_RISKY_TLDS = frozenset({
    "xyz", "top", "click", "zip", "mov", "icu", "buzz", "tk", "work",
    "loan", "rest", "ml", "ga", "cf", "gq", "cfd", "sbs", "cam", "lol",
    "monster", "quest",
})

_URL_SHORTENERS = frozenset({
    "bit.ly", "tinyurl.com", "t.co", "rb.gy", "cutt.ly", "is.gd",
    "ow.ly", "shorturl.at", "tiny.cc", "t.ly", "buff.ly", "rebrand.ly",
    "v.gd", "goo.gl",
})

_FREEMAIL_DOMAINS = frozenset({
    "gmail.com", "googlemail.com", "yahoo.com", "ymail.com", "outlook.com",
    "hotmail.com", "live.com", "aol.com", "icloud.com", "me.com",
    "proton.me", "protonmail.com", "mail.com", "gmx.com", "yandex.com",
    "zoho.com", "fastmail.com",
})

_AUTH_BILLING_KEYWORDS = (
    "login", "signin", "sign-in", "log-in", "verify", "verification", "auth",
    "authenticate", "account", "password", "passwd", "billing", "payment",
    "wallet", "checkout", "bank", "card", "otp", "pin", "update", "security",
    "confirm", "suspend", "unlock", "reactivate", "recovery", "seed",
    "mnemonic", "kyc", "claim", "airdrop", "webscr", "credential", "reset",
    "connect-wallet", "invoice",
)

# Visual homoglyph map (Cyrillic, Greek, accented, mathematical confusables -> ASCII)
_CONFUSABLES_MAP: dict[str, str] = {
    # Cyrillic
    "\u0430": "a", "\u0410": "a",
    "\u0432": "b", "\u0412": "b",
    "\u0435": "e", "\u0415": "e",
    "\u0451": "e", "\u0401": "e",
    "\u0454": "e", "\u0404": "e",
    "\u0437": "3", "\u0417": "3",
    "\u0456": "i", "\u0406": "i",
    "\u0457": "i", "\u0407": "i",
    "\u0458": "j", "\u0408": "j",
    "\u043a": "k", "\u041a": "k",
    "\u043c": "m", "\u041c": "m",
    "\u043d": "h", "\u041d": "h",
    "\u043e": "o", "\u041e": "o",
    "\u0440": "p", "\u0420": "p",
    "\u0441": "c", "\u0421": "c",
    "\u0442": "t", "\u0422": "t",
    "\u0443": "y", "\u0423": "y",
    "\u0445": "x", "\u0425": "x",
    "\u0455": "s", "\u0405": "s",
    "\u0501": "d", "\u0500": "d",
    "\u04bb": "h", "\u04ba": "h",
    "\u04cf": "l", "\u04c0": "l",
    # Greek
    "\u03b1": "a", "\u0391": "a",
    "\u03b2": "b", "\u0392": "b",
    "\u03b5": "e", "\u0395": "e",
    "\u03b6": "z", "\u0396": "z",
    "\u03b7": "n", "\u0397": "h",
    "\u03b9": "i", "\u0399": "i",
    "\u03ba": "k", "\u039a": "k",
    "\u03bc": "m", "\u039c": "m",
    "\u03bd": "v", "\u039d": "n",
    "\u03bf": "o", "\u039f": "o",
    "\u03c1": "p", "\u03a1": "p",
    "\u03c4": "t", "\u03a4": "t",
    "\u03c5": "u", "\u03a5": "y",
    "\u03c7": "x", "\u03a7": "x",
    # Extended Latin confusables
    "\u0131": "i",  # dotless i
    "\u0142": "l",  # l with stroke
    "\u00f8": "o",  # o with stroke
    "\u0111": "d",  # d with stroke
    "\u00df": "ss",
}

_BRAND_SCAM_SUFFIXES = (
    "login", "signin", "verify", "verification", "security", "secure", "alert",
    "support", "help", "helpdesk", "account", "accounts", "update", "billing",
    "payment", "payments", "pay", "wallet", "parcel", "tracking", "track",
    "delivery", "express", "refund", "refunds", "tax", "claim", "reward",
    "rewards", "rewardz", "portal", "online", "bank", "service", "services",
    "center", "centre", "auth", "recovery", "confirm", "official", "team",
    "desk", "care", "id", "card", "cloud", "store", "app", "apk", "protect",
    "kyc", "pan", "challan", "echallan", "fastag", "upi", "subsidy", "kisan",
    "aadhaar", "bill", "power",
)

# Common English words that are also brands: require exact token or scam affix (no raw substring match)
_AMBIGUOUS_WORD_BRANDS = frozenset({
    "chase", "apple", "target", "stripe", "slack", "discover", "ledger",
    "wise", "meta", "zoom", "ups", "irs", "citi", "amex", "hsbc",
    "ebay", "etsy", "usps", "dhl", "ssa", "hmrc", "tmobile",
    "sbi", "jio", "hdfc", "npci",
})

_COMMON_BARE_TLDS = frozenset({
    "com", "net", "org", "co", "io", "info", "biz", "me", "us", "uk", "de",
    "ca", "au", "fr", "nl", "ru", "cn", "cc", "tv", "app", "dev", "gov",
    "edu", "ly", "gy", "gd", "to", "at", "be", "ch", "it", "es", "in", "sbi",
}) | _RISKY_TLDS

_CODE_OR_DOC_EXTENSIONS = frozenset({
    "js", "py", "css", "html", "htm", "json", "xml", "md", "txt", "csv",
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "png", "jpg",
    "jpeg", "gif", "svg", "webp", "mp3", "mp4", "wav", "exe", "scr",
    "iso", "hta", "vbs", "bat", "lnk", "ps1", "msi", "yaml", "yml",
    "apk", "xapk", "aab", "dmg",
})

_DANGEROUS_EXTENSIONS = frozenset({
    "exe", "scr", "iso", "hta", "vbs", "vbe", "bat", "cmd", "lnk", "ps1",
    "wsf", "msi", "pif", "jar", "img", "apk", "xapk", "aab", "dmg",
})


def _to_str(value: object) -> str:
    if value is None:
        return ""
    return value if isinstance(value, str) else str(value)


def _get_etld_plus_one(domain: str) -> tuple[str, str]:
    """Return (registered_domain, tld) for a lowercase hostname."""
    host = domain.strip(".").lower()
    if not host:
        return "", ""
    # Raw IPv4 / IPv6
    if _is_ip_address(host):
        return host, ""
    parts = [p for p in host.split(".") if p]
    if len(parts) < 2:
        return host, ""
    tld = parts[-1]
    last_two = f"{parts[-2]}.{parts[-1]}"
    if last_two in _TWO_LEVEL_PUBLIC_SUFFIXES and len(parts) >= 3:
        return f"{parts[-3]}.{last_two}", tld
    return last_two, tld


def _is_ip_address(host: str) -> bool:
    h = host.strip("[]")
    if ":" in h and all(c in "0123456789abcdefABCDEF:" for c in h):
        return True
    parts = h.split(".")
    if len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
        return True
    return False


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if abs(len(a) - len(b)) > 2:
        return abs(len(a) - len(b))
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[-1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _normalize_confusables(text: str) -> str:
    """Fold Unicode confusables and diacritics into lowercase ASCII."""
    out: list[str] = []
    for ch in text:
        mapped = _CONFUSABLES_MAP.get(ch)
        if mapped is not None:
            out.append(mapped)
            continue
        decomp = unicodedata.normalize("NFKD", ch)
        for d in decomp:
            if unicodedata.category(d) == "Mn":
                continue
            out.append(_CONFUSABLES_MAP.get(d, d))
    return "".join(out).lower()


def _leet_variants(token: str) -> set[str]:
    """Generate leet-decoded variants (`0->o`, `1->l|i`, `rn->m`, `vv->w`)."""
    base = (
        token.lower()
        .replace("0", "o")
        .replace("3", "e")
        .replace("4", "a")
        .replace("5", "s")
        .replace("6", "g")
        .replace("7", "t")
        .replace("8", "b")
        .replace("@", "a")
        .replace("$", "s")
    )
    variants = {
        base.replace("1", "l"),
        base.replace("1", "i"),
    }
    expanded: set[str] = set()
    for v in variants:
        expanded.add(v)
        if "rn" in v:
            expanded.add(v.replace("rn", "m"))
        if "vv" in v:
            expanded.add(v.replace("vv", "w"))
    return expanded


def _decode_punycode_label(label: str) -> str:
    if not label.lower().startswith("xn--"):
        return label
    try:
        return label.encode("ascii").decode("idna")
    except Exception:
        return label


def _brand_matches_official(brand: str, etld1: str) -> bool:
    return etld1 in BRAND_OFFICIAL_DOMAINS.get(brand, frozenset())


def _detect_brand_impersonation(
    domain: str, path_and_query: str = "", userinfo: str = ""
) -> tuple[str | None, list[str]]:
    """Detect brand impersonation via homoglyphs, leet skeletons, typosquatting, or subdomains."""
    if not domain or _is_ip_address(domain):
        return None, []

    raw_labels = [lbl for lbl in domain.lower().split(".") if lbl]
    if not raw_labels:
        return None, []

    etld1, _ = _get_etld_plus_one(domain)
    if etld1 in _ALL_OFFICIAL_DOMAINS:
        # Check if raw labels contain non-ASCII homoglyphs or punycode hiding as an official domain
        has_non_ascii = any(ord(ch) > 127 for ch in domain)
        has_puny = any(lbl.startswith("xn--") for lbl in raw_labels)
        if not has_non_ascii and not has_puny:
            return None, []

    # Decode punycode + fold confusables per label
    decoded_labels = [_decode_punycode_label(lbl) for lbl in raw_labels]
    folded_labels = [_normalize_confusables(lbl) for lbl in decoded_labels]
    folded_domain = ".".join(folded_labels)
    folded_etld1, _ = _get_etld_plus_one(folded_domain)

    # Number of labels belonging to eTLD+1
    etld1_label_count = len(folded_etld1.split(".")) if folded_etld1 else 2
    subdomain_labels = folded_labels[:-etld1_label_count] if len(folded_labels) > etld1_label_count else []
    sld_label = folded_labels[-etld1_label_count] if len(folded_labels) >= etld1_label_count else folded_labels[0]

    # Split SLD on hyphens into word tokens
    sld_tokens = [t for t in sld_label.split("-") if t]
    sub_tokens = [t for lbl in subdomain_labels for t in lbl.split("-") if t]

    # 1. Exact homoglyph/punycode spoof of an official domain (e.g., pаypal.com -> paypal.com)
    if folded_etld1 in _ALL_OFFICIAL_DOMAINS and etld1 not in _ALL_OFFICIAL_DOMAINS:
        for brand, official_set in BRAND_OFFICIAL_DOMAINS.items():
            if folded_etld1 in official_set:
                return brand, ["homoglyph_spoof"]

    # 2. Brand-in-subdomain (e.g., paypal.com.verify-login.top or chase-secure.evil.xyz)
    for brand in BRAND_OFFICIAL_DOMAINS:
        if _brand_matches_official(brand, etld1):
            continue
        allow_sub = len(brand) >= 5 and brand not in _AMBIGUOUS_WORD_BRANDS
        for lbl in subdomain_labels:
            for var in _leet_variants(lbl):
                if var == brand or (allow_sub and brand in var):
                    return brand, ["brand_in_subdomain"]
        for tok in sub_tokens:
            for var in _leet_variants(tok):
                if var == brand:
                    return brand, ["brand_in_subdomain"]

    # 3. Leet / typosquat / token impersonation on registered domain label (SLD)
    for brand in sorted(BRAND_OFFICIAL_DOMAINS, key=len, reverse=True):
        if _brand_matches_official(brand, etld1):
            continue
        allow_sub = len(brand) >= 5 and brand not in _AMBIGUOUS_WORD_BRANDS

        # Direct SLD or hyphen-token match via leet/digraph skeleton
        for var in _leet_variants(sld_label):
            if var == brand:
                flag = "homoglyph_or_leet_spoof" if var != sld_label or any(ord(c) > 127 for c in domain) else "brand_impersonation"
                return brand, [flag]
            if allow_sub and brand in var:
                return brand, ["brand_impersonation"]
            for suf in _BRAND_SCAM_SUFFIXES:
                if var.startswith(brand + suf) or var.endswith(suf + brand):
                    return brand, ["brand_impersonation"]

        for tok in sld_tokens:
            for var in _leet_variants(tok):
                if var == brand:
                    flag = "homoglyph_or_leet_spoof" if var != tok else "brand_impersonation"
                    return brand, [flag]

        # Edit distance checks against SLD and individual tokens (brands len >= 5 to avoid 3-4 letter FPs)
        if len(brand) >= 5:
            max_dist = 1 if len(brand) <= 7 else 2
            candidates = [sld_label] + [t for t in sld_tokens if len(t) >= 4]
            for cand in candidates:
                for var in _leet_variants(cand):
                    if abs(len(var) - len(brand)) <= 2 and abs(len(var) - len(brand)) <= max_dist:
                        dist = _levenshtein(var, brand)
                        if 0 < dist <= max_dist:
                            # Require same first letter or length >= 6 to cut unrelated dictionary matches
                            if dist == 1 and (var[0] == brand[0] or len(brand) >= 6):
                                return brand, ["typosquatting"]
                            if dist == 2 and var[0] == brand[0] and len(brand) >= 8:
                                return brand, ["typosquatting"]

    # 4. Brand in URL path or '@' userinfo on an unrelated domain (e.g., https://paypal.com@evil.xyz)
    lower_path = f"{userinfo} {path_and_query}".lower().strip()
    if lower_path:
        for brand, official_set in BRAND_OFFICIAL_DOMAINS.items():
            if _brand_matches_official(brand, etld1):
                continue
            for official_dom in official_set:
                if official_dom in lower_path:
                    return brand, ["brand_in_path"]

    return None, []


def _risk_level_from_score(score: int) -> str:
    if score >= 75:
        return "critical"
    if score >= 50:
        return "high_risk"
    if score >= 25:
        return "caution"
    return "safe"


def _make_span(text: str, start: int, end: int, label: str, severity: str, reason: str) -> dict | None:
    """Create a validated Span dict ensuring strict offset invariants."""
    if not text or start < 0 or end <= start or end > len(text):
        return None
    sev = severity if severity in ("critical", "high", "medium") else "medium"
    snippet = text[start:end]
    if not snippet:
        return None
    return {
        "start": start,
        "end": end,
        "text": snippet,
        "label": label,
        "severity": sev,
        "reason": reason,
    }


def _resolve_spans(text: str, raw_spans: list[dict]) -> list[dict]:
    """Verify, deduplicate, sort, and resolve overlapping spans cleanly."""
    valid: list[dict] = []
    for sp in raw_spans:
        start = sp.get("start", -1)
        end = sp.get("end", -1)
        if (
            isinstance(start, int)
            and isinstance(end, int)
            and 0 <= start < end <= len(text)
            and text[start:end] == sp.get("text")
        ):
            valid.append(sp)

    valid.sort(key=lambda s: (s["start"], -_SEVERITY_RANK.get(s["severity"], 0), -(s["end"] - s["start"])))
    resolved: list[dict] = []
    for sp in valid:
        if not resolved:
            resolved.append(sp)
            continue
        prev = resolved[-1]
        if sp["start"] < prev["end"]:
            # Keep higher-severity (or longer if tied) span
            prev_rank = (_SEVERITY_RANK.get(prev["severity"], 0), prev["end"] - prev["start"])
            curr_rank = (_SEVERITY_RANK.get(sp["severity"], 0), sp["end"] - sp["start"])
            if curr_rank > prev_rank:
                resolved[-1] = sp
        else:
            resolved.append(sp)
    return resolved


# ---------------------------------------------------------------------------
# 1. URL Forensics
# ---------------------------------------------------------------------------

_HTML_ANCHOR_RE = re.compile(
    r"""<a\b[^>]*?\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))[^>]*>(.*?)</a>""",
    re.IGNORECASE | re.DOTALL,
)
_SCHEME_OR_WWW_URL_RE = re.compile(
    r"""(?<![A-Za-z0-9_])((?:https?://|www\.)[^\s<>"'\)\]]+)""",
    re.IGNORECASE,
)
_BARE_IP_URL_RE = re.compile(
    r"""(?<![A-Za-z0-9_.@])(\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?(?:/[^\s<>"'\)\]]*)?)(?![A-Za-z0-9_.])""",
)
_BARE_DOMAIN_RE = re.compile(
    r"""(?<![A-Za-z0-9_@./-])((?:[A-Za-z0-9\u00c0-\u024f\u0370-\u03ff\u0400-\u04ff-]+\.)+[A-Za-z]{2,18}(?::\d{1,5})?(?:/[^\s<>"'\)\]]*)?)(?![A-Za-z0-9_.@-])""",
)
_TRAILING_PUNCT = ".,;!?)>'\"]"
_URL_SCHEME_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]*):/{0,2}")
_HTTP_SCHEME_RE = re.compile(r"^https?://", re.IGNORECASE)
_HTML_TAG_STRIP_RE = re.compile(r"<[^>]+>")
_ANCHOR_DOMAIN_RE = re.compile(
    r"(?:https?://)?([A-Za-z0-9\u0080-\uffff.-]+\.[A-Za-z]{2,18})(?:[:/]|$)",
    re.IGNORECASE,
)
_MALICIOUS_PACKAGE_PATH_RE = re.compile(
    r"\.(?:apk|xapk|aab|dmg)(?:$|[/?#])",
    re.IGNORECASE,
)


def _clean_matched_url(raw: str) -> tuple[str, int]:
    trimmed = raw.rstrip(_TRAILING_PUNCT)
    return trimmed, len(raw) - len(trimmed)


def _canonical_url_key(raw_url: str) -> str:
    s = raw_url.strip()
    if not s:
        return ""
    if "://" not in s:
        s = "http://" + s
    try:
        parts = urlsplit(s)
        host = (parts.hostname or "").lower()
        path = parts.path.rstrip("/") if parts.path == "/" else parts.path
        return f"{parts.scheme.lower()}://{host}:{parts.port or ''}{path}?{parts.query}"
    except Exception:
        return raw_url.strip().lower()


def _parse_url_parts(raw_url: str) -> dict:
    cleaned = raw_url.strip()
    scheme_match = _URL_SCHEME_RE.match(cleaned)
    if _HTTP_SCHEME_RE.match(cleaned):
        scheme = cleaned.split("://", 1)[0].lower()
        parse_target = cleaned
    elif scheme_match:
        scheme = scheme_match.group(1).lower()
        parse_target = cleaned
    else:
        scheme = "none"
        parse_target = "http://" + cleaned

    try:
        parsed = urlsplit(parse_target)
    except Exception:
        return {
            "scheme": scheme,
            "domain": "",
            "tld": "",
            "etld1": "",
            "path": "",
            "query": "",
            "userinfo": "",
            "has_at_syntax": "@" in cleaned,
        }

    netloc = parsed.netloc
    has_at_syntax = "@" in netloc
    userinfo = netloc.rsplit("@", 1)[0] if has_at_syntax else ""
    host = (parsed.hostname or "").lower().strip(".")
    if not host and netloc:
        host_part = netloc.rsplit("@", 1)[-1]
        host = host_part.split(":", 1)[0].lower().strip(".")
    etld1, tld = _get_etld_plus_one(host)
    return {
        "scheme": scheme,
        "domain": host,
        "tld": tld,
        "etld1": etld1,
        "path": unquote(parsed.path or ""),
        "query": unquote(parsed.query or ""),
        "userinfo": unquote(userinfo),
        "has_at_syntax": has_at_syntax,
    }


def _extract_anchor_domain(anchor_inner_html: str) -> str:
    """If anchor visible text looks like a URL or domain, extract its host."""
    visible = _HTML_TAG_STRIP_RE.sub("", anchor_inner_html).strip()
    if not visible:
        return ""
    m = _ANCHOR_DOMAIN_RE.search(visible)
    if not m:
        return ""
    cand = m.group(1).lower()
    tld = cand.rsplit(".", 1)[-1]
    if tld in _COMMON_BARE_TLDS:
        return cand
    return ""


def _score_single_url(raw_url: str, anchor_text_domain: str = "") -> dict:
    parts = _parse_url_parts(raw_url)
    domain = parts["domain"]
    tld = parts["tld"]
    etld1 = parts["etld1"]
    scheme = parts["scheme"]
    path_query = f"{parts['path']}?{parts['query']}".strip("?")

    flags: list[str] = []
    score = 0
    impersonated_brand: str | None = None

    if scheme in ("javascript", "data", "vbscript"):
        flags.append("dangerous_uri_scheme")
        score = 95
        return {
            "url": raw_url,
            "domain": domain,
            "tld": tld,
            "scheme": scheme,
            "impersonated_brand": None,
            "risk_score": score,
            "risk_level": _risk_level_from_score(score),
            "flags": flags,
        }

    is_official = etld1 in _ALL_OFFICIAL_DOMAINS
    labels = [lbl for lbl in domain.split(".") if lbl]
    has_punycode = any(lbl.startswith("xn--") for lbl in labels)
    has_non_ascii = any(ord(ch) > 127 for ch in domain)

    if has_punycode:
        flags.append("punycode_idn")
        score += 45

    if has_non_ascii:
        flags.append("unicode_homoglyph")
        score += 50

    brand, brand_flags = _detect_brand_impersonation(domain, path_query, parts.get("userinfo", ""))
    if brand:
        impersonated_brand = brand
        for bf in brand_flags:
            if bf not in flags:
                flags.append(bf)
        if "homoglyph_spoof" in brand_flags or "homoglyph_or_leet_spoof" in brand_flags:
            score += 58
        elif "brand_in_subdomain" in brand_flags:
            score += 55
        elif "typosquatting" in brand_flags or "brand_impersonation" in brand_flags:
            score += 52
        else:
            score += 42

    if parts["has_at_syntax"]:
        flags.append("at_credential_syntax")
        score += 55

    if domain and _is_ip_address(domain):
        flags.append("raw_ip_host")
        score += 55

    if anchor_text_domain:
        anchor_etld1, _ = _get_etld_plus_one(anchor_text_domain)
        if anchor_etld1 and anchor_etld1 != etld1:
            flags.append("anchor_href_mismatch")
            score += 60
            if impersonated_brand is None:
                anchor_brand, _ = _detect_brand_impersonation(anchor_text_domain)
                if anchor_brand:
                    impersonated_brand = anchor_brand
                else:
                    for b, doms in BRAND_OFFICIAL_DOMAINS.items():
                        if anchor_etld1 in doms:
                            impersonated_brand = b
                            break

    if tld in _RISKY_TLDS and not is_official:
        flags.append("risky_tld")
        score += 28

    if etld1 in _URL_SHORTENERS or domain in _URL_SHORTENERS:
        flags.append("url_shortener")
        score += 34

    lower_pq = path_query.lower()
    lower_sub = ".".join(labels[:-2]).lower() if len(labels) > 2 else ""
    has_auth_kw = any(kw in lower_pq or kw in lower_sub for kw in _AUTH_BILLING_KEYWORDS)

    if scheme == "http" and has_auth_kw:
        flags.append("insecure_http_auth")
        score += 32

    if has_auth_kw and (not is_official or parts["has_at_syntax"] or "anchor_href_mismatch" in flags):
        flags.append("credential_or_wallet_keywords")
        score += 18

    if _MALICIOUS_PACKAGE_PATH_RE.search(lower_pq):
        flags.append("malicious_package_download")
        score += 65

    # Hostname entropy & excessive subdomain depth (ignore clean official domains)
    if domain and not _is_ip_address(domain) and not is_official:
        host_core = ".".join(labels[:-1]) if len(labels) > 1 else domain
        stripped_core = host_core.replace(".", "").replace("-", "")
        if len(stripped_core) >= 12 and _shannon_entropy(stripped_core) >= 3.65:
            flags.append("high_hostname_entropy")
            score += 22
        if len(labels) >= 5:
            flags.append("excessive_subdomains")
            score += 18

    # Calm treatment for clean official domains (no spoof/homoglyph/mismatch/@/insecure-http)
    if is_official and not flags:
        score = 0

    score = max(0, min(100, int(score)))
    return {
        "url": raw_url,
        "domain": domain,
        "tld": tld,
        "scheme": scheme,
        "impersonated_brand": impersonated_brand,
        "risk_score": score,
        "risk_level": _risk_level_from_score(score),
        "flags": flags,
    }


def _url_flag_summary(entry: dict) -> tuple[str, str, str]:
    """Return (severity, title, explanation) for a flagged URL entry."""
    flags = set(entry["flags"])
    brand = entry["impersonated_brand"]
    domain = entry["domain"] or entry["url"]

    if "anchor_href_mismatch" in flags:
        return (
            "critical",
            f"Deceptive Link Masking ({domain})",
            f"The visible link text displays a trusted destination while the underlying href points to '{domain}'"
            + (f", impersonating {brand.title()}." if brand else "."),
        )
    if "malicious_package_download" in flags:
        return (
            "critical",
            f"Direct App / Installer Package Download ({domain})",
            f"URL on '{domain}' links directly to an executable mobile/desktop installer (.apk/.xapk/.aab/.dmg), a common OTP-stealer sideloading tactic.",
        )
    if "at_credential_syntax" in flags:
        return (
            "critical",
            f"Deceptive '@' URL Redirection ({domain})",
            f"Uses userinfo '@' syntax to disguise the true destination host '{domain}'.",
        )
    if flags & {"punycode_idn", "unicode_homoglyph", "homoglyph_spoof", "homoglyph_or_leet_spoof"}:
        return (
            "critical",
            f"Homoglyph / Lookalike Domain Spoofing ({domain})",
            f"Domain '{domain}' uses lookalike characters, Punycode, or visual substitutions"
            + (f" to mimic {brand.title()}." if brand else "."),
        )
    if "brand_in_subdomain" in flags or "typosquatting" in flags or "brand_impersonation" in flags:
        sev = "critical" if entry["risk_score"] >= 75 else "high"
        return (
            sev,
            f"Brand Impersonation Domain ({domain})",
            f"Domain '{domain}' appears to spoof {brand.title() if brand else 'a trusted brand'} rather than using an official domain.",
        )
    if "raw_ip_host" in flags:
        return (
            "high",
            f"Raw IP Address URL ({domain})",
            f"Points directly to an unbranded IP host '{domain}', a common tactic to evade domain reputation checks.",
        )
    if "url_shortener" in flags:
        return (
            "medium",
            f"Obfuscated Shortened URL ({domain})",
            f"Shortened link on '{domain}' hides the final destination until clicked.",
        )
    if "insecure_http_auth" in flags:
        return (
            "high",
            f"Unencrypted HTTP Authentication Path ({domain})",
            f"Uses unencrypted http:// on a sensitive login, billing, or verification path on '{domain}'.",
        )
    if "risky_tld" in flags:
        return (
            "high" if entry["risk_score"] >= 50 else "medium",
            f"High-Risk TLD Domain ({domain})",
            f"Uses the commonly abused '.{entry['tld']}' top-level domain"
            + (" combined with credential/wallet keywords." if "credential_or_wallet_keywords" in flags else "."),
        )
    return (
        "medium",
        f"Suspicious URL Characteristics ({domain})",
        f"URL on '{domain}' exhibits suspicious traits ({', '.join(entry['flags'])}).",
    )


def analyze_urls(text: str, standalone_url: str = "") -> dict:
    """Extract and analyze URLs from text, HTML anchors, and optional standalone_url."""
    text = _to_str(text)
    standalone_url = _to_str(standalone_url).strip()

    extracted: list[dict] = []  # {"raw": str, "anchor_domain": str, "start": int|None, "end": int|None}
    anchor_ranges: list[tuple[int, int]] = []

    def _inside_anchor(s: int, e: int) -> bool:
        return any(a_s <= s and e <= a_e for a_s, a_e in anchor_ranges)

    # 1. HTML <a href="...">anchor</a>
    for m in _HTML_ANCHOR_RE.finditer(text):
        anchor_ranges.append((m.start(), m.end()))
        href = (m.group(1) or m.group(2) or m.group(3) or "").strip()
        if not href:
            continue
        anchor_dom = _extract_anchor_domain(m.group(4) or "")
        extracted.append({
            "raw": href,
            "anchor_domain": anchor_dom,
            "start": m.start(),
            "end": m.end(),
        })

    # 2. Explicit http(s):// or www. URLs
    occupied_ranges: list[tuple[int, int]] = list(anchor_ranges)

    def _overlaps_occupied(s: int, e: int) -> bool:
        return any(not (e <= o_s or s >= o_e) for o_s, o_e in occupied_ranges)

    for m in _SCHEME_OR_WWW_URL_RE.finditer(text):
        if _inside_anchor(m.start(), m.end()):
            continue
        cleaned, trim_len = _clean_matched_url(m.group(1))
        if not cleaned or "." not in cleaned:
            continue
        s, e = m.start(1), m.end(1) - trim_len
        occupied_ranges.append((s, e))
        extracted.append({"raw": cleaned, "anchor_domain": "", "start": s, "end": e})

    # 3. Bare raw IP URLs
    for m in _BARE_IP_URL_RE.finditer(text):
        if _overlaps_occupied(m.start(1), m.end(1)):
            continue
        cleaned, trim_len = _clean_matched_url(m.group(1))
        host_only = cleaned.split("/", 1)[0].split(":", 1)[0]
        if not _is_ip_address(host_only):
            continue
        s, e = m.start(1), m.end(1) - trim_len
        occupied_ranges.append((s, e))
        extracted.append({"raw": cleaned, "anchor_domain": "", "start": s, "end": e})

    # 4. Bare suspicious or brand domains (excluding filenames & emails)
    for m in _BARE_DOMAIN_RE.finditer(text):
        if _overlaps_occupied(m.start(1), m.end(1)):
            continue
        cleaned, trim_len = _clean_matched_url(m.group(1))
        if not cleaned:
            continue
        s, e = m.start(1), m.end(1) - trim_len
        host_part = cleaned.split("/", 1)[0].split(":", 1)[0].lower()
        if "@" in cleaned or _is_ip_address(host_part):
            continue
        labels = host_part.split(".")
        tld = labels[-1]
        has_path = "/" in cleaned
        # Skip attachment/code filenames like invoice.pdf.exe, report.zip, app.js unless path/subdomain
        if tld in _CODE_OR_DOC_EXTENSIONS and not has_path and not (tld in _RISKY_TLDS and len(labels) >= 3):
            continue
        if tld not in _COMMON_BARE_TLDS:
            continue
        # Require either risky TLD, shortener, non-ASCII/punycode, brand spoof, path, or known official domain
        etld1, _ = _get_etld_plus_one(host_part)
        brand, _ = _detect_brand_impersonation(host_part)
        is_interesting = (
            tld in _RISKY_TLDS
            or etld1 in _URL_SHORTENERS
            or etld1 in _ALL_OFFICIAL_DOMAINS
            or brand is not None
            or any(lbl.startswith("xn--") for lbl in labels)
            or any(ord(ch) > 127 for ch in host_part)
            or (has_path and any(kw in cleaned.lower() for kw in _AUTH_BILLING_KEYWORDS))
        )
        if not is_interesting:
            continue
        occupied_ranges.append((s, e))
        extracted.append({"raw": cleaned, "anchor_domain": "", "start": s, "end": e})

    # 5. Standalone URL parameter
    if standalone_url:
        # Handle raw standalone URL even if scheme missing
        standalone_start = text.find(standalone_url) if text else -1
        extracted.append({
            "raw": standalone_url,
            "anchor_domain": "",
            "start": standalone_start if standalone_start >= 0 else None,
            "end": (standalone_start + len(standalone_url)) if standalone_start >= 0 else None,
        })

    # Deduplicate cleanly while preserving anchor_mismatch flags and collecting all spans in text
    by_key: dict[str, dict] = {}
    ordered_keys: list[str] = []
    span_candidates: list[tuple[str, int, int]] = []

    for item in extracted:
        raw = item["raw"]
        key = _canonical_url_key(raw)
        if not key:
            continue
        if item["start"] is not None and item["end"] is not None:
            span_candidates.append((key, item["start"], item["end"]))
        scored = _score_single_url(raw, anchor_text_domain=item["anchor_domain"])
        if key not in by_key:
            by_key[key] = scored
            ordered_keys.append(key)
        else:
            # Merge stronger assessment (e.g., if anchor mismatch was present on one occurrence)
            existing = by_key[key]
            if scored["risk_score"] > existing["risk_score"]:
                by_key[key] = scored
            else:
                for fl in scored["flags"]:
                    if fl not in existing["flags"]:
                        existing["flags"].append(fl)

    urls: list[dict] = []
    findings: list[dict] = []
    raw_spans: list[dict] = []

    for idx, key in enumerate(ordered_keys):
        entry = by_key[key]
        urls.append(entry)
        if entry["risk_score"] >= 25 or entry["flags"]:
            sev, title, explanation = _url_flag_summary(entry)
            findings.append({
                "id": f"url_risk_{idx}_{entry['domain'] or 'uri'}",
                "category": "url_forensics",
                "severity": sev,
                "title": title,
                "explanation": explanation,
                "evidence": entry["url"],
            })
            span_sev = sev if sev in ("critical", "high", "medium") else "medium"
            for sp_key, s, e in span_candidates:
                if sp_key == key:
                    sp = _make_span(text, s, e, title, span_sev, explanation)
                    if sp:
                        raw_spans.append(sp)

    risky_scores = [u["risk_score"] for u in urls if u["risk_score"] > 0]
    if not risky_scores:
        url_risk_score = 0
    else:
        url_risk_score = max(risky_scores)
        multi_risky = sum(1 for s in risky_scores if s >= 45)
        if multi_risky > 1:
            url_risk_score = min(100, url_risk_score + 5 * (multi_risky - 1))

    return {
        "url_count": len(urls),
        "url_risk_score": int(url_risk_score),
        "urls": urls,
        "findings": findings,
        "spans": _resolve_spans(text, raw_spans),
    }


# ---------------------------------------------------------------------------
# 2. Email Header & BEC Forensics
# ---------------------------------------------------------------------------

_HEADER_LINE_RE = re.compile(r"^([A-Za-z][A-Za-z0-9-]{1,40}):[ \t]*(.*)$")
_KNOWN_EMAIL_HEADERS = frozenset({
    "from", "reply-to", "return-path", "subject", "to", "cc", "bcc",
    "date", "message-id", "authentication-results", "arc-authentication-results",
    "received-spf", "dkim-signature", "received", "mime-version",
    "content-type", "x-mailer", "x-originating-ip", "delivered-to", "sender",
})

_EXECUTIVE_ROLE_RE = re.compile(
    r"\b(?:ceo|cfo|cto|coo|president|vp|vice\s+president|managing\s+director|"
    r"executive|payroll|finance\s+director|accounting|hr\s+department|it\s+helpdesk|"
    r"security\s+team|security\s+desk|fraud\s+department|billing\s+department)\b",
    re.IGNORECASE,
)

_BEC_PATTERNS: list[tuple[re.Pattern[str], str, str, str]] = [
    (
        re.compile(
            r"\b(?:wire\s+transfer|urgent\s+wire|initiate\s+(?:a\s+)?(?:wire|payment|transfer)|"
            r"updated\s+bank(?:ing)?\s+(?:details|account|info)|new\s+bank\s+account|"
            r"change\s+(?:my|our|vendor)\s+(?:direct\s+deposit|bank|routing|ach)|"
            r"routing\s+number|iban|swift\s+code|remit(?:tance)?\s+to\s+(?:this|the)\s+new)\b",
            re.IGNORECASE,
        ),
        "high",
        "BEC Payment / Bank-Detail Redirection",
        "Requests an urgent wire transfer, payroll change, or updated bank routing/account details.",
    ),
    (
        re.compile(
            r"\b(?:buy|purchase|pick\s+up|grab|need)\s+(?:\d+\s+)?(?:[a-z]+\s+){0,2}"
            r"(?:gift\s*cards?|apple\s+cards?|google\s+play|steam\s+cards?|itunes\s+cards?)\b|"
            r"\b(?:scratch\s+off|send\s+(?:me\s+)?the\s+(?:pin|codes?|photos?\s+of\s+the\s+cards?))\b",
            re.IGNORECASE,
        ),
        "critical",
        "Executive / Gift-Card BEC Scam",
        "Requests purchasing gift cards or sending card PINs, a hallmark of Business Email Compromise.",
    ),
    (
        re.compile(
            r"\b(?:are\s+you\s+(?:at\s+your\s+desk|available|free\s+right\s+now)|"
            r"i(?:'m| am)\s+in\s+(?:a\s+)?meeting\s+and\s+can(?:'t|not)\s+(?:take\s+calls|talk)|"
            r"handle\s+this\s+(?:quietly|discreetly|confidentially)|do\s+not\s+call\s+me)\b",
            re.IGNORECASE,
        ),
        "high",
        "BEC Isolation / Pretexting Opener",
        "Uses a classic pretext claiming inability to take voice calls while asking for discreet handling.",
    ),
]

_DOUBLE_EXT_ATTACHMENT_RE = re.compile(
    r"(?<![A-Za-z0-9_./\\-])([A-Za-z0-9_()\-]+\.(?:pdf|doc|docx|xls|xlsx|ppt|pptx|jpg|jpeg|png|txt|csv|zip)"
    r"\.(?:exe|scr|iso|hta|vbs|vbe|bat|cmd|lnk|js|jse|ps1|wsf|msi|pif|apk|xapk|aab|dmg))\b",
    re.IGNORECASE,
)
_SINGLE_DANGEROUS_ATTACHMENT_RE = re.compile(
    r"(?<![A-Za-z0-9_./\\-])([A-Za-z0-9_()\-]+\.(?:exe|scr|iso|hta|vbs|vbe|bat|cmd|lnk|ps1|wsf|msi|pif|apk|xapk|aab|dmg))\b",
    re.IGNORECASE,
)
_ATTACHMENT_JS_RE = re.compile(
    r"(?<![A-Za-z0-9_./\\-])([A-Za-z0-9_()\-]+\.js)\b",
    re.IGNORECASE,
)
_EMAIL_ADDR_RE = re.compile(r"([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})")
_SPF_RESULT_RE = re.compile(r"\bspf\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b", re.IGNORECASE)
_DKIM_RESULT_RE = re.compile(r"\bdkim\s*=\s*(pass|fail|neutral|none|temperror|permerror)\b", re.IGNORECASE)
_DMARC_RESULT_RE = re.compile(r"\bdmarc\s*=\s*(pass|fail|bestguesspass|none)\b", re.IGNORECASE)
_RECEIVED_SPF_RE = re.compile(r"^\s*(pass|fail|softfail|neutral|none)\b", re.IGNORECASE)
_EMBEDDED_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")
_ALNUM_STRIP_RE = re.compile(r"[^a-z0-9]+")
_ALNUM_WORDS_RE = re.compile(r"[a-z0-9]+")
_EMAIL_ATTACHMENT_CTX_RE = re.compile(
    r"\b(?:attach(?:ed|ment)?|invoice|remittance|receipt|statement|filename|open|download|review|scan|document|parcel|shipping)\b",
    re.IGNORECASE,
)
_REPLY_FWD_PREFIX_RE = re.compile(r"^(?:re|fw|fwd)\s*:", re.IGNORECASE)
_EMAIL_GREETING_RE = re.compile(r"\b(?:dear\s+\w+|kind\s+regards|best\s+regards|sincerely)\b", re.IGNORECASE)
_AUTH_FAIL_TOKEN_RE = re.compile(r"\b(?:spf|dkim|dmarc)\s*=\s*(?:fail|softfail)\b", re.IGNORECASE)
_MOBILE_PKG_EXT_RE = re.compile(r"\.(?:apk|xapk|aab)$", re.IGNORECASE)
_SAFE_JS_NAMES = frozenset({
    "app.js", "charts.js", "chart.js", "react.js", "vue.js", "next.js",
    "node.js", "express.js", "jquery.js", "index.js", "main.js", "bundle.js",
})


def _parse_rfc822_headers(text: str) -> tuple[dict[str, list[str]], dict[str, tuple[int, int]]]:
    """Extract RFC-822 headers and character offsets of matching header lines in text."""
    headers: dict[str, list[str]] = {}
    offsets: dict[str, tuple[int, int]] = {}
    if not text:
        return headers, offsets

    lines = text.splitlines(keepends=True)
    pos = 0
    started = False
    preamble_lines = 0
    current_name: str | None = None
    current_start = 0
    current_end = 0

    for line in lines:
        line_len = len(line)
        stripped = line.rstrip("\r\n")

        if not stripped.strip():
            if started:
                break
            pos += line_len
            continue

        if started and current_name and stripped[0] in (" ", "\t"):
            headers[current_name][-1] = f"{headers[current_name][-1]} {stripped.strip()}"
            current_end = pos + len(stripped)
            offsets[current_name] = (current_start, current_end)
            pos += line_len
            continue

        m = _HEADER_LINE_RE.match(stripped)
        if m:
            hdr_name = m.group(1).lower()
            if hdr_name in _KNOWN_EMAIL_HEADERS or hdr_name.startswith("x-"):
                started = True
                current_name = hdr_name
                headers.setdefault(hdr_name, []).append(m.group(2).strip())
                current_start = pos
                current_end = pos + len(stripped)
                if hdr_name not in offsets:
                    offsets[hdr_name] = (current_start, current_end)
                pos += line_len
                continue

        if started:
            break
        preamble_lines += 1
        if preamble_lines > 8:
            break
        pos += line_len

    return headers, offsets


def _parse_address_field(raw: str) -> tuple[str, str, str]:
    """Return (display_name, email_addr, domain) from an RFC-822 address field."""
    raw_clean = raw.strip()
    if not raw_clean:
        return "", "", ""
    disp, addr = parseaddr(raw_clean)
    disp = disp.strip().strip('"').strip()
    addr = addr.strip().lower()
    if "@" not in addr:
        # Fallback regex for malformed display/email strings
        m = _EMAIL_ADDR_RE.search(raw_clean)
        if m:
            addr = m.group(1).lower()
            if not disp:
                disp = raw_clean[:m.start()].strip(" <(\"'")
        else:
            return raw_clean, "", ""
    domain = addr.rsplit("@", 1)[-1].strip("> ")
    return disp, addr, domain


def _parse_auth_results(headers: dict[str, list[str]]) -> tuple[str, str, str]:
    """Extract (spf, dkim, dmarc) results from Authentication-Results / Received-SPF."""
    combined = " ; ".join(
        headers.get("authentication-results", []) + headers.get("arc-authentication-results", [])
    )
    spf_val = "unknown"
    dkim_val = "unknown"
    dmarc_val = "unknown"

    def _pick(compiled: re.Pattern[str], source: str) -> str:
        matches = compiled.findall(source)
        if not matches:
            return "unknown"
        lowered = [m.lower() for m in matches]
        for bad in ("fail", "softfail", "permerror", "temperror"):
            if bad in lowered:
                return bad
        return lowered[0]

    if combined:
        spf_val = _pick(_SPF_RESULT_RE, combined)
        dkim_val = _pick(_DKIM_RESULT_RE, combined)
        dmarc_val = _pick(_DMARC_RESULT_RE, combined)

    if spf_val == "unknown" and headers.get("received-spf"):
        rec_spf = " ".join(headers["received-spf"])
        m = _RECEIVED_SPF_RE.match(rec_spf)
        if m:
            spf_val = m.group(1).lower()

    return spf_val, dkim_val, dmarc_val


def _detect_display_name_spoof(display_name: str, from_domain: str) -> tuple[bool, str]:
    """Check if display name claims a brand, executive role, or mismatched email."""
    if not display_name or not from_domain:
        return False, ""

    etld1, _ = _get_etld_plus_one(from_domain)

    # Embedded email address inside display name whose domain differs from from_domain
    embedded_email = _EMBEDDED_EMAIL_RE.search(display_name)
    if embedded_email:
        emb_dom = embedded_email.group(1).lower()
        emb_etld1, _ = _get_etld_plus_one(emb_dom)
        if emb_etld1 != etld1:
            return True, f"Display name embeds '{embedded_email.group(0)}' while actual sender domain is '{from_domain}'."

    # Brand claim inside display name
    norm_disp = _ALNUM_STRIP_RE.sub("", _normalize_confusables(display_name))
    disp_words = set(_ALNUM_WORDS_RE.findall(_normalize_confusables(display_name)))
    for brand, official_doms in BRAND_OFFICIAL_DOMAINS.items():
        if etld1 in official_doms:
            continue
        matched = (brand in disp_words) if len(brand) <= 4 else (brand in norm_disp)
        if matched:
            return True, f"Display name claims '{display_name}' ({brand.title()}) but email originates from '{from_domain}'."

    # Executive / internal department spoof on freemail
    if etld1 in _FREEMAIL_DOMAINS and _EXECUTIVE_ROLE_RE.search(display_name):
        return True, f"Display name '{display_name}' impersonates an executive/corporate role from freemail '{from_domain}'."

    return False, ""


def _find_dangerous_attachments(text: str, subject: str) -> list[tuple[str, int | None, int | None]]:
    """Find dangerous attachment filenames and their offsets in text (if present)."""
    found: list[tuple[str, int | None, int | None]] = []
    seen_lower: set[str] = set()
    has_email_ctx = bool(_EMAIL_ATTACHMENT_CTX_RE.search(f"{subject} {text}"))

    def _scan(source: str, keep_offsets: bool) -> None:
        if not source:
            return
        double_ranges: list[tuple[int, int]] = []
        for m in _DOUBLE_EXT_ATTACHMENT_RE.finditer(source):
            double_ranges.append((m.start(1), m.end(1)))
            fname = m.group(1)
            if fname.lower() not in seen_lower:
                seen_lower.add(fname.lower())
                found.append((fname, m.start(1) if keep_offsets else None, m.end(1) if keep_offsets else None))

        def _inside_double(s: int, e: int) -> bool:
            return any(ds <= s and e <= de for ds, de in double_ranges)

        for m in _SINGLE_DANGEROUS_ATTACHMENT_RE.finditer(source):
            if _inside_double(m.start(1), m.end(1)):
                continue
            fname = m.group(1)
            if fname.lower() not in seen_lower:
                seen_lower.add(fname.lower())
                found.append((fname, m.start(1) if keep_offsets else None, m.end(1) if keep_offsets else None))

        if has_email_ctx:
            for m in _ATTACHMENT_JS_RE.finditer(source):
                if _inside_double(m.start(1), m.end(1)):
                    continue
                fname = m.group(1)
                if fname.lower() not in _SAFE_JS_NAMES and fname.lower() not in seen_lower:
                    seen_lower.add(fname.lower())
                    found.append((fname, m.start(1) if keep_offsets else None, m.end(1) if keep_offsets else None))

    _scan(text, keep_offsets=True)
    _scan(subject, keep_offsets=False)
    return found


def analyze_email_headers(text: str, sender: str = "", reply_to: str = "", subject: str = "") -> dict:
    """Parse RFC-822 headers + explicit email metadata for spoofing, auth failures, BEC, and risky attachments."""
    text = _to_str(text)
    sender = _to_str(sender).strip()
    reply_to = _to_str(reply_to).strip()
    subject = _to_str(subject).strip()

    headers, offsets = _parse_rfc822_headers(text)

    from_raw_hdr = headers["from"][0] if headers.get("from") else ""
    reply_raw_hdr = headers["reply-to"][0] if headers.get("reply-to") else ""
    return_path_raw = headers["return-path"][0] if headers.get("return-path") else ""
    subj_hdr = headers["subject"][0] if headers.get("subject") else ""

    # Merge explicit params with parsed headers
    from_raw = from_raw_hdr or sender
    if sender and from_raw_hdr:
        # If header has only email and sender has display name, or vice-versa, keep richest representation
        h_disp, h_email, _ = _parse_address_field(from_raw_hdr)
        p_disp, p_email, _ = _parse_address_field(sender)
        if not h_email and p_email:
            from_raw = sender
        elif p_disp and not h_disp and p_email == h_email:
            from_raw = sender

    reply_raw = reply_raw_hdr or reply_to
    effective_subject = subj_hdr or subject

    from_display_name, from_email, from_domain = _parse_address_field(from_raw)
    _, reply_to_email, reply_to_domain = _parse_address_field(reply_raw)
    _, return_path_email, return_path_domain = _parse_address_field(return_path_raw)
    return_path = return_path_email or return_path_raw.strip("<> ")

    spf, dkim, dmarc = _parse_auth_results(headers)
    attachment_matches = _find_dangerous_attachments(text, effective_subject)
    dangerous_attachments = [item[0] for item in attachment_matches]

    from_etld1, _ = _get_etld_plus_one(from_domain)
    reply_etld1, _ = _get_etld_plus_one(reply_to_domain)
    ret_etld1, _ = _get_etld_plus_one(return_path_domain)

    reply_to_mismatch = bool(from_etld1 and reply_etld1 and from_etld1 != reply_etld1)
    display_name_spoof, spoof_reason = _detect_display_name_spoof(from_display_name, from_domain)

    has_desktop_dangerous_attachment = any(
        not _MOBILE_PKG_EXT_RE.search(name) for name in dangerous_attachments
    )
    is_email_like = bool(
        headers
        or ("@" in sender)
        or ("@" in reply_to)
        or subject
        or has_desktop_dangerous_attachment
        or _REPLY_FWD_PREFIX_RE.search(text.lstrip())
        or (
            _EMAIL_GREETING_RE.search(text)
            and ("@" in text or "invoice" in text.lower() or "wire" in text.lower())
        )
    )

    findings: list[dict] = []
    raw_spans: list[dict] = []
    score = 0

    def _add_header_span(hdr_key: str, label: str, severity: str, reason: str) -> None:
        if hdr_key in offsets:
            s, e = offsets[hdr_key]
            sp = _make_span(text, s, e, label, severity, reason)
            if sp:
                raw_spans.append(sp)

    # 1. SPF / DKIM / DMARC failures
    auth_fails: list[str] = []
    if spf in ("fail", "softfail"):
        auth_fails.append(f"spf={spf}")
        score += 32 if spf == "fail" else 22
    if dkim == "fail":
        auth_fails.append("dkim=fail")
        score += 28
    if dmarc == "fail":
        auth_fails.append("dmarc=fail")
        score += 35

    if auth_fails:
        sev = "critical" if ("dmarc=fail" in auth_fails or len(auth_fails) >= 2 or "spf=fail" in auth_fails) else "high"
        reason = f"Email authentication check failed ({', '.join(auth_fails)}), indicating likely sender forgery."
        findings.append({
            "id": "email_auth_failure",
            "category": "email_forensics",
            "severity": sev,
            "title": f"Email Authentication Failure ({', '.join(auth_fails)})",
            "explanation": reason,
            "evidence": "; ".join(headers.get("authentication-results", []) or auth_fails),
        })
        if "authentication-results" in offsets:
            s, e = offsets["authentication-results"]
            chunk = text[s:e]
            matched_sub = False
            for m in _AUTH_FAIL_TOKEN_RE.finditer(chunk):
                sp = _make_span(text, s + m.start(), s + m.end(), "Auth Failure", sev, reason)
                if sp:
                    raw_spans.append(sp)
                    matched_sub = True
            if not matched_sub:
                _add_header_span("authentication-results", "Auth Failure", sev, reason)
        if "received-spf" in offsets and spf in ("fail", "softfail"):
            _add_header_span("received-spf", "SPF Failure", sev, reason)

    # 2. Display-name spoofing
    if display_name_spoof:
        score += 42
        findings.append({
            "id": "email_display_name_spoof",
            "category": "email_forensics",
            "severity": "critical" if auth_fails or reply_to_mismatch else "high",
            "title": "Display-Name Brand / Executive Spoofing",
            "explanation": spoof_reason,
            "evidence": from_raw,
        })
        _add_header_span("from", "Spoofed Display Name", "high", spoof_reason)

    # 3. Reply-To / Return-Path mismatch
    if reply_to_mismatch:
        score += 35
        reason = f"Visible From domain ('{from_domain}') differs from Reply-To domain ('{reply_to_domain}'), diverting replies to an external mailbox."
        findings.append({
            "id": "email_reply_to_mismatch",
            "category": "email_forensics",
            "severity": "high",
            "title": "From vs Reply-To Domain Mismatch",
            "explanation": reason,
            "evidence": f"From: {from_email} | Reply-To: {reply_to_email}",
        })
        _add_header_span("reply-to", "Reply-To Mismatch", "high", reason)

    if from_etld1 and ret_etld1 and from_etld1 != ret_etld1:
        is_suspicious_ret = (
            ret_etld1 in _FREEMAIL_DOMAINS
            or ret_etld1.rsplit(".", 1)[-1] in _RISKY_TLDS
            or spf in ("fail", "softfail")
            or dmarc == "fail"
        )
        score += 22 if is_suspicious_ret else 10
        reason = f"Return-Path domain ('{return_path_domain}') does not match From domain ('{from_domain}')."
        findings.append({
            "id": "email_return_path_mismatch",
            "category": "email_forensics",
            "severity": "high" if is_suspicious_ret else "medium",
            "title": "Return-Path Domain Mismatch",
            "explanation": reason,
            "evidence": f"From: {from_domain} | Return-Path: {return_path}",
        })
        _add_header_span("return-path", "Return-Path Mismatch", "high" if is_suspicious_ret else "medium", reason)

    # 4. Sender / Reply-To domain typosquatting or risky TLD
    for role_label, dom in (("Sender", from_domain), ("Reply-To", reply_to_domain)):
        if not dom:
            continue
        brand, bflags = _detect_brand_impersonation(dom)
        dom_tld = dom.rsplit(".", 1)[-1] if "." in dom else ""
        if brand:
            score += 45
            reason = f"{role_label} domain '{dom}' impersonates {brand.title()} ({', '.join(bflags)})."
            findings.append({
                "id": f"email_domain_spoof_{role_label.lower()}",
                "category": "email_forensics",
                "severity": "critical",
                "title": f"Spoofed {role_label} Domain ({dom})",
                "explanation": reason,
                "evidence": dom,
            })
            _add_header_span("from" if role_label == "Sender" else "reply-to", f"Spoofed {role_label} Domain", "critical", reason)
        elif dom_tld in _RISKY_TLDS:
            score += 20
            reason = f"{role_label} uses a commonly abused '.{dom_tld}' domain ('{dom}')."
            findings.append({
                "id": f"email_risky_tld_{role_label.lower()}",
                "category": "email_forensics",
                "severity": "medium",
                "title": f"Risky {role_label} TLD (.{dom_tld})",
                "explanation": reason,
                "evidence": dom,
            })

    # 5. Dangerous attachments
    if dangerous_attachments:
        has_double_ext = any(_DOUBLE_EXT_ATTACHMENT_RE.search(name) for name in dangerous_attachments)
        sev = "critical" if has_double_ext else "high"
        score += 55 if has_double_ext else 42
        reason = (
            f"Contains dangerous attachment filename(s): {', '.join(dangerous_attachments)}. "
            "Double extensions and executable/script attachments frequently deliver malware or credential stealers."
        )
        findings.append({
            "id": "email_dangerous_attachment",
            "category": "email_forensics",
            "severity": sev,
            "title": "Dangerous Attachment / Double Extension Detected",
            "explanation": reason,
            "evidence": ", ".join(dangerous_attachments),
        })
        for fname, s, e in attachment_matches:
            if s is not None and e is not None:
                sp = _make_span(text, s, e, "Dangerous Attachment", sev, reason)
                if sp:
                    raw_spans.append(sp)

    # 6. BEC wire / gift-card / bank-change patterns in subject + body
    combined_body = f"{effective_subject}\n{text}" if effective_subject and effective_subject not in text else text
    bec_hits = 0
    for idx, (pattern, sev, title, explanation) in enumerate(_BEC_PATTERNS):
        matches_in_text = list(pattern.finditer(text))
        matched_subject = bool(effective_subject and pattern.search(effective_subject))
        if matches_in_text or matched_subject:
            bec_hits += 1
            score += 36 if sev == "critical" else 26
            ev_text = matches_in_text[0].group(0) if matches_in_text else effective_subject
            findings.append({
                "id": f"email_bec_pattern_{idx}",
                "category": "email_forensics",
                "severity": sev,
                "title": title,
                "explanation": explanation,
                "evidence": ev_text,
            })
            for m in matches_in_text[:3]:
                sp = _make_span(text, m.start(), m.end(), title, sev, explanation)
                if sp:
                    raw_spans.append(sp)

    if bec_hits >= 2:
        score += 15

    # Calm baseline when authentic headers pass and no anomalies exist
    if not findings and spf == "pass" and (dkim == "pass" or dmarc == "pass"):
        score = 0

    email_risk_score = max(0, min(100, int(score)))
    return {
        "is_email_like": bool(is_email_like),
        "email_risk_score": email_risk_score,
        "header_summary": {
            "from_raw": from_raw,
            "from_display_name": from_display_name,
            "from_email": from_email,
            "from_domain": from_domain,
            "reply_to_email": reply_to_email,
            "reply_to_domain": reply_to_domain,
            "return_path": return_path,
            "subject": effective_subject,
            "spf": spf,
            "dkim": dkim,
            "dmarc": dmarc,
            "reply_to_mismatch": reply_to_mismatch,
            "display_name_spoof": display_name_spoof,
            "dangerous_attachments": dangerous_attachments,
        },
        "findings": findings,
        "spans": _resolve_spans(text, raw_spans),
    }


# ---------------------------------------------------------------------------
# 3. Social Engineering & Protective Signal Forensics
# ---------------------------------------------------------------------------

# Protective clauses (must NOT be negated by malicious URLs or reverse psychology)
_PROTECTIVE_PATTERNS: list[tuple[re.Pattern[str], str, int]] = [
    (
        re.compile(
            r"\b(?:we|our\s+(?:staff|team|representatives?|agents?|employees?|bank)|"
            r"[A-Za-z0-9_-]+(?:\s+(?:staff|support|team|bank))?)\s+(?:will\s+)?never\s+"
            r"(?:ask|asks|call|text|email|request)(?:\s*,\s*(?:text|email|call))*\s+(?:you\s+)?(?:for\s+)?(?:your\s+)?"
            r"(?:(?:pin|password|passcode|otp|upi\s*pin|one[- ]time\s+(?:code|passcode|password)|"
            r"verification\s+code|cvv|ssn|security\s+code|login\s+details|credentials)(?:\s*(?:,|/|or)\s*)?)+[^.!?\n]*",
            re.IGNORECASE,
        ),
        "States that staff will never ask for your PIN, password, UPI PIN, or one-time verification code",
        14,
    ),
    (
        re.compile(
            r"\b(?:if\s+you\s+(?:ever\s+)?(?:suspect|notice|see)\s+(?:fraud|unauthorized\s+activity|suspicious\s+activity)[^.!?\n]*"
            r"(?:call\s+the\s+(?:official\s+)?(?:phone\s+)?number\s+on\s+the\s+back\s+of\s+(?:your\s+)?card|"
            r"ignore\s+unsolicited\s+links|sign\s+in\s+directly))\b[^.!?\n]*",
            re.IGNORECASE,
        ),
        "Advises ignoring unsolicited links and verifying via official card/account channels",
        10,
    ),
    (
        re.compile(
            r"\b(?:we\s+never\s+ask\s+for\s+(?:your\s+)?(?:(?:pin|password|passcode|otp|upi\s*pin|code|cvv|ssn)(?:\s*(?:,|/|or)\s*)?)+[^.!?\n]*)",
            re.IGNORECASE,
        ),
        "Explicitly affirms they never request passwords, PINs, UPI PINs, or OTP codes",
        14,
    ),
    (
        re.compile(
            r"\b(?:do\s+not|don't|never)\s+share\s+(?:this\s+|your\s+)?(?:verification\s+code|otp|code|upi\s*pin|pin|password|passcode)"
            r"(?:\s+with\s+anyone)?[^.!?\n]*",
            re.IGNORECASE,
        ),
        "Explicitly warns you never to share your verification code, PIN, or password with anyone",
        12,
    ),
    (
        re.compile(
            r"\b(?:call\s+the\s+(?:official\s+)?(?:phone\s+)?number\s+on\s+the\s+back\s+of\s+(?:your\s+)?card|"
            r"log\s*(?:in|on)\s+directly\s+(?:through|via)\s+(?:our|the)\s+official\s+(?:app|website)|"
            r"if\s+not\s+done\s+by\s+you,?\s+(?:call|report|dial)\s+\d{4,12})\b[^.!?\n]*",
            re.IGNORECASE,
        ),
        "Advises independent verification via the number on the back of your card or official helpline",
        10,
    ),
    (
        re.compile(
            r"\b(?:if\s+you\s+did\s+not\s+(?:request|initiate)\s+this[, ]+(?:you\s+can\s+)?(?:safely\s+)?(?:ignore|disregard)\s+this)\b[^.!?\n]*",
            re.IGNORECASE,
        ),
        "Provides calm non-coercive instructions to ignore the notice if unrequested",
        8,
    ),
]

_REVERSE_PSYCH_THREAT_RE = re.compile(
    r"\b(?:gift\s*cards?|apple\s+card|google\s+play|steam\s+card|anydesk|teamviewer|"
    r"ultraviewer|quick\s+assist|remote\s+access|screen\s*share|wire\s+transfer|"
    r"send\s+(?:bitcoin|btc|usdt|crypto)|seed\s+phrase|recovery\s+phrase|"
    r"click\s+(?:here|the\s+link\s+below)\s+to\s+(?:verify|login|confirm|unlock)|"
    r"reply\s+with\s+your\s+(?:password|pin|otp|ssn)|"
    r"(?:enter|type|share)\s+(?:your\s+)?upi\s*pin|upi\s*pin\s+(?:dale|daale)|"
    r"scan\s+(?:this\s+|the\s+)?qr\s+(?:code\s+)?to\s+(?:receive|claim)|"
    r"digital\s+arrest|bijli\s+kat)\b|"
    r"(?<![A-Za-z0-9_./\\-])[A-Za-z0-9_()\-]+\.(?:apk|xapk|aab|dmg)\b",
    re.IGNORECASE,
)

# 6 psychological & tactical manipulation axes: (pattern, weight, label, severity, reason)
_SOCIAL_AXIS_RULES: dict[str, list[tuple[re.Pattern[str], int, str, str, str]]] = {
    "urgency_pressure": [
        (
            re.compile(
                r"\b(?:act\s+(?:now|immediately)|urgent\s+(?:action|attention|notice|response)|"
                r"immediate\s+(?:action|attention|verification)|within\s+(?:\d+\s+(?:hours?|minutes?|hrs?|mins?)|24h)|"
                r"final\s+(?:notice|warning|reminder)|last\s+chance|expires?\s+(?:today|tonight|in\s+\d+|soon)|"
                r"before\s+midnight|right\s+away|without\s+delay|must\s+(?:respond|verify|act)\s+(?:now|today|immediately)|"
                r"time[- ]sensitive|limited[- ]time\s+only|deadline\s+(?:is\s+)?today|"
                r"(?:verify|confirm|update|click|respond|act|pay)\s+(?:now|today|immediately|asap|right\s+away)|"
                r"turant|abhi\s+kare|jaldi\s+kare|aakhiri\s+mauka|aaj\s+(?:raat\s+)?(?:9[:.]?30|10[:.]?00|tak)|"
                r"tonight\s+at\s+\d{1,2}[:.]?\d{0,2}\s*(?:pm|am)?)\b",
                re.IGNORECASE,
            ),
            42,
            "Urgency Pressure",
            "high",
            "Creates artificial time pressure to rush compliance before you can verify.",
        ),
        (
            re.compile(
                r"\b(?:asap|hurry|don't\s+wait|do\s+not\s+delay|today\s+only|immediately|turant|abhi)\b",
                re.IGNORECASE,
            ),
            24,
            "Urgency Cue",
            "medium",
            "Pushes rapid action to discourage careful inspection.",
        ),
    ],
    "authority_impersonation": [
        (
            re.compile(
                r"\b(?:internal\s+revenue\s+service|irs\s+(?:agent|officer|notice|audit|refund)|"
                r"social\s+security\s+administration|federal\s+(?:bureau|agent|reserve|trade\s+commission)|"
                r"fbi|department\s+of\s+justice|hmrc|law\s+enforcement|police\s+department|"
                r"microsoft\s+(?:support|security)|apple\s+(?:support|security)|geek\s+squad|"
                r"norton\s+support|mcafee\s+support|fraud\s+(?:department|prevention\s+team)|"
                r"compliance\s+department|customs\s+(?:agency|office)|court\s+order|"
                r"cbi\s*(?:officer|headquarters|mumbai|delhi)?|ncb|narcotics\s+(?:control\s+bureau|department)|"
                r"mumbai\s+customs|delhi\s+police|cyber\s+(?:crime|cell|police)|enforcement\s+directorate|"
                r"trai|rbi\s+(?:officer|department|safe\s+custody)|electricity\s+(?:board|officer|department)|"
                r"bijli\s+vibhag|rto\s+(?:officer|e-?challan|challan)|parivahan)\b",
                re.IGNORECASE,
            ),
            48,
            "Authority Impersonation",
            "high",
            "Invokes a government agency, bank security desk, law enforcement, or utility authority to command obedience.",
        ),
        (
            re.compile(
                r"\b(?:ceo|cfo|chief\s+executive|managing\s+director|hr\s+department|payroll\s+team|"
                r"it\s+helpdesk|official\s+notice|security\s+team|customer\s+protection)\b",
                re.IGNORECASE,
            ),
            30,
            "Organizational Authority Claim",
            "medium",
            "Claims organizational or executive authority to bypass verification.",
        ),
    ],
    "fear_coercion": [
        (
            re.compile(
                r"\b(?:arrest\s+warrant|digital\s+arrest|legal\s+action|criminal\s+charges|lawsuit|prosecution|"
                r"subpoena|seized|warrant\s+issued|money\s+laundering\s+(?:case|investigation)|"
                r"aadhaar\s+(?:linked|parcel|seized|misused)|parcel\s+(?:with|containing)\s+(?:drugs|mdma|contraband)|"
                r"your\s+(?:computer|device|pc)\s+(?:is|has\s+been)\s+(?:infected|hacked|compromised)|"
                r"virus\s+(?:detected|alert)|malware\s+detected|trojan\s+detected|"
                r"permanently\s+(?:closed|suspended|terminated|locked|disabled)|"
                r"electricity\s+(?:power\s+)?(?:will\s+be\s+)?(?:disconnected|cut\s+off)|"
                r"power\s+(?:will\s+be\s+)?disconnected|bijli\s+kat(?:\s+jayeg[ai]|\s+di\s+jayegi)?)\b",
                re.IGNORECASE,
            ),
            55,
            "Fear / Coercion Threat",
            "critical",
            "Uses threats of digital arrest, criminal charges, utility shutoff, malware, or permanent lockout to induce panic.",
        ),
        (
            re.compile(
                r"\b(?:account\s+(?:is\s+|was\s+|has\s+been\s+|will\s+be\s+|may\s+be\s+|could\s+be\s+|might\s+be\s+)?(?:suspended|locked|frozen|restricted|deactivated|closed|compromised|blocked)|"
                r"(?:block|band)\s+ho\s+jayeg[ai]|pan\s*(?:kyc)?\s+(?:expired|blocked|suspended|pending)|"
                r"kyc\s+(?:update|not\s+updated|expired|pending|blocked)|sim\s+(?:will\s+be\s+)?blocked|"
                r"(?<!suspect\s)(?<!notice\s)(?<!report\s)(?<!suspected\s)unauthorized\s+(?:login|access|transaction|charge|activity)|"
                r"suspicious\s+activity\s+detected|data\s+breach|penalty|lose\s+access)\b",
                re.IGNORECASE,
            ),
            40,
            "Account Compromise / Lockout Fear",
            "high",
            "Triggers fear of financial loss, KYC suspension, or sudden account lockout.",
        ),
    ],
    "lure_greed": [
        (
            re.compile(
                r"\b(?:you\s+(?:have\s+)?won|congratulations|selected\s+to\s+win|prize\s+winner|lottery\s+winner|"
                r"sweepstakes|jackpot|mega\s+grant|claim\s+your\s+(?:prize|reward|bonus|airdrop|grant|refund)|"
                r"claim\s+within\s+\d+|crypto\s+airdrop|free\s+(?:airdrop|giveaway|bitcoin|eth|iphone)|"
                r"brand\s+new\s+iphone(?:\s+\d+)?|double\s+your\s+(?:bitcoin|crypto|money|investment)|"
                r"guaranteed\s+(?:returns?|profits?|roi)|100%\s+profit|"
                r"earn\s+[₹$€£]?\d+(?:,\d+)?\s*(?:per|a|daily)?\s*(?:day|hour|week|daily)?|whatsapp\s+task|easy\s+money|"
                r"ghar\s+baithe(?:\s+(?:roz|har\s+din))?(?:\s+[₹rs.]*\s*\d[\d,]*)?\s*kamay?e|"
                r"roz\s+[₹rs.]*\s*\d[\d,]+\s*kamay?e|prepaid\s+task|vip\s+task)\b",
                re.IGNORECASE,
            ),
            55,
            "Financial Lure / Unrealistic Reward",
            "high",
            "Dangles prizes, guaranteed crypto returns, airdrops, or effortless daily task payouts.",
        ),
        (
            re.compile(
                r"\b(?:unclaimed\s+funds|inheritance|tax\s+refund|cash\s+bonus|exclusive\s+offer|"
                r"passive\s+income|work\s+from\s+home|risk[- ]free|free\s+gift|lottery\s+jeeta)\b",
                re.IGNORECASE,
            ),
            34,
            "Reward / Money Lure",
            "medium",
            "Uses financial incentives or free offers to entice interaction.",
        ),
    ],
    "secrecy_isolation": [
        (
            re.compile(
                r"\b(?:(?:do\s+not|don't)\s+(?:tell|inform|contact|call)\s+(?:anyone|anybody|your\s+bank|family|friends|the\s+police)|"
                r"keep\s+this\s+(?:strictly\s+)?(?:confidential|secret|between\s+us)|"
                r"do\s+not\s+hang\s+up|stay\s+on\s+the\s+(?:line|phone)|"
                r"handle\s+this\s+(?:quietly|discreetly)|tell\s+no\s+one|"
                r"can(?:'t|not)\s+(?:take\s+calls|talk\s+right\s+now)|only\s+reply\s+(?:here|to\s+this\s+email)|"
                r"kisi\s+ko\s+(?:mat|na)\s+batay?e|camera\s+on\s+rakhe|"
                r"(?:stay\s+on|join)\s+(?:skype|whatsapp)\s+video\s+call)\b",
                re.IGNORECASE,
            ),
            60,
            "Secrecy & Isolation Tactic",
            "critical",
            "Isolates the target via video-call surveillance or secrecy demands from trusted advisors and banks.",
        ),
        (
            re.compile(
                r"\b(?:strictly\s+confidential|private\s+matter|discreetly|do\s+not\s+discuss|do\s+not\s+mention)\b",
                re.IGNORECASE,
            ),
            35,
            "Confidentiality Pressure",
            "medium",
            "Discourages discussing the request with others.",
        ),
    ],
    "credential_payment_harvest": [
        (
            re.compile(
                r"\b(?:anydesk|teamviewer|ultraviewer|quick\s+assist|install\s+remote\s+(?:access|support)|"
                r"grant\s+remote\s+access|screen\s*share|gift\s*cards?|apple\s+gift\s+card|google\s+play\s+card|"
                r"steam\s+card|scratch\s+off\s+(?:the\s+)?(?:pin|code)|seed\s+phrase|recovery\s+phrase|"
                r"12[- ]word\s+phrase|24[- ]word\s+phrase|private\s+key|connect\s+(?:your\s+)?wallet|"
                r"upi\s*pin\s+(?:dale|daale)|(?:enter|type|share|input|confirm)\s+(?:your\s+|the\s+)?upi\s*pin|"
                r"scan\s+(?:this\s+|the\s+)?qr\s+(?:code\s+)?to\s+(?:receive|accept|claim|get)|"
                r"safe\s+custody\s+account|verification\s+transfer)\b|"
                r"(?<![A-Za-z0-9_./\\-])([A-Za-z0-9_()\-]+\.(?:apk|xapk|aab|dmg))\b",
                re.IGNORECASE,
            ),
            65,
            "High-Risk Payment / APK / Remote-Access Demand",
            "critical",
            "Demands UPI PIN entry to receive money, untraceable payments, sideloaded .apk installers, or remote-desktop control.",
        ),
        (
            re.compile(
                r"\b(?:enter|provide|send|share|reply\s+with|confirm|verify|submit|read\s+back|update|forward)\s+"
                r"(?:your\s+|the\s+)?(?:6[- ]digit\s+(?:whatsapp\s+)?(?:registration\s+|verification\s+)?code|"
                r"password|passcode|upi\s*pin|pin|otp|one[- ]time\s+code|verification\s+code|"
                r"ssn|social\s+security\s+number|cvv|credit\s+card|card\s+details|bank\s+(?:account|details|login)|"
                r"routing\s+number|credentials)\b|"
                r"\b(?:otp\s+batay?e|pin\s+batay?e|wire\s+transfer|send\s+(?:bitcoin|btc|usdt|crypto)|"
                r"(?:customs|redelivery|clearance|processing|release)\s+fee)\b",
                re.IGNORECASE,
            ),
            50,
            "Credential / Code / Fee Harvesting Request",
            "high",
            "Solicits sensitive credentials, WhatsApp/OTP codes, UPI PINs, payment info, or advance fees.",
        ),
    ],
}

_AXIS_LABELS = {
    "urgency_pressure": "Urgency & Time Pressure",
    "authority_impersonation": "Authority Impersonation",
    "fear_coercion": "Fear & Coercion",
    "lure_greed": "Financial Lure & Greed",
    "secrecy_isolation": "Secrecy & Isolation",
    "credential_payment_harvest": "Credential / Payment Harvesting",
}


def analyze_social_engineering(text: str) -> dict:
    """Analyze 6 psychological/tactical manipulation axes and verified protective signals."""
    text = _to_str(text)

    # 1. Detect candidate protective clauses and their spans
    protective_matches: list[tuple[int, int, str, int]] = []
    seen_signals: set[str] = set()
    for pat, label, weight in _PROTECTIVE_PATTERNS:
        for m in pat.finditer(text):
            if label not in seen_signals:
                seen_signals.add(label)
                protective_matches.append((m.start(), m.end(), label, weight))

    protective_ranges = [(s, e) for s, e, _, _ in protective_matches]

    def _inside_protective(s: int, e: int) -> bool:
        return any(p_s <= s and e <= p_e for p_s, p_e in protective_ranges)

    # 2. Score all 6 psychological/tactical axes (excluding phrases inside protective clauses)
    tactics_radar: dict[str, int] = {axis: 0 for axis in _SOCIAL_AXIS_RULES}
    findings: list[dict] = []
    raw_spans: list[dict] = []

    for axis, rules in _SOCIAL_AXIS_RULES.items():
        axis_score = 0
        axis_hits: list[str] = []
        top_sev = "medium"
        top_reason = ""

        for pat, weight, label, sev, reason in rules:
            for m in pat.finditer(text):
                if _inside_protective(m.start(), m.end()):
                    continue
                matched_text = m.group(0)
                if matched_text.lower() not in [h.lower() for h in axis_hits]:
                    axis_hits.append(matched_text)
                    axis_score += weight
                else:
                    axis_score += max(6, weight // 4)
                if _SEVERITY_RANK.get(sev, 0) > _SEVERITY_RANK.get(top_sev, 0) or not top_reason:
                    top_sev = sev
                    top_reason = reason
                sp = _make_span(text, m.start(), m.end(), label, sev, reason)
                if sp:
                    raw_spans.append(sp)

        axis_score = min(100, axis_score)
        tactics_radar[axis] = axis_score

        if axis_score >= 25 and axis_hits:
            sev_out = "critical" if (axis_score >= 70 and top_sev == "critical") else ("high" if axis_score >= 45 else top_sev)
            findings.append({
                "id": f"social_{axis}",
                "category": "social_engineering",
                "severity": sev_out,
                "title": f"{_AXIS_LABELS[axis]} Detected",
                "explanation": top_reason,
                "evidence": "; ".join(axis_hits[:3]),
            })

    # 3. Evaluate protective signals vs reverse psychology
    url_check = analyze_urls(text)
    has_malicious_url = url_check["url_risk_score"] >= 25
    has_reverse_psych_threat = bool(_REVERSE_PSYCH_THREAT_RE.search(text))
    high_manipulation = (
        tactics_radar["fear_coercion"] >= 40
        or tactics_radar["lure_greed"] >= 40
        or tactics_radar["secrecy_isolation"] >= 35
        or tactics_radar["credential_payment_harvest"] >= 35
    )

    protective_signals: list[str] = []
    protective_adjustment = 0
    reverse_psych_detected = False

    if protective_matches:
        if has_malicious_url or has_reverse_psych_threat or high_manipulation:
            reverse_psych_detected = True
            # Scammer using fake reassurance ("we never ask for...") alongside a real threat
            findings.append({
                "id": "social_reverse_psychology",
                "category": "social_engineering",
                "severity": "high",
                "title": "Deceptive Reassurance / Reverse-Psychology Language",
                "explanation": (
                    "Combines security-sounding reassurance language with suspicious links, "
                    "coercion, remote-access, or payment/credential requests."
                ),
                "evidence": text[protective_matches[0][0]:protective_matches[0][1]],
            })
        else:
            protective_signals = [item[2] for item in protective_matches]
            total_red = sum(item[3] for item in protective_matches)
            protective_adjustment = -min(30, max(10, total_red))

    # 4. Blend 6-axis radar + protective adjustment into social_risk_score (0..100)
    scores_sorted = sorted(tactics_radar.values(), reverse=True)
    max_axis = scores_sorted[0]
    if max_axis == 0 and not reverse_psych_detected:
        social_risk_score = 0
    else:
        top3_avg = sum(scores_sorted[:3]) / 3.0
        synergy = sum(1 for val in scores_sorted[1:] if val >= 35) * 8
        blended = max(
            int(round(0.50 * max_axis + 0.35 * top3_avg + min(20, synergy))),
            int(round(0.85 * max_axis)),
        )
        if reverse_psych_detected:
            blended += 15
        social_risk_score = max(0, min(100, blended + protective_adjustment))

    return {
        "social_risk_score": social_risk_score,
        "tactics_radar": tactics_radar,
        "protective_signals": protective_signals,
        "protective_adjustment": protective_adjustment,
        "findings": findings,
        "spans": _resolve_spans(text, raw_spans),
    }
