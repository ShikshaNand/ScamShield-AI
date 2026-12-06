# 🛡️ ScamShield AI (v2.0)

**Explainable Cyber-Forensic Scam, SMS Smishing, WhatsApp, Email & URL Analyzer**

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Backend-Flask-000000?logo=flask&logoColor=white)](https://flask.palletsprojects.com/)
[![scikit-learn](https://img.shields.io/badge/ML-scikit--learn-F7931E?logo=scikit-learn&logoColor=white)](https://scikit-learn.org/)
[![Offline-First AI](https://img.shields.io/badge/AI-Offline--First%20Hybrid-10B981)](#optional-live-llm-setup)

ScamShield AI is a local-first cyber-forensic workstation that inspects suspicious SMS texts, WhatsApp messages and chat exports, URLs, emails, fake offers, and social-engineering scripts across a **0–100 risk scale**—explaining *exactly why* something is dangerous (or safe) and delivering actionable defensive and incident-recovery guidance.

---

## Problem & Solution

Modern scams combine spoofed links, forged email headers, fake mobile sender IDs, Hinglish/regional urgency lures, and reverse-psychology wording that defeats naive keyword filters—while authentic bank reminders (e.g., *"Bank never asks for OTP/PIN/UPI PIN"* from verified TRAI DLT headers like `AX-HDFCBK-S`) often cause false positives.

ScamShield AI solves both challenges by fusing **supervised NLP classification** with **deterministic cyber-forensics** across **five threat vectors** plus **legitimate hard negatives**:

1. **Phishing Messages & SMS Smishing (`phishing_message` / `sms`)** — Bank PAN/KYC block alerts, tonight electricity-cut personal-mobile lures, RTO/FASTag `.apk` sideloads, toll/parcel redelivery fees, and Hinglish smishing.
2. **Fraudulent Websites / URLs (`fraudulent_website` / `url`)** — Punycode (`xn--`), Unicode homoglyphs, leet-speak brand typosquats, brand-in-subdomain spoofs, raw IP hosts, `@` credential syntax, risky TLDs, shorteners, `.apk`/`.xapk` package paths, and insecure HTTP auth paths.
3. **Fake Offers & WhatsApp Task Scams (`fake_offer` / `whatsapp`)** — UPI Collect/QR PIN receive traps, YouTube-like/Google-review prepaid VIP task scams, crypto airdrops, lotteries, and foreign VoIP recruiter lures.
4. **Suspicious / Spoofed Emails (`suspicious_email` / `email`)** — Business Email Compromise (BEC), wire/gift-card fraud, `From` vs. `Reply-To` mismatches, display-name spoofing, `SPF`/`DKIM`/`DMARC` failures, and double-extension attachments (`.pdf.exe`).
5. **Social-Engineering & Digital Arrest (`social_engineering` / `social`)** — Fake Police/CBI/Customs "Digital Arrest" Aadhaar video-call coercion, AnyDesk/TeamViewer remote-access vishing, and 6-digit WhatsApp hijack traps.
6. **Legitimate Hard Negatives (`legitimate`)** — Accurately passes verified TRAI DLT banking notices (`AX-HDFCBK-S`, `VM-SBIBNK-S`), real 2FA reminders, official domain receipts, and normal multi-turn WhatsApp chats with low risk scores.

---

## Hybrid Architecture

```mermaid
flowchart LR
    UI["Input Studio<br/>(SMS, WhatsApp, URL, Email, Chat)"] --> API["Flask REST API<br/>(/api/analyze + LRU Cache)"]
    API --> ML["ML Classifier<br/>(Word 1-2 + Char_WB 3-5 TF-IDF)"]
    API --> MSG["Messaging Forensics<br/>(TRAI DLT, UPI, APK, Digital Arrest)"]
    API --> URL["URL Forensics<br/>(Homoglyphs, Brand Edit Dist, TLDs)"]
    API --> EMAIL["Email Header & BEC<br/>(SPF/DKIM/DMARC, Reply-To, Attachments)"]
    API --> SOC["6-Axis Social Radar<br/>(& Protective Signals)"]
    API -. "Optional (<= 7.5s)" .-> LLM["Live LLM Enrichment<br/>(Gemini / OpenAI / Ollama)"]
    ML --> CAL["Risk Calibration &<br/>O(N log N) Span Merger"]
    MSG --> CAL
    URL --> CAL
    EMAIL --> CAL
    SOC --> CAL
    LLM -.-> CAL
    CAL --> GUIDE["Explainable Guidance,<br/>Knowledge Cards & 5-Stage Triage"]
    GUIDE --> DASH["Progressive 4-Tab Dashboard<br/>(Summary, Deep Forensics, AI & Recovery)"]
```

---

## Key Features & Explainability Highlights

- **Progressive-Disclosure 4-Tab Workspace**: Keeps the surface clean with a compact **Verdict Hero Card** (SVG Risk Gauge, platform pill, latency/cache badge, and `Show All Sections / Tabbed View` toggle) above four focused tabs: **Summary & Guidance**, **Deep Forensics**, **AI & Psychology**, and **Recovery & Checklist**.
- **First-Class SMS & WhatsApp Input Studio**: Dedicated `SMS / Text` and `WhatsApp` tabs with sender-type guidance (`AX-HDFCBK-S` vs. `+91` mobile), quick **Paste** button, `Ctrl+Enter` scan shortcut, and 10 curated scenarios with filter pills (`All`, `SMS`, `WhatsApp`, `Web & Email`, `Safe`).
- **Interactive X-Ray Message Highlighter**: Frames SMS and WhatsApp scans with sender classification and `Forwarded` alerts, highlighting exact character-offset `annotated_spans` (`critical`, `high`, `medium`) with a click/hover Evidence Inspector bar.
- **"Know This Scam" Cards & Built-in Digital Safety Field Guide**: Dynamic educational cards paired with a searchable 6-chapter **Safety Guide** modal (`static/knowledge.js`) covering TRAI DLT header decoding (`-S`, `-T`, `-G`, `-P`), UPI PIN & `.apk` rules, the "Digital Arrest" myth-buster, URL reading, Email/BEC defense, and emergency helplines (`1930`, `cybercrime.gov.in`, Chakshu, `1909`, FTC/IC3).
- **Hybrid Risk Breakdown & 6-Axis Radar (`static/charts.js`)**: Custom SVG horizontal `score_breakdown` bar chart alongside the 6-Axis Psychological Manipulation Radar and supervised ML token attribution (`top_risk_tokens` vs. `top_safe_tokens`).
- **AI Engine Model Card Telemetry**: `/api/model-info` reports `strict_split_before_fit: true` on the 296-item corpus (`230` train / `66` validation), `LogisticRegression` vs. `MultinomialNB` validation metrics (`0.9895` scam F1, `0.9349` macro F1, `1.0` PR-AUC), and the 2×2 binary confusion matrix (`[[47, 1], [0, 18]]`).
- **5-Stage Recovery Triage & Interactive Checklist**: Tracks verification progress live and maps concrete recovery steps across `viewed_only`, `clicked_link`, `entered_credentials`, `shared_otp_or_paid`, and `installed_remote_app`.

---

## Security-by-Design

- **Inert `<code>`-Only URL & UPI Rendering**: Extracted URLs and UPI IDs are rendered strictly as inert `<code>` text—never clickable `<a href>` links.
- **Strict XSS Escaping**: All user input, headers, findings, and X-Ray slices are escaped via `escapeHtml()` or DOM `textContent` / `createTextNode()` APIs, with `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer` response headers.
- **Session-Only LLM Credentials**: Optional browser-entered API keys remain strictly in browser `sessionStorage` and memory (never written to `localStorage` or disk), and server logs/responses scrub configured secrets.

---

## Quick Start

### 1. Clone & Install

```bash
git clone https://github.com/ShikshaNand/ScamShield-AI.git
cd ScamShield-AI
pip install -r requirements.txt
```

### 2. Launch Locally

```bash
python app.py
```

Open your browser to:

```text
http://127.0.0.1:5000
```

---

## Optional Live LLM Setup

ScamShield AI runs **100% offline by default** (`provider: "none"` / `"local-hybrid"`). To enable optional semantic commentary:

1. **Server Environment Variables** (used when `provider` is `"auto"` or omitted):
   - **Google Gemini**: set `GEMINI_API_KEY` or `GOOGLE_API_KEY`
   - **OpenAI**: set `OPENAI_API_KEY`
2. **In-Browser Settings Modal**:
   - Click **LLM Settings** in the top header and choose `none`, `auto`, `gemini`, `openai`, or `ollama` (for local endpoints such as `http://127.0.0.1:11434`).
   - All live calls enforce a strict `7.5s` timeout and fall back cleanly to local-hybrid mode if unavailable.

---

## API Reference

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/` | Serves the single-page ScamShield AI dashboard (`static/index.html`) |
| `GET` | `/api/health` | Returns engine status (`"ScamShield Hybrid AI v1.0"`) and `llm_env_configured` flag |
| `GET` | `/api/samples` | Returns 10 curated SMS, WhatsApp, URL, Email, Social & Safe control presets |
| `GET` | `/api/model-info` | Returns ML corpus stats, `strict_split_before_fit`, validation metrics, model comparison & confusion matrix |
| `POST` | `/api/analyze` | Returns full hybrid risk verdict, `messaging_analysis`, `score_breakdown`, `knowledge_cards`, `latency_ms`, `cached`, URL/email anatomy, spans & guidance |

---

## Project Layout

```text
ScamShield-AI/
├── app.py                        # Flask server, security headers, gzip & REST API
├── requirements.txt              # Python dependencies
├── README.md                     # Project documentation
├── engine/
│   ├── __init__.py
│   ├── analyzer.py               # Hybrid calibration, O(N log N) span merge & LRU cache
│   ├── corpus.py                 # 296-item labeled corpus & 10 interactive presets
│   ├── forensics.py              # URL, RFC-822 email header & 6-axis social forensics
│   ├── messaging_forensics.py    # SMS DLT, WhatsApp, UPI, APK & Digital Arrest forensics
│   ├── guidance.py               # Guidance, knowledge cards & 5-stage recovery triage
│   ├── llm_enricher.py           # Optional Gemini / OpenAI / Ollama enrichment
│   └── ml_classifier.py          # FeatureUnion TF-IDF pipeline & cached prediction
├── static/
│   ├── index.html                # Semantic progressive-disclosure dashboard & modals
│   ├── styles.css                # Dark & light cyber-forensic design system
│   ├── charts.js                 # Custom SVG risk gauge, score breakdown & radar chart
│   ├── knowledge.js              # Searchable 6-chapter Digital Safety Field Guide
│   └── app.js                    # UI controller, X-Ray highlighter, history & API client
└── tests/
    └── test_api_and_engine.py    # Unit & Flask API integration test suite
```

---

## Testing & Verification

Run the Python unit and API integration test suite:

```bash
python -m unittest discover -s tests -v
```

Verify frontend JavaScript syntax with Node.js:

```bash
node --check static/charts.js
node --check static/knowledge.js
node --check static/app.js
```
