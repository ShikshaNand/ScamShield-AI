# 🛡️ ScamShield AI

**Explainable Cyber-Forensic Scam, Phishing & Social-Engineering Analyzer**

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Backend-Flask-000000?logo=flask&logoColor=white)](https://flask.palletsprojects.com/)
[![scikit-learn](https://img.shields.io/badge/ML-scikit--learn-F7931E?logo=scikit-learn&logoColor=white)](https://scikit-learn.org/)
[![Offline-First AI](https://img.shields.io/badge/AI-Offline--First%20Hybrid-10B981)](#optional-live-llm-setup)

ScamShield AI is a local-first cyber-forensic workstation that evaluates suspicious messages, URLs, emails, fake offers, and social-engineering scripts across a **0–100 risk scale**—explaining *exactly why* something is dangerous (or safe) and giving tailored, step-by-step defensive and incident-recovery guidance.

---

## Problem & Solution

Modern scams rarely rely on a single indicator. Attackers combine spoofed domains, forged RFC-822 headers, urgency or fear tactics, and reverse-psychology phrasing that tricks simplistic keyword filters—while authentic bank security reminders (e.g., *"We will never ask for your PIN, password, or OTP"*) frequently trigger false alarms in naive classifiers.

ScamShield AI solves both sides by fusing **supervised NLP classification** with **deterministic cyber-forensics** across **five threat vectors** plus **legitimate hard negatives**:

1. **Phishing Messages (`phishing_message`)** — SMS/parcel delivery fees, toll alerts, bank lockout lures, and 2FA theft.
2. **Fraudulent Websites / URLs (`fraudulent_website`)** — Punycode (`xn--`), Unicode homoglyphs, leet-speak brand typosquats, brand-in-subdomain spoofs, raw IP hosts, `@` credential syntax, risky TLDs, shorteners, and insecure HTTP auth paths.
3. **Fake Offers & Giveaways (`fake_offer`)** — Lottery wins, crypto airdrops, wallet-drain lures, and WhatsApp/Telegram task scams.
4. **Suspicious / Spoofed Emails (`suspicious_email`)** — Business Email Compromise (BEC), wire/gift-card fraud, `From` vs. `Reply-To` mismatches, display-name spoofing, `SPF`/`DKIM`/`DMARC` failures, and double-extension attachments (e.g., `.pdf.exe`).
5. **Social-Engineering Attempts (`social_engineering`)** — Tech-support remote access (`AnyDesk`/`TeamViewer`), IRS/government coercion, OTP extraction, and romance-crypto grooming.
6. **Legitimate Hard Negatives (`legitimate`)** — Recognizes verified protective notices (such as authentic bank alerts advising users never to share codes and to call the number on the back of their card) when no malicious URLs or spoofed headers are present.

---

## Hybrid Architecture

```mermaid
flowchart LR
    UI["Input Studio<br/>(Text, URL, RFC-822 Headers)"] --> API["Flask REST API<br/>(/api/analyze)"]
    API --> ML["ML Classifier<br/>(Word 1-2 + Char_WB 3-5 TF-IDF)"]
    API --> URL["URL Forensics<br/>(Homoglyphs, Brand Edit Dist, TLDs)"]
    API --> EMAIL["Email Header & BEC<br/>(SPF/DKIM/DMARC, Reply-To, Attachments)"]
    API --> SOC["6-Axis Social Radar<br/>(& Protective Signals)"]
    API -. "Optional (<= 7.5s)" .-> LLM["Live LLM Enrichment<br/>(Gemini / OpenAI / Ollama)"]
    ML --> CAL["Risk Calibration &<br/>Non-Overlapping Span Merger"]
    URL --> CAL
    EMAIL --> CAL
    SOC --> CAL
    LLM -.-> CAL
    CAL --> GUIDE["Explainable Guidance &<br/>5-Stage Recovery Triage"]
    GUIDE --> DASH["X-Ray Cyber-Forensic Dashboard<br/>(SVG Gauge, Radar, Anatomy & Checklist)"]
```

---

## Key Features & Explainability Highlights

- **Interactive X-Ray Evidence Highlighter**: Renders exact character-offset `annotated_spans` inline (`critical`, `high`, `medium`) with an interactive Evidence Inspector bar showing each phrase's rule label and forensic reason on hover, focus, or click.
- **Custom SVG Risk Gauge & 6-Axis Psychological Manipulation Radar**: Visualizes overall calibrated risk (`0–100`), verdict tier (`safe`, `caution`, `high_risk`, `critical`), confidence %, and six behavioral axes (`urgency_pressure`, `authority_impersonation`, `fear_coercion`, `lure_greed`, `secrecy_isolation`, `credential_payment_harvest`).
- **ML Classifier Attribution & Model Card Telemetry**: Displays scam vs. legitimate probabilities, `top_risk_tokens` vs. `top_safe_tokens`, per-class distributions, and an **AI Engine Model Card** modal served from `/api/model-info` (showing `strict_split_before_fit: true` on the 215-item corpus, `LogisticRegression` vs. `MultinomialNB` validation comparison, and the 2×2 binary confusion matrix—achieving `1.0` scam F1 and `0.8582` macro F1 on the 48-sample held-out split).
- **URL & RFC-822 Email Anatomy Inspector**: Breaks down extracted URLs (domain, TLD, scheme, impersonated brand, red-flag pills) alongside parsed `Authentication-Results` (`SPF`, `DKIM`, `DMARC`), `From` vs. `Reply-To` comparisons, display-name spoofing alerts, and dangerous attachment warnings.
- **Do NOT vs. Safe Next Steps & Verification Checklist**: Pairs color-coded defensive prohibitions and verification steps with an interactive checklist that tracks completion progress.
- **5-Stage "Already Interacted?" Instant Recovery Triage Wizard**: Actionable incident response tabs tailored to exposure severity (`viewed_only`, `clicked_link`, `entered_credentials`, `shared_otp_or_paid`, `installed_remote_app`).
- **1-Click Sample Threat Library, Scan History & Dark/Light Theme**: Includes 8 curated threat and legitimate-control presets (`/api/samples`), browser `localStorage` scan history with 1-click reload, clipboard report export, and persisted Dark/Light cyber-forensic themes.

---

## Security-by-Design

- **Inert URL Rendering Only**: Extracted and analyzed URLs are rendered exclusively inside inert `<code>` elements—never as clickable `<a href>` links—preventing accidental navigation to malicious destinations.
- **Strict XSS Protection**: All user inputs, scanned strings, headers, and backend telemetry are sanitized through `escapeHtml()` or DOM `textContent` / `createTextNode()` APIs. Raw XSS payloads pass safely through `/api/analyze` without DOM execution.
- **Session-Only LLM Credentials**: Optional browser-entered API keys stay strictly in browser `sessionStorage` and memory (never written to `localStorage` or disk), and `engine/llm_enricher.py` scrubs configured secrets from sanitized output.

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

ScamShield AI operates **100% offline by default** (`provider: "none"` / `"local-hybrid"`). You can optionally add semantic commentary from a live LLM in either of two ways:

1. **Server Environment Variables** (used when `provider` is `"auto"` or omitted):
   - **Google Gemini**: set `GEMINI_API_KEY` or `GOOGLE_API_KEY`
   - **OpenAI**: set `OPENAI_API_KEY`
2. **In-Browser Settings Modal**:
   - Click **LLM Settings** in the top header and select `none`, `auto`, `gemini`, `openai`, or `ollama` (for local Ollama endpoints such as `http://127.0.0.1:11434`).
   - All live calls enforce a strict `7.5s` timeout and fall back cleanly to local-hybrid mode if unavailable.

---

## API Reference

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/` | Serves the single-page ScamShield AI dashboard (`static/index.html`) |
| `GET` | `/api/health` | Returns engine status (`"ScamShield Hybrid AI v1.0"`) and `llm_env_configured` flag |
| `GET` | `/api/samples` | Returns 8 curated threat & legitimate control presets |
| `GET` | `/api/model-info` | Returns ML corpus stats, `strict_split_before_fit`, validation metrics, model comparison & confusion matrix |
| `POST` | `/api/analyze` | Analyzes `{content, content_type, sender, reply_to, subject, url, llm_config}` (returns HTTP `400` on empty/invalid input) |

---

## Project Layout

```text
ScamShield-AI/
├── app.py                     # Flask server & REST API endpoints
├── requirements.txt           # Python dependencies
├── README.md                  # Project documentation
├── engine/
│   ├── __init__.py
│   ├── analyzer.py            # Hybrid risk calibration, span merging & orchestration
│   ├── corpus.py              # 215-item labeled corpus & 8 interactive sample presets
│   ├── forensics.py           # URL, RFC-822 email header & 6-axis social forensics
│   ├── guidance.py            # Actionable guidance, checklists & 5-stage recovery triage
│   ├── llm_enricher.py        # Optional Gemini / OpenAI / Ollama enrichment with fallback
│   └── ml_classifier.py       # FeatureUnion TF-IDF pipeline & validation model card
├── static/
│   ├── index.html             # Semantic dashboard markup & modals
│   ├── styles.css             # Dark & light cyber-forensic design system
│   ├── charts.js              # Custom SVG radial risk gauge & 6-axis radar chart
│   └── app.js                 # UI controller, X-Ray highlighter, history & API client
└── tests/
    └── test_api_and_engine.py # Unit & Flask API integration test suite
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
node --check static/app.js
```
