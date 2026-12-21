# Sentinel AI – Explainable Cyber Trust Assistant

Sentinel AI is a production-ready, AI-powered cybersecurityCommand Dashboard and Chrome Browser Extension designed to protect users from phishing, scams, malicious activity, and domain impersonations. 

By utilizing **Explainable AI (XAI)**, **Website Digital DNA**, and **Scam NLP analysis**, Sentinel AI doesn't just block dangerous pages—it explains *why* the trust score was calculated in a clean, interactive command dashboard inspired by Microsoft Defender and Cloudflare.

---

## 🏗️ Platform Architecture & Directory Structure

```
sentinel-ai/
├── README.md                  # Comprehensive platform documentation
├── LICENSE                    # MIT Open-source license
├── .gitignore                 # Version control exclusion map
├── extension/                 # Chrome MV3 Extension
│   ├── manifest.json          # Elevated permissions (NetRequest, Downloads, WebNavigation)
│   ├── popup.html             # Mini popup UI
│   ├── popup.css              # Cyber-themed styling (Dark Mode)
│   ├── popup.js               # Mini popup controller with local fallback
│   ├── background.js          # Service worker (intercepts downloads, requests, redirects)
│   ├── content.js             # DOM inspector, QR code locator, DNA extractor
│   ├── dashboard.html         # Full-screen cybersecurity dashboard
│   ├── dashboard.css          # Styling for charts, timeline, and chat
│   └── dashboard.js           # Visualizer, timeline controller, chat router
└── backend/                   # Python FastAPI & AI Backend
    ├── requirements.txt       # Unified library dependencies
    ├── database.py            # SQLite storage (history, DNA database, blocklists)
    ├── train_models.py        # TensorFlow/Scikit-learn model trainer script
    ├── models/
    │   ├── intent_classifier.py  # Intent prediction (e.g., Banking Fraud, Malware)
    │   ├── nlp_scam_detector.py  # NLP psychological manipulation detector
    │   └── explainable_ai.py     # SHAP-style explanation generator
    └── utils/
        ├── ssl_verifier.py       # SSL certificate check & mixed content audit
        ├── whois_auditor.py      # Registrar and domain age auditor
        ├── dns_intel.py          # DNS lookup & host lookup
        ├── dna_fingerprinter.py  # Website Digital DNA hash generator
        ├── behavior_score.py     # Evaluates scripts, redirects, and permissions
        ├── download_scanner.py   # Download intercept verification and hash audits
        ├── qr_decoder.py         # QR Code extraction & decoding
        └── privacy_analyzer.py   # Tracker blocker and privacy score compiler
```

---

## ⚡ Core Features Implemented

1. **Explainable Cyber Trust Score**: Generates a 0–100 score partitioned across 7 categories: URL Safety, SSL Security, Domain Reputation, Website Behavior, Content Safety, Privacy, and Brand Authenticity.
2. **URL Risk Analysis**: Detects typo-squatting, IP hosting, character entropy, and shortening services.
3. **SSL & HTTPS Verification**: Audits cert issuer, expiration days, cipher validity, and counts mixed content links.
4. **Domain Intelligence**: Runs registry checks for registration age, registrar metadata, and queries DNS records (A, MX, NS, TXT).
5. **Website Digital DNA**: Extracts DOM properties, styles, and scripts to generate a SHA-256 fingerprint, alerting users if trusted sites suddenly change layout (potential hijack/clone).
6. **Website Behavior Analysis**: Evaluates redirect loops, hidden iframes, permission requests (camera/mic/clipboard), obfuscated JS, and web crypto-miners.
7. **Attack Intent Prediction (AI)**: Softmax classifier predicts malicious class profiles (Credential Theft, Banking Fraud, Fake Shopping, Malware, Crypto Scam, Safe).
8. **Explainable AI Engine**: Simulates a local SHAP evaluation to list exact score attributions.
9. **Brand Impersonation Detection**: Compares page titles and domains against brand catalogs to catch spoofs.
10. **Scam Language Detection (NLP)**: Evaluates page copy to identify psychological triggers (Greed, Urgency, Fear, Safe text).
11. **Download Safety Scanner**: Intercepts `chrome.downloads`, audits signatures, and blocks high-risk binaries.
12. **QR Code Security**: Automatically extracts QR images, decodes targets via cloud APIs, and audits landing destinations.
13. **Privacy & Cookie Analyzer**: Audits browser fingerprinting tags, cookie count, and checks for Privacy Policies.
14. **Risk Timeline Visualizer**: Chronologically logs audit traces in an interactive UI timeline.
15. **Threat Intelligence Integration**: Seeds and queries IOC blocklists in SQLite.
16. **AI Command Dashboard**: Renders full-page telemetry command command tools, tables, and details.
17. **AI Security Assistant**: Incorporates a conversational chatbot answering security queries.

---

## 🚀 Getting Started

### 1. Install Python Dependencies
Ensure Python is installed on your machine. Install backend requirements:
```bash
python -m pip install -r backend/requirements.txt
```

### 2. Train AI Classifier Models
Execute the gradient descent training script to generate the Softmax weights and vocabulary mappings:
```bash
python backend/train_models.py
```
This output-generates:
* `backend/models/intent_weights.json` (Intent Prediction Weights)
* `backend/models/nlp_weights.json` (NLP Text Classification Weights)
* `backend/models/vocab.json` (Text Token Vocabulary Indexes)

### 3. Launch FastAPI Server
Start the local API engine hosting the analysis routes:
```bash
python backend/main.py
```
The server will bind to `http://127.0.0.1:8000`.

### 4. Load the Chrome Extension
1. Open Google Chrome.
2. Navigate to `chrome://extensions/`.
3. Toggle **Developer mode** to **ON** (top-right corner).
4. Click **Load unpacked** (top-left corner).
5. Choose the **`extension`** folder inside the Sentinel AI root folder (`d:\sentinel-ai\extension`).
6. Pin the **Sentinel AI Shield Logo** to your toolbar.
7. Click the logo while visiting websites to run audits or launch the command dashboard!
