# ThreatLens — Real-Time AI & Heuristic Threat Intelligence

An all-in-one **Phishing, Malware, `.exe` Virus, APK Trojan, and Steganography Image Detection** platform featuring a dark-mode **9-module ThreatLens Web Dashboard**, a **Python FastAPI** backend powered by live threat-intelligence APIs, and the **ThreatLens Live Guard** Chrome/Edge Manifest V3 Browser Extension.

---

## Project Structure

```text
shieldguard_project/
├── backend/
│   ├── main.py                  # FastAPI server (CORS for localhost & chrome-extension://*)
│   ├── requirements.txt         # Python dependencies
│   └── .env.example             # Environment variable template for API keys
├── frontend/
│   └── index.html               # Self-contained 9-module ThreatLens Web Dashboard
├── threatlens-extension/
│   ├── manifest.json            # Manifest V3 extension manifest
│   ├── background.js            # Service worker (tab URL guard, API relay, notifications)
│   ├── content.js               # Link guard, Gmail/Outlook & WhatsApp Web observers
│   ├── styles.css               # Floating ThreatLens Alert Toast styles
│   ├── popup.html               # Extension popup UI
│   ├── popup.js                 # Extension popup state & toggle controller
│   └── icons/                   # Extension PNG icons (16, 48, 128)
└── README.md                    # Setup, API keys, extension install & verification guide
```

---

## 1. Backend Setup (FastAPI)

### Install Dependencies
```bash
cd backend
pip install -r requirements.txt
```

### Configure Live Threat-Intelligence API Keys (Optional)
Copy `backend/.env.example` to `backend/.env` and add any keys you have:

```env
VIRUSTOTAL_API_KEY=your_virustotal_v3_key
GOOGLE_SAFE_BROWSING_API_KEY=your_google_safe_browsing_v4_key
GEMINI_API_KEY=your_google_gemini_api_key
```

> **Graceful Fallback:** Any unconfigured key—or running offline without the FastAPI server—automatically falls back to the built-in static binary and heuristic engines.

### Run the Backend Server
```bash
cd backend
uvicorn main:app --host 127.0.0.1 --port 8000 --reload
```

Verify health & dashboard:
- Health API: `http://localhost:8000/api/health`
- Web Dashboard: `http://localhost:8000/` (or open `frontend/index.html` directly)

---

## 2. ThreatLens Live Guard Browser Extension (Chrome / Edge)

1. Open `chrome://extensions` (Chrome) or `edge://extensions` (Microsoft Edge).
2. Enable **Developer mode** (top-right toggle).
3. Click **Load unpacked** and select the `threatlens-extension` folder.
4. Pin **ThreatLens Live Guard** to the toolbar to view live backend status, daily scan/block counters, and toggle:
   - **Web & Link Auto-Guard** — Automatically scans navigated URLs and intercepts suspicious external links (`http://`, raw IPs, `paypa1` typosquatting, `.xyz`/`.tk` phishing paths).
   - **Email Phishing Auto-Scan** — Watches opened messages on `mail.google.com` and `outlook.live.com` (`MutationObserver`), scanning sender, subject, body, and embedded links via `/api/scan/message` and `/api/scan/url`.
   - **WhatsApp Image (`.png`) & Chat Guard** — Watches `web.whatsapp.com` for incoming images (`blob:`/`.png`/`.jpg`) and chat messages, running QR/image/payload checks via `/api/scan/image` and `/api/scan/message` with `WeakSet` + hash deduplication.

When a `SUSPICIOUS` or `UNSAFE` threat is detected, ThreatLens injects a floating alert toast on the active page (with **Dismiss** and **Open Full Report in ThreatLens** actions) and sends a native Chrome system notification.

---

## 3. Included Dashboard Modules (9 Tabs)

1. **Message & Email** — Phishing lures, credential/OTP harvesting, sender mismatch, and `gemini-2.5-flash` deep analysis.
2. **URL Inspector** — Raw IP, HTTP, punycode (`xn--`), `@` masking, shorteners, high-risk TLDs, Google Safe Browsing, and VirusTotal.
3. **QR Phishing (Quishing)** — Local `jsQR` decoder + URL/UPI scam analyzer.
4. **Email Header (`.eml`)** — SPF, DKIM, DMARC, and `From` vs. `Reply-To` spoofing checks.
5. **Virus File (`.exe`)** — Magic bytes vs. extension spoofing, RLO `\u202E`, double extensions, Shannon entropy, PE APIs, macros/PowerShell, and VirusTotal v3.
6. **Virus Image** — Trailing payloads after PNG `IEND` / JPEG `FF D9` / GIF `0x3B`, polyglot ZIPs, SVG XSS, EXIF code injection, and Gemini Vision.
7. **APK Trojan** — ASCII & UTF-16LE Android manifest permission inspection.
8. **Password Check** — Offline entropy scorer + privacy-safe Have I Been Pwned k-Anonymity check.
9. **Batch Scanner** — Multi-URL/message and multi-file scanning with **Export CSV Report** (`threatlens_audit_YYYY-MM-DD.csv`).

---

## 4. API Endpoints

Both `/api/scan/*` and `/api/scan-*` routes are active:
- `GET /api/health`
- `POST /api/scan/url` (alias `/api/scan-url`)
- `POST /api/scan/message` (alias `/api/scan-message`)
- `POST /api/scan/file` (alias `/api/scan-file`)
- `POST /api/scan/image` (alias `/api/scan-image`)
