# AegisGuard: Open-Source Multilingual Phishing & Scam Defense Engine

A lightweight, self-hostable FastAPI security engine built to protect small businesses, nonprofits, and community organizations from multilingual text phishing, malicious links, and voice-note social engineering.

## Why AegisGuard?
Small organizations operate daily on messaging platforms like WhatsApp and Telegram, where modern scams bypass English-only filters using regional languages, code-mixed scripts (such as Tenglish or Hinglish), and manipulative voice notes. AegisGuard provides a zero-retention, open-source security layer that any organization can self-host.

## System Architecture
```mermaid
graph LR
    A["Message Channels - WhatsApp, Telegram, SMS"] --> B["FastAPI Ingestion Gateway"]
    B --> |"/v1/scan/message"| C["Text & URL Pipeline"]
    B --> |"/v1/scan/voice"| D["faster-whisper Audio Transcription"]
    D --> C
    C --> E["Multilingual mDeBERTa-v3 Classifier"]
    C --> F["Zero-Trust Link & TLD Inspector"]
    E --> G["Risk Scoring & Explanability Engine"]
    F --> G
    G --> H["JSON Verdict: SAFE, SUSPICIOUS, or HIGH_RISK"]
```

## Key Capabilities
- **Multilingual Scam Classifier:** Detects urgency cues, OTP theft, and financial impersonation across regional languages and code-mixed scripts using `mDeBERTa-v3`.
- **Voice-Note Scam Shield:** Transcribes audio voice notes via `faster-whisper` and evaluates the transcript for vishing patterns.
- **Ziro-Trust Link Inspector:** Flags shortened URLs (`bit.ly`, `tinyurl.com`) and high-risk top-level domains (`.xyz`, `.top`, `.click`).
- **Zero Data Retention:** Stateless API ensures uploaded voice files and messages are purged immediately after scanning.

## Quickstart

### 1. Local Setup
```bash
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --reload
```

### 2. Docker Deployment
```bash
docker build -t aegisguard .
docker run -p 8000:8000 aegisguard
```

## Multilingual API Test Examples

### Example 1: English KYC Phishing Link
```bash
curl -X POST "http://127.0.0.1:8000/v1/scan/message" \
     -H "Content-Type: application/json" \
     -d '{"text": "Urgent! Your bank KYC is suspended. Click http://verify-kyc-update.xyz and share OTP now."}'
```

### Example 2: Telugu-English Code-Mixed UPI Scam
```bash
curl -X POST "http://127.0.0.1:8000/v1/scan/message" \
     -H "Content-Type: application/json" \
     -d '{"text": "Mee account lo Rs.25,000 credit ayindi. Ventane ee link bit.ly/claim-now click chesi UPI PIN enter cheyandi."}'
```

### Example 3: Voice Note Scanning
```bash
curl -X POST "http://127.0.0.1:8000/v1/scan/voice" \
     -F "file=@suspicious_voice_note.ogg"
```

## License
This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

