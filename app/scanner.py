import re
from urllib.parse import urlparse
from transformers import pipeline
from faster_whisper import WhisperModel

class ThreatEngine:
    def __init__(self):
        self.classifier = pipeline("zero-shot-classification", model="MoritzLaurer/mDeBERTa-v3-base-mnli-xnli")
        self.whisper = WhisperModel("base", device="cpu", compute_type="int8")
        self.candidate_labels = ["financial scam or urgency phishing", "account credential theft or OTP request", "safe everyday conversation"]
        self.suspicious_tlds = {".xyz", ".top", ".click", ".loan", ".tk", ".ml"}

    def extract_and_inspect_urls(self, text: str):
        urls = re.findall(r"https?://[^\sr<>\"']+|www\.[^\sr<>\"']+", text)
        flags, url_risk = [], 0.0
        for url in urls:
            domain = urlparse(url if url.startswith("http") else f"http://{url}").netloc.lower()
            if any(domain.endswith(tld) for tld in self.suspicious_tlds):
                flags.append(f"High-risk top-level domain: { domain }")
                url_risk = max(url_risk, 0.45)
            if any(short in domain for short in ["bit.ly", "tinyurl.com", "t.co", "rb.gy"]):
                flags.append(f"Shortened URL detected: { domain }")
                url_risk = max(url_risk, 0.30)
        return urls, flags, url_risk

    def analyze_text(self, text: str):
        urls, flags, url_risk = self.extract_and_inspect_urls(text)
        res = self.classifier(text, self.candidate_labels)
        scores = dict(zip(res["labels"], res["scores"]))
        scam_prob = scores["financial scam or urgency phishing"] + scores["account credential theft or OTP request"]
        if scam_prob > 0.65:
            flags.append("Multilingual social engineering pattern detected")
        total_risk = min(round(max(scam_prob, url_risk) + (0.15 if urls and scam_prob > 0.5 else 0.0), 2), 1.0)
        verdict = "HIGH_RISK" if total_risk >= 0.70 else ("SUSPICIOUS" if total_risk >= 0.40 else "SAFE")
        explanation = "Strong indicators of phishing or malicious links." if verdict == "HIGH_RISK" else "Contains unverified links or persuasive language." if verdict == "SUSPICIOUS" else "No significant scam patterns found."
        return {"risk_score": total_risk, "verdict": verdict, "detected_urls": urls, "flags": flags, "explanation": explanation}

    def analyze_audio(self, file_path: str):
        segments, _ = self.whisper.transcribe(file_path, beam_size=3)
        transcript = " ".join([seg.text.strip() for seg in segments])
        analysis = self.analyze_text(transcript)
        analysis["transcribed_text"] = transcript
        return analysis



