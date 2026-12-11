import os, tempfile
from fastapi import FastAPI, UploadFile, File, HTTPException
from app.schemas import MessageScanRequest, ScanResponse
from app.scanner import ThreatEngine

app = FastAPI(title="AegisGuard Open-Source Scam Defense API", version="0.1.0")
engine = ThreatEngine()

@app.get("/health")
def health_check():
    return {"status": "ok", "privacy_mode": "zero-retention"}

@app.post("/v1/scan/message", response_model=ScanResponse)
def scan_message(payload: MessageScanRequest):
    if not payload.text.strip():
        raise HTTPException(status_code=400, detail="Empty text")
    return ScanResponse(**engine.analyze_text(payload.text))

@app.post("/v1/scan/voice", response_model=ScanResponse)
async def scan_voice_note(file: UploadFile = File(...)):
    suffix = os.path.splitext(file.filename or "audio.ogg")[1]
    with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp:
        tmp.write(await file.read())
        tmp_path = tmp.name
    try:
        return ScanResponse(**engine.analyze_audio(tmp_path))
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)

