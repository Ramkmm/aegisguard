from pydantic import BaseModel, Field
from typing import List, Optional

class MessageScanRequest(BaseModel):
    text: str = Field(..., description="Suspicious message text in any language")
    sender_id: Optional[str] = Field(None)
    language_hint: Optional[str] = Field("auto")

class ScanResponse(BaseModel):
    risk_score: float = Field(..., ge=0.0, le=1.0)
    verdict: str
    detected_urls: List[str]
    flags: List[str]
    explanation: str
    transcribed_text: Optional[str] = None
