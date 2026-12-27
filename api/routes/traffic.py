from fastapi import APIRouter, BackgroundTasks, Depends
from pydantic import BaseModel, Field
from typing import Dict, Any, Optional
from ml.inference import predict_traffic
from ml.drift_detector import drift_detector
from ml.train import train_and_save_models
from api.websocket import manager
from db.models import AuditLog
from db.session import get_db
from sqlalchemy.ext.asyncio import AsyncSession

router = APIRouter(prefix="/analyze", tags=["Traffic Analysis"])

class TrafficFlowRequest(BaseModel):
    source_ip: str = Field("192.168.1.100", json_schema_extra={"example": "192.168.1.100"})
    packets_per_sec: float = Field(48392.0, json_schema_extra={"example": 48392.0})
    bytes_per_packet: float = Field(64.0, json_schema_extra={"example": 64.0})
    syn_count: float = Field(12000.0, json_schema_extra={"example": 12000.0})
    syn_ratio: float = Field(0.25, json_schema_extra={"example": 0.25})
    udp_ratio: float = Field(0.05, json_schema_extra={"example": 0.05})
    window_size: str = Field("5s", json_schema_extra={"example": "5s"})

class TrafficAnalysisResponse(BaseModel):
    source_ip: str
    is_attack: bool
    attack_type: str
    confidence: float
    action: str
    model_votes: Dict[str, bool]
    drift_detected: bool = False

def background_retrain():
    train_and_save_models()

@router.post("/traffic", response_model=TrafficAnalysisResponse)
async def analyze_traffic(
    request: TrafficFlowRequest,
    background_tasks: BackgroundTasks,
    db: AsyncSession = Depends(get_db)
):
    raw_data = request.model_dump()
    result = await predict_traffic(raw_data)

    # Concept drift check
    has_drift = drift_detector.add_sample(
        pps=request.packets_per_sec,
        bpp=request.bytes_per_packet,
        syn_ratio=request.syn_ratio
    )

    if has_drift:
        background_tasks.add_task(background_retrain)

    # GeoIP enrichment
    from core.geoip import geoip
    geo = geoip.lookup(request.source_ip)

    # Save to audit log
    audit_entry = AuditLog(
        source_ip=request.source_ip,
        attack_type=result["attack_type"],
        is_attack=result["is_attack"],
        confidence=result["confidence"],
        packets_per_sec=request.packets_per_sec,
        bytes_per_packet=request.bytes_per_packet,
        action_taken=result["action"],
        country_code=geo.get("country_code", "US"),
        country_name=geo.get("country_name", "United States")
    )
    db.add(audit_entry)
    await db.commit()

    # Broadcast WebSocket alert if attack detected
    if result["is_attack"]:
        await manager.broadcast({
            "event": "ATTACK_DETECTED",
            "severity": "CRITICAL" if result["confidence"] > 0.9 else "WARNING",
            "source_ip": request.source_ip,
            "attack_type": result["attack_type"],
            "rps": int(request.packets_per_sec),
            "confidence": result["confidence"],
            "mitigation_applied": result["action"] != "ALLOW"
        })

    return TrafficAnalysisResponse(
        source_ip=result["source_ip"],
        is_attack=result["is_attack"],
        attack_type=result["attack_type"],
        confidence=result["confidence"],
        action=result["action"],
        model_votes=result["model_votes"],
        drift_detected=has_drift
    )
