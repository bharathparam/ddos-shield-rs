from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from typing import Dict, Any
from core.mitigation_engine import mitigation_engine, MitigationAction
from core.security import verify_token

router = APIRouter(prefix="/mitigation", tags=["Mitigation Engine"])

class MitigationTriggerRequest(BaseModel):
    target_ip: str = Field("203.0.113.5", json_schema_extra={"example": "203.0.113.5"})
    action: MitigationAction = Field(MitigationAction.BLACKHOLE, json_schema_extra={"example": MitigationAction.BLACKHOLE})
    duration_seconds: int = Field(7200, json_schema_extra={"example": 7200})
    reason: str = Field("Emergency Manual Trigger", json_schema_extra={"example": "Emergency Volumetric Attack Blackhole"})

class MitigationTriggerResponse(BaseModel):
    success: bool
    details: Dict[str, Any]

@router.post("/trigger", response_model=MitigationTriggerResponse)
async def trigger_mitigation(
    payload: MitigationTriggerRequest,
    current_user: dict = Depends(verify_token)
):
    record = await mitigation_engine.execute_mitigation(
        action=payload.action,
        target_ip=payload.target_ip,
        duration=payload.duration_seconds,
        reason=payload.reason
    )
    return MitigationTriggerResponse(
        success=True,
        details=record
    )
