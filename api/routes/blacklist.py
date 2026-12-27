from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from typing import List, Dict, Any
from core.redis_client import redis_manager
from core.security import verify_token

router = APIRouter(prefix="/blacklist", tags=["IP Blacklist Management"])

class BlacklistResponse(BaseModel):
    blacklisted_ips: List[str]
    total_count: int

class BlacklistAddRequest(BaseModel):
    duration_seconds: int = 3600
    reason: str = "Manual Admin Block"

class BlacklistActionResponse(BaseModel):
    ip: str
    action: str
    success: bool
    details: str

@router.get("", response_model=BlacklistResponse)
async def get_blacklist():
    ips = await redis_manager.get_blacklist()
    return BlacklistResponse(blacklisted_ips=ips, total_count=len(ips))

@router.post("/{ip}", response_model=BlacklistActionResponse)
async def add_to_blacklist(
    ip: str,
    payload: BlacklistAddRequest = BlacklistAddRequest(),
    current_user: dict = Depends(verify_token)
):
    success = await redis_manager.add_to_blacklist(ip, duration_seconds=payload.duration_seconds)
    return BlacklistActionResponse(
        ip=ip,
        action="BLACKLIST_ADD",
        success=success,
        details=f"IP {ip} added to dynamic blacklist for {payload.duration_seconds}s by user {current_user.get('sub', 'admin')}"
    )

@router.delete("/{ip}", response_model=BlacklistActionResponse)
async def remove_from_blacklist(
    ip: str,
    current_user: dict = Depends(verify_token)
):
    success = await redis_manager.remove_from_blacklist(ip)
    return BlacklistActionResponse(
        ip=ip,
        action="BLACKLIST_REMOVE",
        success=success,
        details=f"IP {ip} removed from blacklist by user {current_user.get('sub', 'admin')}"
    )

@router.delete("", response_model=Dict[str, Any])
async def flush_blacklist(
    current_user: dict = Depends(verify_token)
):
    success = await redis_manager.clear_blacklist()
    return {
        "success": success,
        "message": f"IP blacklist successfully flushed by user {current_user.get('sub', 'admin')}"
    }
