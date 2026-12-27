"""
API Key management routes — for multi-tenant deployments.
Allows each user/server to get their own API key.
"""
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from pydantic import BaseModel
from typing import List, Optional
import logging

from db.session import get_db
from db.models import ApiKey
from core.api_keys import create_api_key, revoke_api_key
from core.security import verify_admin_token

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/keys", tags=["API Keys"])


class CreateKeyRequest(BaseModel):
    owner_name: str
    server_url: Optional[str] = ""
    plan: Optional[str] = "free"


class KeyResponse(BaseModel):
    id: int
    owner_name: str
    server_url: Optional[str]
    plan: str
    is_active: bool
    created_at: str
    last_used: Optional[str]


@router.post("", dependencies=[Depends(verify_admin_token)], status_code=201)
async def create_new_api_key(
    body: CreateKeyRequest,
    db: AsyncSession = Depends(get_db),
):
    """
    Create a new API key for a tenant/server.
    Returns the raw key once — store it immediately.
    Requires admin JWT token.
    """
    result = await create_api_key(
        db=db,
        owner_name=body.owner_name,
        server_url=body.server_url or "",
        plan=body.plan or "free",
    )
    return result


@router.get("", dependencies=[Depends(verify_admin_token)])
async def list_api_keys(db: AsyncSession = Depends(get_db)):
    """List all API keys (hashed). Requires admin JWT."""
    result = await db.execute(select(ApiKey).order_by(ApiKey.created_at.desc()))
    keys = result.scalars().all()
    return [
        KeyResponse(
            id=k.id,
            owner_name=k.owner_name,
            server_url=k.server_url,
            plan=k.plan,
            is_active=k.is_active,
            created_at=k.created_at.isoformat() if k.created_at else "",
            last_used=k.last_used.isoformat() if k.last_used else None,
        )
        for k in keys
    ]


@router.delete("/{key_id}", dependencies=[Depends(verify_admin_token)])
async def revoke_key(key_id: int, db: AsyncSession = Depends(get_db)):
    """Revoke (deactivate) an API key by ID. Requires admin JWT."""
    success = await revoke_api_key(db, key_id)
    if not success:
        raise HTTPException(status_code=404, detail="API key not found")
    return {"status": "revoked", "key_id": key_id}
