"""
Multi-tenant API key management.
Allows multiple server owners to use a single DDoS Shield deployment.
"""
import secrets
import hashlib
import logging
from datetime import datetime
from typing import Optional, Dict, Any
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, update

logger = logging.getLogger(__name__)


def generate_api_key() -> str:
    """Generate a cryptographically secure 32-byte hex API key."""
    return "shield_" + secrets.token_hex(32)


def hash_api_key(key: str) -> str:
    """Hash API key for safe storage (never store raw keys)."""
    return hashlib.sha256(key.encode()).hexdigest()


async def create_api_key(
    db: AsyncSession,
    owner_name: str,
    server_url: str = "",
    plan: str = "free",
) -> Dict[str, Any]:
    """Create a new API key for a tenant."""
    from db.models import ApiKey
    raw_key = generate_api_key()
    key_hash = hash_api_key(raw_key)

    api_key = ApiKey(
        key_hash=key_hash,
        owner_name=owner_name,
        server_url=server_url,
        plan=plan,
        created_at=datetime.utcnow(),
        is_active=True,
    )
    db.add(api_key)
    await db.commit()
    await db.refresh(api_key)
    
    logger.info(f"[API_KEY] Created key for tenant: {owner_name} (plan={plan})")
    return {
        "id": api_key.id,
        "api_key": raw_key,  # Only time raw key is returned
        "owner_name": owner_name,
        "server_url": server_url,
        "plan": plan,
        "created_at": api_key.created_at.isoformat(),
        "warning": "Save this key now — it will not be shown again."
    }


async def validate_api_key(
    db: AsyncSession,
    raw_key: str,
) -> Optional[Dict[str, Any]]:
    """Validate an API key and return tenant metadata if valid."""
    from db.models import ApiKey
    if not raw_key or not raw_key.startswith("shield_"):
        return None

    key_hash = hash_api_key(raw_key)
    result = await db.execute(
        select(ApiKey).where(ApiKey.key_hash == key_hash, ApiKey.is_active == True)
    )
    api_key = result.scalar_one_or_none()
    if api_key is None:
        return None

    # Update last_used timestamp
    await db.execute(
        update(ApiKey)
        .where(ApiKey.id == api_key.id)
        .values(last_used=datetime.utcnow())
    )
    await db.commit()

    return {
        "id": api_key.id,
        "owner_name": api_key.owner_name,
        "server_url": api_key.server_url,
        "plan": api_key.plan,
    }


async def revoke_api_key(db: AsyncSession, key_id: int) -> bool:
    """Deactivate an API key by ID."""
    from db.models import ApiKey
    result = await db.execute(
        update(ApiKey).where(ApiKey.id == key_id).values(is_active=False)
    )
    await db.commit()
    return result.rowcount > 0
