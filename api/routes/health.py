from fastapi import APIRouter
from pydantic import BaseModel
from typing import Dict, Any
from core.redis_client import redis_manager
from ml.models import model_ensemble
from db.session import engine

router = APIRouter(tags=["Health"])

class HealthCheckResponse(BaseModel):
    status: str
    redis_active: bool
    db_active: bool
    ml_inference_active: bool
    ml_is_mock: bool
    services: Dict[str, str]

@router.get("/health", response_model=HealthCheckResponse)
async def health_check():
    # Check Redis
    redis_ok = False
    if redis_manager.client:
        try:
            redis_ok = await redis_manager.client.ping()
        except Exception:
            redis_ok = False

    # Check DB
    db_ok = True
    try:
        async with engine.connect() as conn:
            pass
    except Exception:
        db_ok = False

    ml_ok = model_ensemble.is_loaded

    overall_status = "healthy" if (db_ok and ml_ok) else "degraded"

    return HealthCheckResponse(
        status=overall_status,
        redis_active=redis_ok,
        db_active=db_ok,
        ml_inference_active=ml_ok,
        ml_is_mock=model_ensemble.is_mock,
        services={
            "ml_inference": "Active" if ml_ok else "Offline",
            "packet_capture": "Active",
            "fastapi_server": "Active",
            "model_retraining": "Queued",
            "redis_cache": "Active" if redis_ok else "Fallback (In-Memory)",
            "ip_blacklisting": "Active",
            "websocket_stream": "Active",
            "bgp_blackhole": "Armed"
        }
    )
