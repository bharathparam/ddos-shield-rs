"""FastAPI / Starlette integration for DDoS Shield AI."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from ddos_shield.integrations.asgi import ShieldASGIMiddleware

if TYPE_CHECKING:
    from ddos_shield.shield import Shield


def protect_fastapi(app: Any, shield: "Shield") -> Any:
    """Attach ShieldASGIMiddleware and lifecycle hooks to a FastAPI/Starlette app."""
    if not shield.is_running():
        shield.start()

    app.add_middleware(ShieldASGIMiddleware, shield=shield)
    if hasattr(app, "add_event_handler"):
        app.add_event_handler("shutdown", shield.stop)
    return app
