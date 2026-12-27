"""Generic ASGI middleware for DDoS Shield AI."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Awaitable, Callable

from ddos_shield.integrations.proxy_ip import extract_client_ip

if TYPE_CHECKING:
    from ddos_shield.shield import Shield

ASGIApp = Callable[[dict[str, Any], Callable[..., Awaitable[Any]], Callable[..., Awaitable[Any]]], Awaitable[None]]


class ShieldASGIMiddleware:
    """Lightweight ASGI middleware delegating inspection to the Rust ShieldEngine."""

    def __init__(self, app: ASGIApp, shield: "Shield") -> None:
        self.app = app
        self.shield = shield

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        client = scope.get("client")
        peer_ip = client[0] if client else "0.0.0.0"
        method = scope.get("method", "GET")
        path = scope.get("path", "/")

        headers = dict(scope.get("headers") or [])
        xff = headers.get(b"x-forwarded-for", b"").decode("latin-1") or None
        source_ip = extract_client_ip(peer_ip, xff, self.shield.trusted_proxies)
        content_len = 0
        if b"content-length" in headers:
            try:
                parsed = int(headers[b"content-length"].decode("ascii"))
                content_len = max(0, min(parsed, 1_073_741_824))
            except ValueError:
                content_len = 0

        action = self.shield.inspect_request(
            source_ip=source_ip,
            bytes_len=content_len,
            protocol="HTTP",
            path=path,
            method=method,
        )

        if action in ("BLOCK_IP", "DROP"):
            await self._send_error(send, 403, b'{"detail":"Blocked by DDoS Shield AI"}')
            return
        if action in ("RATE_LIMIT", "CHALLENGE"):
            await self._send_error(send, 429, b'{"detail":"Rate limited by DDoS Shield AI"}')
            return

        await self.app(scope, receive, send)

    @staticmethod
    async def _send_error(send: Any, status: int, body: bytes) -> None:
        await send({
            "type": "http.response.start",
            "status": status,
            "headers": [(b"content-type", b"application/json")],
        })
        await send({
            "type": "http.response.body",
            "body": body,
        })
