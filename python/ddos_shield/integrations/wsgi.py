"""Generic WSGI, Flask, and Django integrations for DDoS Shield AI."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Callable, Iterable

from ddos_shield.integrations.proxy_ip import extract_client_ip

if TYPE_CHECKING:
    from ddos_shield.shield import Shield


class ShieldWSGIMiddleware:
    """WSGI middleware delegating request inspection to the Rust ShieldEngine."""

    def __init__(self, app: Callable[..., Iterable[bytes]], shield: "Shield") -> None:
        self.app = app
        self.shield = shield

    def __call__(self, environ: dict[str, Any], start_response: Callable[..., Any]) -> Iterable[bytes]:
        peer_ip = environ.get("REMOTE_ADDR", "0.0.0.0")
        source_ip = extract_client_ip(peer_ip, environ.get("HTTP_X_FORWARDED_FOR"), self.shield.trusted_proxies)
        method = environ.get("REQUEST_METHOD", "GET")
        path = environ.get("PATH_INFO", "/")
        try:
            parsed = int(environ.get("CONTENT_LENGTH") or 0)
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
            start_response("403 Forbidden", [("Content-Type", "application/json")])
            return [b'{"detail":"Blocked by DDoS Shield AI"}']
        if action in ("RATE_LIMIT", "CHALLENGE"):
            start_response("429 Too Many Requests", [("Content-Type", "application/json")])
            return [b'{"detail":"Rate limited by DDoS Shield AI"}']

        return self.app(environ, start_response)


def protect_flask(app: Any, shield: "Shield") -> Any:
    if not shield.is_running():
        shield.start()
    app.wsgi_app = ShieldWSGIMiddleware(app.wsgi_app, shield)
    return app
