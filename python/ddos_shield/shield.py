"""High-level Python API for DDoS Shield AI."""

from __future__ import annotations

import importlib.resources
import os
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from ddos_shield._native import ShieldConfig, ShieldEngine
from ddos_shield.integrations.proxy_ip import parse_trusted_proxies


class Shield:
    """Developer-friendly interface to the native Rust DDoS Shield engine."""

    def __init__(
        self,
        mode: str = "monitor",
        workers: int = 4,
        max_flows: int = 100_000,
        rules_enabled: bool = True,
        ml_enabled: bool = True,
        dashboard: bool = True,
        dashboard_port: int = 9090,
        model_path: Optional[str] = None,
        trusted_proxies: Optional[Iterable[str]] = None,
        _config: Optional[ShieldConfig] = None,
    ) -> None:
        self.config = _config or ShieldConfig(
            mode=mode,
            workers=workers,
            max_flows=max_flows,
            rules_enabled=rules_enabled,
            ml_enabled=ml_enabled,
            dashboard_enabled=dashboard,
            dashboard_port=dashboard_port,
        )
        self.engine = ShieldEngine(self.config)
        self.ml_enabled = ml_enabled
        self.dashboard = dashboard
        self.dashboard_port = dashboard_port
        self.trusted_proxies = parse_trusted_proxies(trusted_proxies)

        if ml_enabled:
            resolved = model_path or self._bundled_model_path("ensemble.json")
            if resolved and os.path.exists(resolved):
                self.engine.load_model(resolved)
            http_model = self._bundled_model_path("http_ensemble.json")
            if http_model and os.path.exists(http_model):
                self.engine.load_model(http_model)

    @staticmethod
    def _bundled_model_path(filename: str) -> Optional[str]:
        try:
            ref = importlib.resources.files("ddos_shield").joinpath("models", filename)
            p = Path(str(ref))
            return str(p) if p.exists() else None
        except Exception:
            return None

    @classmethod
    def from_config(cls, path: str) -> "Shield":
        cfg = ShieldConfig.from_toml(path)
        return cls(_config=cfg, mode=cfg.mode, dashboard_port=cfg.dashboard_port)

    def start(self) -> None:
        self.engine.start()
        if self.dashboard:
            self.engine.start_dashboard(host="127.0.0.1", port=self.dashboard_port)

    def stop(self) -> None:
        self.engine.stop_dashboard()
        self.engine.stop()

    def is_running(self) -> bool:
        return self.engine.is_running()

    def protect(self, app: Any) -> Any:
        """Attach DDoS Shield protection to a FastAPI, Starlette, or ASGI app."""
        from ddos_shield.integrations.fastapi import protect_fastapi

        return protect_fastapi(app, self)

    def inspect_request(
        self,
        source_ip: str,
        bytes_len: int = 0,
        dest_port: int = 80,
        protocol: str = "HTTP",
        path: Optional[str] = None,
        method: Optional[str] = None,
        status_code: Optional[int] = None,
    ) -> str:
        return self.engine.process_event(
            source_ip=source_ip,
            bytes=bytes_len,
            packets=1,
            dest_port=dest_port,
            protocol=protocol,
            path=path,
            method=method,
            status_code=status_code,
            timestamp_ms=int(time.time() * 1000),
        )

    def allowlist_add(self, ip: str) -> None:
        self.engine.allowlist_add(ip)

    def denylist_add(self, ip: str) -> None:
        self.engine.denylist_add(ip)

    def unblock_ip(self, ip: str) -> bool:
        return self.engine.unblock_ip(ip, int(time.time() * 1000))

    def active_blocks(self) -> List[str]:
        return self.engine.active_blocks(int(time.time() * 1000))

    def stats(self) -> Dict[str, Any]:
        return self.engine.stats()

    def health(self) -> Dict[str, Any]:
        return self.engine.health()

    def recent_threats(self, limit: int = 50) -> List[Dict[str, Any]]:
        return self.engine.recent_threats(limit=limit)
