# Known Limitations (Public Alpha)

1. **Network Agent (`shield-agent`):** `parse_ip_packet` is implemented and tested, but live NIC packet capture (`libpcap` / Aya eBPF) is not yet wired into `main.rs`.
2. **Embedded Middleware Scope:** FastAPI/ASGI/WSGI middleware inspects HTTP request metadata only; it cannot access raw L3/L4 packets or stop volumetric attacks that saturate upstream bandwidth.
3. **ML Auto-Invocation:** `ShieldEngine.predict_features` is exposed and validated, but `process_event` currently uses Layer-1 deterministic rules (`HybridDetector`) rather than invoking `ModelManager` automatically on every flow window.
4. **Dashboard:** Uses 1-second polling rather than WebSockets/SSE; RBAC and TLS termination are not yet built into `shield-dashboard`.
5. **CLI:** `init`, `validate`, `status`, and `benchmark` are implemented; `start` and `dashboard` subcommands are pending.
