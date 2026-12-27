# Repository Audit — `ddos-shield-ai`

**Date:** 2026-12-27  
**Target:** Transform `ddos-shield-ai` (v2.0.0) into a high-performance, modular, pip-installable Python library powered by a native Rust core (PyO3 + Maturin).

---

## 1. Existing Architecture & Dependencies

- **Web/API Layer:** FastAPI (`main.py`), Uvicorn, `slowapi` rate limiting, WebSocket alarm broadcaster (`api/websocket.py`), and REST routers (`api/routes/{traffic,blacklist,stats,mitigation,model,keys,health}.py`).
- **ML Pipeline:** `scikit-learn` (Random Forest, Isolation Forest), `xgboost`, `joblib`, `numpy`, `pandas` (`ml/models.py`, `ml/feature_extractor.py`, `ml/inference.py`, `ml/drift_detector.py`, `ml/train.py`).
- **Packet Capture & Network:** Scapy (`core/packet_sniffer.py`) with a single `threading.Lock` protecting `_flow_data` (max 10,000 IPs).
- **Mitigation & Firewall:** `core/mitigation_engine.py`, `core/firewall.py` (`iptables` / `pfctl` / `netsh`), `core/redis_client.py` (optional Redis blacklist).
- **Reverse Proxy:** `proxy/reverse_proxy.py`, `proxy/connection_tracker.py`.
- **Persistence:** Async SQLAlchemy (`db/session.py`, `db/models.py`) with `aiosqlite` (`ddos_audit.db`) / `asyncpg`.
- **UI:** Standalone `dashboard.html` and `simulator.html`, plus a React + TypeScript + Vite app in `frontend/`.
- **Agent:** `agent/ddos_agent.py`, `agent/nginx_log_tailer.py`.

---

## 2. Python Performance Baseline

Measured on macOS (Python 3.10.0) with pre-trained `.joblib` models (`is_mock=False`):

| Component | Latency | Throughput | Notes |
|---|---|---|---|
| `feature_extractor.extract_features` | **2.18 µs/call** | **~458,786 ops/sec** | Single-flow dict-to-numpy conversion |
| `model_ensemble.predict` | **2.677 ms/call** | **~374 ops/sec** | RF + XGBoost soft-voting; bottlenecked by Python/sklearn/joblib overhead |

---

## 3. Bottlenecks & Security Findings

1. **ML Inference Bottleneck:** At ~374 ops/sec per thread, `model_ensemble.predict` cannot keep up with high-rate traffic without batching, rule pre-filtering, and native Rust inference.
2. **Global Lock in Packet Sniffer:** `core/packet_sniffer.py` uses a single `threading.Lock` on `_flow_data` and performs `min()` linear scan eviction at capacity.
3. **Python GIL & ThreadPoolExecutor:** `ml/inference.py` dispatches every flow to a 4-worker `ThreadPoolExecutor`, incurring thread-hop and GIL contention.
4. **Dashboard Security:** Currently `dashboard.html` and API routes lack unified RBAC/session protection and CSRF safeguards when exposed beyond localhost.
5. **Infrastructure Coupling:** Redis/SQLite/PostgreSQL are wired into `core/` and `db/` rather than being cleanly optional behind a self-contained Rust core.

---

## 4. Migration Strategy

| Component | Action | Target |
|---|---|---|
| `ml/train.py`, `ml/models/*.joblib` | **Preserve** | Keep training in Python; export/validate for Rust inference |
| `ml/feature_extractor.py`, `ml/inference.py` | **Migrate to Rust** | `shield-features`, `shield-inference` (ONNX / native tree) |
| `core/packet_sniffer.py` | **Redesign in Rust** | `shield-capture` + `shield-flow` (sharded, lock-free/bounded) |
| `core/mitigation_engine.py`, `core/firewall.py` | **Migrate to Rust** | `shield-mitigation` (token bucket, policies, audit log) |
| `proxy/reverse_proxy.py` | **Migrate to Rust** | `shield-proxy` (Tokio / Hyper / Axum) |
| `dashboard.html` / `frontend/` | **Redesign** | `shield-dashboard` (Axum + bundled React/TS static assets) |
| `main.py`, `ddos_shield_cli.py` | **Wrap as thin Python layer** | `python/ddos_shield/` (`Shield`, FastAPI/ASGI/Flask/Django, CLI) |
| Stray files (`*.pdf`, duplicate HTML) | **Deprecate / Ignore** | Exclude from package distribution |
