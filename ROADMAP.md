# Implementation Roadmap — `ddos-shield-ai` (Rust Core + Python SDK)

- **Phase 0 — Audit & Baseline:** Inspect repo, benchmark Python baseline, create `AUDIT.md`, `ROADMAP.md`, `IMPLEMENTATION_STATUS.md`.
- **Phase 1 — Rust Foundation:** Cargo workspace (`Cargo.toml`, `crates/shield-core`, `bindings/python`), shared types, TOML config, bounded pipeline, PyO3 + Maturin build.
- **Phase 2 — Detection Core:** Flow tracking, sliding windows, 15-feature extraction, deterministic rule-based & statistical anomaly detection.
- **Phase 3 — Machine Learning:** Native Rust inference (ONNX / tree ensemble), prediction parity tests against Python `.joblib` models, benchmarks.
- **Phase 4 — Python Package:** `Shield` API, `Shield.protect(app)` for FastAPI/ASGI/Flask/Django, CLI (`init`, `start`, `status`, `dashboard`, `validate`, `benchmark`), wheel builds.
- **Phase 5 — Integrated Dashboard:** Axum telemetry API + WebSockets/SSE, React + TypeScript SOC UI bundled into the package, auth & localhost-by-default security.
- **Phase 6 — Mitigation Engine:** Token-bucket rate limiting, Monitor/Adaptive/Strict policies, temporary blocks, allowlist/denylist, audit log & rollback.
- **Phase 7 — Network Agent:** Optional `libpcap` capture, IPv4/IPv6, TCP/UDP/ICMP, isolated privileged agent, Linux firewall / optional eBPF/XDP.
- **Phase 8 — Reverse Proxy:** Optional Rust reverse proxy (Hyper/Axum), TLS termination, connection pooling, health checks.
- **Phase 9 — Production Release:** Criterion microbenchmarks, flamegraph profiling, security/fuzz testing, cross-platform wheels (Linux/macOS/Windows), PyPI release prep.
