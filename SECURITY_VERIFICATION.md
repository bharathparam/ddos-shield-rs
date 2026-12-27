# Security Verification Report — `ddos-shield-ai` (`v2.1.0a1`)

| Finding ID | Original Severity | Revised Severity | Root Cause & Fix | Modified Files | Verification |
|---|---|---|---|---|---|
| `P1-01` | P1 | P1 | Copied `ensemble.json` & `http_ensemble.json` into `python/ddos_shield/models/`; switched `Shield` to `importlib.resources` | `python/ddos_shield/shield.py` | **PASSED** (`model_version == '2.1.0'`) |
| `P1-02` | P1 | P1 | Implemented `extract_client_ip` with CIDR `trusted_proxies`, right-to-left untrusted hop resolution, IPv4/IPv6 normalization, and header/hop bounds | `python/ddos_shield/integrations/{proxy_ip.py,asgi.py,wsgi.py}`, `shield.py` | **PASSED** (untrusted spoof, multi-hop, IPv6, malformed header tests) |
| `P2-01` | P2 | P1 | Bounded capacity with O(1) eviction on `FlowTracker`, `MitigationEngine::buckets`, `last_eval_ms`, `ml_cache` | `flow.rs`, `shield-mitigation`, `bindings/python` | **PASSED** (20,000 IPs, `max_flows=1000` → `1000`) |
| `P2-02` | P2 | P2 | Derived `Default` in `shield-core` | `crates/shield-core/src/{config.rs,types.rs}` | `cargo test` **15/15** passing |
