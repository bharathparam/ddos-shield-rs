# Release Gates — `ddos-shield-ai` v2.1.0-alpha

| Gate | Requirement | Test / Evidence | Status |
|---|---|---|---|
| 1 | Rust workspace unit tests | `cargo test --offline --workspace` (15/15 passing) | **PASSED** |
| 2 | Python API tests | `pytest -v` (6/6 passing) | **PASSED** |
| 3 | 3-color DFS tree validation | `test_rejects_cyclic_and_out_of_range_rf_tree` | **PASSED** |
| 4 | RF-only / ensemble probability averaging | `test_rf_only_and_xgb_only_probability_averaging` | **PASSED** |
| 5 | HTTP-6 & Network-15 model routing | FastAPI `TestClient` + `inference_stats()` | **PASSED** |
| 6 | High-cardinality memory bounds | 20,000 unique IPs, `max_flows=1000` → `1000` | **PASSED** |
| 7 | Allowlist precedence & monitor mode | Python acceptance test (`ALLOW` in adaptive & monitor) | **PASSED** |
| 8 | Dashboard Bearer auth & live HTTP | `http://127.0.0.1:19090/` + `401`/`200` | **PASSED** |
| 9 | Clean-env wheel install (`scripts/verify_wheel.py`) | Configured in `.github/workflows/ci.yml` | **UNVERIFIED** |
| 10 | Live NIC packet capture (`libpcap`) | `shield-agent` parser tested; live capture excluded | **DEFERRED** |
