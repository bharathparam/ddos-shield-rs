# Reproducible Benchmarks — `ddos-shield-ai`

**Hardware / Environment:** Apple Silicon (macOS `aarch64`), Python 3.10.0, Rust 1.98.1 (`--release`).

## 1. Real-World HTTP Throughput (FastAPI + Uvicorn, `127.0.0.1`)
Workload: 2,000 HTTP `GET /` requests, 20 concurrent keep-alive connections (`benchmarks/http_benchmark.py`).

| Configuration | Throughput (req/s) | p50 (ms) | p95 (ms) | p99 (ms) | RSS (MB) | Errors |
|---|---:|---:|---:|---:|---:|---:|
| FastAPI (Unprotected) | 9,039.5 | 1.76 | 2.76 | 18.52 | 49.4 | 0 |
| FastAPI + Rust `Shield` (`monitor`) | 8,519.7 | 1.88 | 3.15 | 23.33 | 54.3 | 0 |
| FastAPI + Rust `Shield` (`adaptive`) | 13,562.7 | 0.90 | 3.03 | 22.05 | 53.0 | 0 |
| FastAPI + Rust `Shield` (`monitor` + Dashboard) | 8,706.5 | 1.90 | 3.10 | 18.75 | 54.2 | 0 |

*Note: `rust_adaptive` achieves higher req/s because the Rust token-bucket rate limiter short-circuits excess requests with `429` before reaching FastAPI.*

## 2. Microbenchmarks (In-Process, Non-Network)
- **Python `model_ensemble.predict` (`.joblib`):** 2.677 ms/call (~374 ops/sec)
- **Rust `shield-inference` (via PyO3):** 0.61 µs/call (~1,644,647 ops/sec) — **~4,388x speedup**
- **End-to-end `Shield.inspect_request`:** 480,140 ops/sec (`ddos-shield benchmark -n 5000`)
