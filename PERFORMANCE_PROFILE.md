# Performance Profile — `ddos-shield-ai`

**Environment:** Apple Silicon (macOS `aarch64`), Python 3.10.0, Rust 1.98.1 (`--release`).

- **HTTP Middleware Overhead (`rust_monitor` vs `unprotected`):** `8,606.9 req/s` vs `9,288.1 req/s` (~7.3% overhead, `p50` delta `+0.15 ms`, `RSS` delta `+4.5 MB`).
- **ML Inference Latency:** `0.61 µs/call` (`1.25 µs` avg in background worker), offloaded from the synchronous request path via a 1000ms per-IP evaluation window and a bounded `1024`-slot `crossbeam_channel`.
- **In-Process `Shield.inspect_request`:** `480,140 ops/sec`.
