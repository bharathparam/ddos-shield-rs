# DDoS Shield AI — Rust-powered Python middleware

**Version:** `2.1.0a1` (public alpha candidate; publication requires separate approval).

DDoS Shield AI is an application-layer security library with a native Rust core and Python bindings (PyO3 / Maturin). It is intended for evaluation on services you own or administer, not as a replacement for upstream DDoS protection.

## Install and integrate

Until the alpha has been published, obtain the matching verified wheel from the [GitHub Actions build](https://github.com/bharathparam/ddos-shield-rs/actions) and install it locally:

```bash
python -m pip install /path/to/ddos_shield_ai-2.1.0a1-<platform>.whl
```

```python
from fastapi import FastAPI
from ddos_shield import Shield

app = FastAPI()
shield = Shield(mode="monitor", ml_enabled=True, dashboard=True,
                dashboard_port=9090)
shield.protect(app)

@app.get("/")
def home():
    return {"message": "Hello World"}
```

Run with `uvicorn app:app` (assuming the example is saved as `app.py`). The dashboard is bound to loopback at `http://127.0.0.1:9090`. Do not expose it publicly; the high-level dashboard starts without an authentication token. The native dashboard API supports a bearer token for statistics and threat endpoints; the index and health endpoint are public on its listener.

Start in monitor mode and evaluate false positives on representative legitimate traffic before enabling adaptive or strict enforcement. Only configure `trusted_proxies` for verified reverse proxy CIDRs.

## Implemented in the native alpha

- HTTP request metadata inspection for ASGI/FastAPI and WSGI/Flask integrations.
- Native Rust flow tracking, deterministic detection rules, and per-source application-level token-bucket rate limiting.
- Separate HTTP6 and Network15 model schemas with asynchronous inference. Bundled HTTP Random Forest and network RF/XGBoost model resources.
- Allowlist/denylist, temporary blocks, rollback, and telemetry.
- Embedded Axum dashboard with polling and optional native bearer authentication for sensitive telemetry.
- CLI: `init`, `validate`, `status`, `start`, `dashboard`, `doctor`, `benchmark`.

```bash
ddos-shield init
ddos-shield validate
ddos-shield doctor
ddos-shield benchmark
```

The package is tagged for CPython 3.9+ using abi3; installed-wheel tests run on Python 3.10 across the CI matrix. Supported platforms are only those with a verified matching artifact for the exact release commit.

## Repository layout

- `crates/`: Rust core, detection, inference, mitigation, dashboard and network packet parser.
- `bindings/python/`: PyO3 extension.
- `python/ddos_shield/`: installable Python API, integrations and bundled models.
- `scripts/verify_wheel.py`: independent installed-wheel regression gate.
- `benchmarks/http_benchmark.py`: loopback HTTP benchmark.

Legacy standalone Python server files and tests may coexist in the repository; they are not part of the native wheel's verified feature set. The native alpha does **not** ship a verified live NIC capture, kernel firewall, inline reverse proxy, distributed telemetry agent, drift-triggered retraining, or simulator interface. See [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md).

## Verification and performance

See [RELEASE_GATES.md](RELEASE_GATES.md), [CI_VERIFICATION.md](CI_VERIFICATION.md), and [ML_VALIDATION.md](ML_VALIDATION.md). Synthetic ML validation is not evidence of real-world detection accuracy. Historical benchmark numbers are not a guarantee for later commits or different hardware.

License: MIT.
