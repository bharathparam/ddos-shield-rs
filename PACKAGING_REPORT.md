# Packaging Report — `ddos-shield-ai` `2.1.0a1`

- **Python Version:** `2.1.0a1` (PEP 440 compliant, `pyproject.toml`)
- **Rust Workspace Version:** `2.1.0` (`Cargo.toml`)
- **Native Extension:** `ddos_shield._native` (PyO3 ABI3 `abi3-py39`, `bindings/python/Cargo.toml`)
- **Bundled Assets:**
  - `python/ddos_shield/models/ensemble.json` (Network15)
  - `python/ddos_shield/models/http_ensemble.json` (Http6)
  - `crates/shield-dashboard/assets/index.html` (embedded via `include_str!`)
- **Local Wheel Build:** **UNVERIFIED** (`maturin` is not installed in this offline environment).
