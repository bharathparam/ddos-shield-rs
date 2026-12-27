# Release Readiness — `ddos-shield-ai` v2.1.0-alpha

- **Build & Tests:** `cargo test --offline --workspace` (12/12 passing), `pytest -v` (6/6 passing), high-cardinality memory test (20,000 IPs, `max_flows=1000`) passing, live HTTP & Dashboard Bearer auth tests passing.
- **CI/CD:** `.github/workflows/ci.yml` configured for Linux (`x86_64`, `aarch64`), macOS (`aarch64`, `x86_64`), and Windows (`x64`) Maturin wheel builds.
- **Status:** Ready for **Public Alpha (`v2.1.0-alpha`)** on macOS Apple Silicon; Linux/Windows/macOS Intel wheels await CI execution.
