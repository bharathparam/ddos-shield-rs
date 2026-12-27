# Public Alpha Release Checklist

- [x] `cargo test --offline --workspace` (12/12 passing)
- [x] `pytest -v` (6/6 passing)
- [x] Real-world FastAPI HTTP benchmark (`BENCHMARKS.md`)
- [x] 500-sample ML parity validation (`MODEL_VALIDATION.md`)
- [x] Dashboard Bearer auth & live HTTP test
- [x] `.github/workflows/ci.yml` configured for cross-platform Maturin wheels
- [ ] Run Maturin wheel build in CI and test clean-env `pip install` on Linux/Windows/macOS Intel
- [ ] Explicit release authorization before publishing to TestPyPI / PyPI
