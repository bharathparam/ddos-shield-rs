# CI verification — native public alpha

Historical [run #6](https://github.com/bharathparam/ddos-shield-rs/actions/runs/52089396268), commit `91081eeaa2df1571be60addf82b811a23cb3f0d9c1cdbd511c0d8223adcdd070`:
- Checkout exact event SHA, formatting, strict Clippy, and 17/17 Rust unit tests passed.
- Linux x86-64 and ARM64, Windows x86-64, and macOS Intel wheel jobs passed. macOS Apple Silicon was queued at the time of review.
- Four downloaded artifact archives matched GitHub's SHA-256 digests. Their wheel checksum manifests, internal RECORD hashes, version, ABI tags and bundled models were verified.
- Independent Linux x86-64 Python 3.12 installed-wheel checks passed for inference, concurrent capacity, trusted proxies, dashboard bearer authentication, and CLI init/validate/doctor/status. This additional environment reused already installed dependencies; the CI wheel tests used clean virtual environments.
- The same review found a TOML disable-flag mismatch; the candidate now adds a regression gate for this and expanded installed-wheel checks. Recheck all jobs and artifacts on the new exact commit before publication.

The six tests in `tests/test_api.py` concern the legacy standalone server, not the native wheel. Native Python acceptance is tested in `scripts/verify_wheel.py`. A green run does not establish production security or real-world ML performance.
