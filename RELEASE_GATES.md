# Release gates — `ddos-shield-ai` 2.1.0a1

All checks must be verified on the exact commit selected for publication. A prior run is historical evidence, not proof for a later commit.

| Gate | Requirement |
|---|---|
| 1 | Exact event SHA checkout, Rust formatting, strict Clippy, Rust workspace tests |
| 2 | Build and isolated install on Linux x86-64/ARM64, Windows x86-64, macOS Intel/Apple Silicon |
| 3 | Distribution metadata check, pip dependency check, artifact and wheel checksum verification |
| 4 | Installed native extension, version, bundled models, and engine health |
| 5 | Monitor, adaptive, allowlist, FastAPI integration and TOML configuration regression |
| 6 | Automatic HTTP/network inference, concurrent flow capacity, trusted proxy resolution, dashboard bearer authentication |
| 7 | Review limitations and README for accurate native alpha claims |
| 8 | Explicit authorization before publishing to TestPyPI or PyPI |

Live NIC capture, kernel-level mitigation, real-world ML dataset evaluation, comprehensive fuzzing and extended soak tests are **deferred**, not passed. Legacy server tests do not validate the native wheel. See [CI_VERIFICATION.md](CI_VERIFICATION.md) for historical evidence. No package is published during CI.
