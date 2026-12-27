"""Cross-platform isolated wheel verification for DDoS Shield AI."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import venv
from pathlib import Path


def main() -> int:
    wheels = sorted(Path("dist").glob("*.whl"))

    if len(wheels) != 1:
        print(
            f"ERROR: Expected exactly 1 wheel in dist/, "
            f"found {len(wheels)}: {wheels}",
            file=sys.stderr,
        )
        return 1

    wheel_path = wheels[0].resolve()
    print(f"Verifying wheel: {wheel_path}", flush=True)

    with tempfile.TemporaryDirectory() as tmpdir:
        temp_path = Path(tmpdir).resolve()
        venv_dir = temp_path / "venv"

        venv.create(venv_dir, with_pip=True)

        bin_dir = "Scripts" if os.name == "nt" else "bin"
        executable = "python.exe" if os.name == "nt" else "python"
        py_exe = venv_dir / bin_dir / executable

        # Prevent imports from the development environment.
        env = os.environ.copy()
        env.pop("PYTHONPATH", None)
        env.pop("PYTHONHOME", None)
        env["PYTHONNOUSERSITE"] = "1"

        subprocess.run(
            [
                str(py_exe),
                "-m",
                "pip",
                "install",
                "--quiet",
                str(wheel_path),
                "fastapi",
                "httpx",
            ],
            cwd=temp_path,
            env=env,
            check=True,
            timeout=300,
        )

        subprocess.run(
            [str(py_exe), "-m", "pip", "check"],
            cwd=temp_path,
            env=env,
            check=True,
            timeout=60,
        )

        test_code = """
import sys
import json
import time
import urllib.request
import urllib.error
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from importlib import resources, metadata

import ddos_shield
from ddos_shield import Shield
from fastapi import FastAPI
from fastapi.testclient import TestClient


# 1. Verify native extension isolation.
native_path = Path(ddos_shield._native.__file__).resolve()
venv_path = Path(sys.prefix).resolve()

assert native_path.is_relative_to(venv_path), (
    f"Native extension loaded outside isolated venv: {native_path}"
)

print("[PASS] Native extension isolation")
print(f"       {native_path}")


# 2. Verify package version.
version = metadata.version("ddos-shield-ai")

assert version == "2.1.0a2", (
    f"Unexpected package version: {version}"
)

print(f"[PASS] Package version: {version}")


# 3. Verify bundled ML model resources.
model_dir = resources.files("ddos_shield").joinpath("models")

for filename, expected_features in [
    ("ensemble.json", 15),
    ("http_ensemble.json", 6),
]:
    model = model_dir.joinpath(filename)

    assert model.is_file(), (
        f"Missing bundled model: {filename}"
    )

    data = json.loads(model.read_text(encoding="utf-8"))

    assert data["n_features"] == expected_features, (
        f"Incorrect feature count in {filename}"
    )

    print(
        f"[PASS] Bundled model: {filename} "
        f"({expected_features} features)"
    )


# 4. Verify monitor mode.
s = Shield(
    mode="monitor",
    ml_enabled=True,
    dashboard=False,
)

try:
    s.start()

    assert s.health()["healthy"] is True

    s.denylist_add("10.0.0.2")

    assert s.inspect_request("10.0.0.2") == "ALLOW", (
        "Monitor mode unexpectedly blocked a request"
    )

    print("[PASS] Engine health")
    print("[PASS] Monitor mode invariant")

finally:
    s.stop()


# 5. Verify enforcement and allowlist precedence.
s2 = Shield(
    mode="adaptive",
    ml_enabled=True,
    dashboard=False,
)

try:
    s2.start()

    s2.denylist_add("10.0.0.3")

    assert s2.inspect_request("10.0.0.3") == "BLOCK_IP", (
        "Adaptive mode failed to enforce denylist"
    )

    print("[PASS] Adaptive mitigation")

    s2.allowlist_add("10.0.0.1")
    s2.denylist_add("10.0.0.1")

    assert s2.inspect_request("10.0.0.1") == "ALLOW", (
        "Allowlist precedence failed"
    )

    print("[PASS] Allowlist precedence")

finally:
    s2.stop()


# 6. Verify FastAPI integration.
app = FastAPI()

s3 = Shield(
    mode="adaptive",
    ml_enabled=True,
    dashboard=False,
)

try:
    s3.protect(app)

    @app.get("/")
    def home():
        return {"ok": True}

    with TestClient(app) as client:
        response = client.get("/")

        assert response.status_code == 200, (
            f"Unexpected HTTP status: {response.status_code}"
        )

        assert response.json() == {"ok": True}

    print("[PASS] FastAPI integration")

finally:
    s3.stop()


# Final policy counters must match emitted threat events and decisions.
metrics = Shield(mode="adaptive", ml_enabled=False, dashboard=False)
try:
    metrics.start()
    ts = int(time.time() * 1000)
    for ip in ["192.0.2.10", "192.0.2.11", "192.0.2.12"]:
        for packets, offset, expected in [(1, 0, "ALLOW"), (24, 25, "RATE_LIMIT")]:
            assert metrics.engine.process_event(
                source_ip=ip, bytes=packets * 128, packets=packets,
                protocol="HTTP", timestamp_ms=ts + offset
            ) == expected
    metrics.denylist_add("192.0.2.20")
    assert metrics.inspect_request("192.0.2.20") == "BLOCK_IP"
    stats = metrics.stats()
    assert stats["events_received"] == 7
    assert stats["threats_detected"] == len(metrics.recent_threats()) == 3
    assert stats["actions_rate_limited"] == 3
    assert stats["actions_blocked"] == 1
    port = metrics.engine.start_dashboard(host="127.0.0.1", port=0)
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/stats", timeout=2) as response:
        live_stats = json.load(response)
    for key in ["events_received", "threats_detected", "actions_rate_limited", "actions_blocked"]:
        assert live_stats[key] == stats[key], key
finally:
    metrics.stop()
print("[PASS] Final policy telemetry consistency")


# 7. TOML configuration controls both native and Python lifecycle.
cfg_path = Path("disabled-shield.toml")
cfg_path.write_text(
    "[detection]\\nml_enabled = false\\n[dashboard]\\nenabled = false\\nport = 0\\n",
    encoding="utf-8",
)
disabled = Shield.from_config(str(cfg_path))
try:
    assert disabled.config.ml_enabled is False
    assert disabled.config.dashboard_enabled is False
    assert disabled.ml_enabled is False
    assert disabled.dashboard is False
    assert disabled.dashboard_port == 0
    disabled.start()
    assert disabled.is_running()
    assert not disabled.engine.inference_stats().get("model_version")
    disabled.inspect_request("192.0.2.1")
    assert disabled.engine.inference_stats()["inference_runs"] == 0
finally:
    disabled.stop()
assert not disabled.is_running()
print("[PASS] TOML disable flags and lifecycle")


# 8. Automatic inference in both feature schemas.
for protocol in ["HTTP", "UDP"]:
    shield = Shield(mode="monitor", ml_enabled=True, dashboard=False)
    try:
        shield.start()
        assert shield.inspect_request("192.0.2.2", protocol=protocol) == "ALLOW"
        deadline = time.monotonic() + 5
        while shield.engine.inference_stats()["inference_runs"] == 0:
            assert time.monotonic() < deadline, f"No automatic {protocol} inference"
            time.sleep(0.02)
    finally:
        shield.stop()
print("[PASS] HTTP and network automatic inference")


# 9. Capacity under concurrent admission.
bounded = Shield(mode="monitor", ml_enabled=False, dashboard=False, max_flows=50)
try:
    bounded.start()

    def record(t):
        for i in range(200):
            bounded.inspect_request(f"10.{t}.{i}.1")
            assert bounded.engine.active_flows() <= 50

    with ThreadPoolExecutor(max_workers=8) as executor:
        list(executor.map(record, range(8)))
    assert bounded.engine.active_flows() <= 50
finally:
    bounded.stop()
print("[PASS] Concurrent flow capacity")


# 10. Trusted-proxy resolution.
from ddos_shield.integrations.proxy_ip import extract_client_ip, parse_trusted_proxies

trusted = parse_trusted_proxies(["10.0.0.0/8", "2001:db8:1::/48"])
assert extract_client_ip("192.0.2.1", "198.51.100.2", trusted) == "192.0.2.1"
assert extract_client_ip("10.0.0.8", "192.0.2.1, 10.0.0.2", trusted) == "192.0.2.1"
assert extract_client_ip("2001:db8:1::1", "2001:db8:2::1", trusted) == "2001:db8:2::1"
assert extract_client_ip("10.0.0.8", "bad", trusted) == "10.0.0.8"
print("[PASS] Trusted-proxy resolution")


# 11. Dashboard authorization on loopback only.
dashboard = Shield(mode="monitor", dashboard=False, ml_enabled=False)
try:
    dashboard.start()
    port = dashboard.engine.start_dashboard(
        host="127.0.0.1", port=0, auth_token="local-verification-only"
    )
    base = f"http://127.0.0.1:{port}"
    deadline = time.monotonic() + 5
    while True:
        try:
            with urllib.request.urlopen(base + "/api/stats", timeout=1):
                raise AssertionError("Unauthenticated dashboard request was allowed")
        except urllib.error.HTTPError as exc:
            assert exc.code == 401
            break
        except OSError:
            assert time.monotonic() < deadline, "Dashboard unavailable"
            time.sleep(0.05)
    for endpoint in ["/api/health", "/api/stats", "/api/threats"]:
        request = urllib.request.Request(
            base + endpoint, headers={"Authorization": "Bearer local-verification-only"}
        )
        with urllib.request.urlopen(request, timeout=2) as response:
            assert response.status == 200
finally:
    dashboard.stop()
print("[PASS] Dashboard bearer authentication and API")


print()
print("=" * 50)
print("ISOLATED WHEEL VERIFICATION PASSED")
print("=" * 50)
"""

        subprocess.run(
            [str(py_exe), "-I", "-c", test_code],
            cwd=temp_path,
            env=env,
            check=True,
            timeout=120,
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
