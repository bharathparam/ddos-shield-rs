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

        test_code = """
import sys
import json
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

assert version == "2.1.0a1", (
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