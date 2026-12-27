"""Command-line interface for DDoS Shield AI."""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from ddos_shield.shield import Shield

DEFAULT_TOML = """[engine]
mode = "monitor"
workers = 4
max_flows = 100000

[detection]
rules_enabled = true
ml_enabled = true

[mitigation]
enabled = false

[dashboard]
enabled = true
host = "127.0.0.1"
port = 9090

[telemetry]
interval_ms = 1000
retention_hours = 24
"""


def cmd_init(args: argparse.Namespace) -> int:
    out = Path(args.output)
    if out.exists() and not args.force:
        print(f"Error: {out} already exists (use --force to overwrite)", file=sys.stderr)
        return 1
    out.write_text(DEFAULT_TOML)
    print(f"Created {out}")
    return 0


def cmd_validate(args: argparse.Namespace) -> int:
    try:
        shield = Shield.from_config(args.config)
        print(f"Valid configuration: mode={shield.config.mode}, dashboard_port={shield.dashboard_port}")
        return 0
    except Exception as exc:
        print(f"Invalid configuration: {exc}", file=sys.stderr)
        return 1


def cmd_status(args: argparse.Namespace) -> int:
    shield = Shield.from_config(args.config) if Path(args.config).exists() else Shield()
    print(json.dumps(shield.health(), indent=2))
    return 0


def cmd_start(args: argparse.Namespace) -> int:
    shield = Shield.from_config(args.config) if Path(args.config).exists() else Shield()
    shield.start()
    print(f"DDoS Shield started (mode={shield.config.mode}, dashboard_port={shield.dashboard_port}). Press Ctrl+C to stop.")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        shield.stop()
    return 0


def cmd_dashboard(args: argparse.Namespace) -> int:
    shield = Shield(mode="monitor", ml_enabled=False, dashboard=True, dashboard_port=args.port)
    shield.start()
    print(f"Dashboard running at http://127.0.0.1:{args.port}. Press Ctrl+C to stop.")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        shield.stop()
    return 0


def cmd_doctor(args: argparse.Namespace) -> int:
    import platform
    s = Shield(mode="monitor", ml_enabled=True, dashboard=False)
    print(f"OS: {platform.system()} {platform.machine()}")
    print(f"Python: {sys.version.split()[0]}")
    print(f"Native Engine: OK (health={s.health()['healthy']})")
    print(f"ML Model: {s.engine.inference_stats().get('model_version') or 'not loaded'}")
    return 0


def cmd_benchmark(args: argparse.Namespace) -> int:
    shield = Shield(mode="monitor", ml_enabled=True)
    shield.start()
    n = args.iterations
    t0 = time.perf_counter()
    for i in range(n):
        shield.inspect_request("192.168.1.50", bytes_len=128, path="/", method="GET")
    t1 = time.perf_counter()
    shield.stop()
    elapsed = t1 - t0
    print(f"Processed {n} requests in {elapsed:.4f}s ({n / elapsed:.0f} req/sec)")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ddos-shield", description="DDoS Shield AI CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Generate a default shield.toml")
    p_init.add_argument("-o", "--output", default="shield.toml")
    p_init.add_argument("--force", action="store_true")
    p_init.set_defaults(func=cmd_init)

    p_val = sub.add_parser("validate", help="Validate a shield.toml configuration")
    p_val.add_argument("-c", "--config", default="shield.toml")
    p_val.set_defaults(func=cmd_validate)

    p_stat = sub.add_parser("status", help="Show engine health status")
    p_stat.add_argument("-c", "--config", default="shield.toml")
    p_stat.set_defaults(func=cmd_status)

    p_start = sub.add_parser("start", help="Start DDoS Shield engine and dashboard")
    p_start.add_argument("-c", "--config", default="shield.toml")
    p_start.set_defaults(func=cmd_start)

    p_dash = sub.add_parser("dashboard", help="Start standalone dashboard server")
    p_dash.add_argument("-p", "--port", type=int, default=9090)
    p_dash.set_defaults(func=cmd_dashboard)

    p_doc = sub.add_parser("doctor", help="Diagnose environment, native core, and ML models")
    p_doc.set_defaults(func=cmd_doctor)

    p_bench = sub.add_parser("benchmark", help="Run a quick Rust engine throughput benchmark")
    p_bench.add_argument("-n", "--iterations", type=int, default=10000)
    p_bench.set_defaults(func=cmd_benchmark)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
