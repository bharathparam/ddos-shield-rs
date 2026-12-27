#!/usr/bin/env python3
import os
import sys
import argparse
import uvicorn

def main():
    parser = argparse.ArgumentParser(description="DDoS Shield AI — Packet Inspector & Autonomous Firewall CLI")
    parser.add_argument("--host", default="0.0.0.0", help="Host interface to bind (default: 0.0.0.0)")
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", 8000)), help="Port to bind (default: 8000)")
    parser.add_argument("--upstream", default=None, help="Upstream server URL to protect in Reverse Proxy Mode (e.g. http://localhost:3000)")
    parser.add_argument("--firewall", action="store_true", help="Enable OS-level iptables/pfctl firewall enforcement")
    parser.add_argument("--sniff", action="store_true", help="Enable raw network promiscuous packet capture (requires root/sudo)")
    args = parser.parse_args()

    if args.upstream:
        os.environ["UPSTREAM_URL"] = args.upstream
    if args.firewall:
        os.environ["FIREWALL_ENABLED"] = "true"
    if args.sniff:
        os.environ["SNIFF_ENABLED"] = "true"

    print("============================================================")
    print(" 🛡️ DDoS Shield AI — System Launcher")
    print(f" Binding: http://{args.host}:{args.port}")
    if args.upstream:
        print(f" Reverse Proxy Upstream Target: {args.upstream}")
    print(f" Firewall Enforcement: {'ENABLED (iptables)' if args.firewall else 'DRY-RUN'}")
    print(f" Raw Packet Sniffing: {'ACTIVE' if args.sniff else 'DISABLED'}")
    print("============================================================")

    uvicorn.run("main:app", host=args.host, port=args.port, reload=False)

if __name__ == "__main__":
    main()
