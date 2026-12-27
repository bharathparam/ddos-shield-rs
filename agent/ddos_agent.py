#!/usr/bin/env python3
"""
DDoS Shield Agent — standalone telemetry agent for third-party servers.
Monitors network traffic via psutil and streams flow data to the Shield API.

Usage:
  python ddos_agent.py --api-key shield_xxxx --shield-url http://your-shield-host:8000
  
Install as systemd service (Linux):
  sudo python ddos_agent.py --install
"""
import argparse
import asyncio
import json
import logging
import os
import platform
import signal
import sys
import time
from datetime import datetime
from typing import Dict, Optional

try:
    import httpx
except ImportError:
    print("ERROR: httpx not installed. Run: pip install httpx")
    sys.exit(1)

try:
    import psutil
    HAS_PSUTIL = True
except ImportError:
    HAS_PSUTIL = False
    print("WARNING: psutil not installed. Run: pip install psutil for full monitoring.")

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [AGENT] %(levelname)s %(message)s",
    handlers=[
        logging.StreamHandler(),
    ]
)
logger = logging.getLogger("ddos_agent")

VERSION = "2.0.0"
DEFAULT_INTERVAL = 5  # seconds between telemetry submissions
DEFAULT_SHIELD_URL = "http://localhost:8000"


class DDoSShieldAgent:
    """
    Network monitoring agent that streams traffic metrics to the DDoS Shield API.
    Reads from psutil network IO counters and computes per-interval flow statistics.
    """

    def __init__(self, api_key: str, shield_url: str, server_name: str = "", interval: int = DEFAULT_INTERVAL):
        self.api_key = api_key
        self.shield_url = shield_url.rstrip("/")
        self.server_name = server_name or platform.node()
        self.interval = interval
        self._running = False
        self._last_net_counters: Optional[Dict] = None
        self._last_timestamp: float = 0
        self._session_stats = {
            "attacks_detected": 0,
            "blocks_applied": 0,
            "requests_sent": 0,
            "started_at": datetime.utcnow().isoformat(),
        }

    async def _get_network_flow(self) -> Optional[Dict]:
        """Compute network flow metrics from psutil IO counters delta."""
        if not HAS_PSUTIL:
            return None

        now = time.time()
        counters = psutil.net_io_counters(pernic=False)

        if self._last_net_counters is None:
            self._last_net_counters = counters._asdict()
            self._last_timestamp = now
            return None

        dt = now - self._last_timestamp
        if dt <= 0:
            return None

        prev = self._last_net_counters
        curr = counters._asdict()

        bytes_recv_delta = curr["bytes_recv"] - prev["bytes_recv"]
        packets_recv_delta = curr["packets_recv"] - prev["packets_recv"]
        bytes_sent_delta = curr["bytes_sent"] - prev["bytes_sent"]
        packets_sent_delta = curr["packets_sent"] - prev["packets_sent"]
        errin_delta = curr["errin"] - prev["errin"]
        dropin_delta = curr["dropin"] - prev["dropin"]

        self._last_net_counters = curr
        self._last_timestamp = now

        pps = packets_recv_delta / dt
        bps = bytes_recv_delta / dt
        bpp = (bytes_recv_delta / packets_recv_delta) if packets_recv_delta > 0 else 500

        # Heuristic: high error/drop rate indicates possible attack
        error_ratio = (errin_delta + dropin_delta) / max(packets_recv_delta, 1)
        syn_ratio_estimate = min(error_ratio * 10, 5.0)

        # CPU load as proxy for server stress
        cpu_percent = psutil.cpu_percent(interval=None)
        mem = psutil.virtual_memory()

        return {
            "source_ip": "0.0.0.0",  # Aggregate — no per-IP at psutil level
            "packets_per_sec": round(pps, 2),
            "bytes_per_packet": round(min(bpp, 1500), 2),
            "syn_ratio": round(syn_ratio_estimate, 3),
            "udp_ratio": 0.05,
            "server_name": self.server_name,
            "cpu_percent": cpu_percent,
            "mem_percent": mem.percent,
            "bytes_per_sec": round(bps, 2),
            "window_size": f"{self.interval}s",
        }

    async def _submit_telemetry(self, flow: Dict) -> Optional[Dict]:
        """POST flow data to the Shield API."""
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.post(
                    f"{self.shield_url}/api/v1/analyze/traffic",
                    json=flow,
                    headers={
                        "X-Shield-API-Key": self.api_key,
                        "X-Agent-Version": VERSION,
                        "X-Server-Name": self.server_name,
                    }
                )
                self._session_stats["requests_sent"] += 1
                if resp.status_code == 200:
                    return resp.json()
                else:
                    logger.warning(f"Shield API returned {resp.status_code}: {resp.text[:200]}")
                    return None
        except httpx.ConnectError:
            logger.error(f"Cannot connect to Shield API at {self.shield_url}. Is the server running?")
            return None
        except Exception as e:
            logger.error(f"Telemetry submission error: {e}")
            return None

    def _handle_result(self, result: Dict, flow: Dict):
        """Log and act on the Shield API response."""
        if not result:
            return
        is_attack = result.get("is_attack", False)
        attack_type = result.get("attack_type", "NORMAL")
        confidence = result.get("confidence", 0)
        action = result.get("action", "ALLOW")
        pps = flow.get("packets_per_sec", 0)

        if is_attack:
            self._session_stats["attacks_detected"] += 1
            logger.warning(
                f"🚨 ATTACK DETECTED | {attack_type} | conf={confidence:.0%} | "
                f"action={action} | pps={pps:.0f}"
            )
            if action in ("BLOCK_IP", "BLACKHOLE"):
                self._session_stats["blocks_applied"] += 1
        else:
            logger.info(
                f"✅ Traffic NORMAL | pps={pps:.0f} | conf={confidence:.2f}"
            )

    async def run(self):
        """Main agent loop."""
        logger.info(f"DDoS Shield Agent v{VERSION} starting...")
        logger.info(f"Shield URL: {self.shield_url}")
        logger.info(f"Server: {self.server_name}")
        logger.info(f"Interval: {self.interval}s")
        logger.info(f"psutil available: {HAS_PSUTIL}")
        logger.info("-" * 50)

        self._running = True

        # Verify connectivity to Shield API
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                resp = await client.get(f"{self.shield_url}/health")
                if resp.status_code == 200:
                    logger.info("✅ Connected to Shield API successfully")
                else:
                    logger.warning(f"Shield API health check returned {resp.status_code}")
        except Exception as e:
            logger.warning(f"Could not reach Shield API: {e}. Will retry during monitoring.")

        while self._running:
            try:
                flow = await self._get_network_flow()
                if flow:
                    result = await self._submit_telemetry(flow)
                    if result:
                        self._handle_result(result, flow)
                await asyncio.sleep(self.interval)
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error(f"Agent loop error: {e}")
                await asyncio.sleep(self.interval)

        logger.info("Agent stopped.")
        logger.info(f"Session stats: {json.dumps(self._session_stats, indent=2)}")

    def stop(self):
        self._running = False


def _write_systemd_service(shield_url: str, api_key: str, interval: int):
    """Write a systemd unit file for this agent."""
    agent_path = os.path.abspath(__file__)
    python_path = sys.executable
    
    unit = f"""[Unit]
Description=DDoS Shield Agent — Network Monitoring
After=network.target

[Service]
Type=simple
User=root
ExecStart={python_path} {agent_path} --api-key {api_key} --shield-url {shield_url} --interval {interval}
Restart=always
RestartSec=10
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
"""
    service_path = "/etc/systemd/system/ddos-shield-agent.service"
    try:
        with open(service_path, "w") as f:
            f.write(unit)
        print(f"✅ Systemd service written to {service_path}")
        print("Run:")
        print("  sudo systemctl daemon-reload")
        print("  sudo systemctl enable ddos-shield-agent")
        print("  sudo systemctl start ddos-shield-agent")
        print("  sudo systemctl status ddos-shield-agent")
    except PermissionError:
        print(f"❌ Cannot write to {service_path}. Run as root (sudo).")


async def _main():
    parser = argparse.ArgumentParser(
        description="DDoS Shield Agent — stream server telemetry to DDoS Shield API",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python ddos_agent.py --api-key shield_abc123 --shield-url http://10.0.0.1:8000
  python ddos_agent.py --api-key shield_abc123 --shield-url https://shield.mycompany.com
  sudo python ddos_agent.py --install --api-key shield_abc123 --shield-url http://10.0.0.1:8000
        """
    )
    parser.add_argument("--api-key", required=True, help="Your DDoS Shield API key (starts with shield_)")
    parser.add_argument("--shield-url", default=DEFAULT_SHIELD_URL, help="DDoS Shield server URL")
    parser.add_argument("--server-name", default="", help="Friendly name for this server")
    parser.add_argument("--interval", type=int, default=DEFAULT_INTERVAL, help="Telemetry interval in seconds")
    parser.add_argument("--install", action="store_true", help="Install as systemd service (Linux, requires sudo)")

    args = parser.parse_args()

    if args.install:
        if platform.system() != "Linux":
            print("❌ Systemd installation only supported on Linux")
            sys.exit(1)
        _write_systemd_service(args.shield_url, args.api_key, args.interval)
        return

    agent = DDoSShieldAgent(
        api_key=args.api_key,
        shield_url=args.shield_url,
        server_name=args.server_name,
        interval=args.interval,
    )

    # Graceful shutdown
    loop = asyncio.get_event_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, agent.stop)

    await agent.run()


if __name__ == "__main__":
    asyncio.run(_main())
