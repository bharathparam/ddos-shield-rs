#!/usr/bin/env python3
"""
Nginx/Apache access log tailer for DDoS Shield.
Tails the access log in real-time and extracts IP + rate data.

Usage:
  python nginx_log_tailer.py --api-key shield_xxxx --shield-url http://localhost:8000 \
                              --log /var/log/nginx/access.log
"""
import argparse
import asyncio
import collections
import logging
import os
import re
import time
from datetime import datetime
from typing import Dict, Optional, Deque

try:
    import httpx
except ImportError:
    print("Install httpx: pip install httpx")
    raise

logger = logging.getLogger("nginx_tailer")
logging.basicConfig(level=logging.INFO, format="%(asctime)s [TAILER] %(levelname)s %(message)s")

# Combined log format regex
NGINX_LOG_RE = re.compile(
    r'(?P<ip>[\d\.]+) - .* \[.+\] "(?P<method>\w+) (?P<path>[^ ]+)[^"]*" (?P<status>\d+) (?P<bytes>\d+)'
)

VERSION = "2.0.0"
BATCH_INTERVAL = 5  # seconds per aggregation window
MAX_WINDOW_ENTRIES = 10000


class NginxLogTailer:
    def __init__(self, api_key: str, shield_url: str, log_path: str):
        self.api_key = api_key
        self.shield_url = shield_url.rstrip("/")
        self.log_path = log_path
        self._ip_counts: Dict[str, int] = collections.defaultdict(int)
        self._ip_bytes: Dict[str, int] = collections.defaultdict(int)
        self._ip_errors: Dict[str, int] = collections.defaultdict(int)
        self._window_start = time.time()
        self._total_requests = 0

    def _parse_line(self, line: str) -> Optional[Dict]:
        m = NGINX_LOG_RE.match(line.strip())
        if not m:
            return None
        return {
            "ip": m.group("ip"),
            "method": m.group("method"),
            "path": m.group("path"),
            "status": int(m.group("status")),
            "bytes": int(m.group("bytes")),
        }

    def _record(self, parsed: Dict):
        ip = parsed["ip"]
        self._ip_counts[ip] += 1
        self._ip_bytes[ip] += parsed["bytes"]
        if parsed["status"] >= 400:
            self._ip_errors[ip] += 1
        self._total_requests += 1

    async def _flush_and_submit(self):
        """Aggregate per-IP stats and submit top IPs to Shield API."""
        now = time.time()
        dt = now - self._window_start

        # Sort IPs by request count desc
        top_ips = sorted(self._ip_counts.items(), key=lambda x: x[1], reverse=True)[:20]

        async with httpx.AsyncClient(timeout=10.0) as client:
            for ip, count in top_ips:
                if count < 5:  # skip low-rate IPs
                    continue
                pps = count / max(dt, 1)
                bpp = self._ip_bytes[ip] / count
                error_ratio = self._ip_errors[ip] / count
                syn_ratio_est = min(error_ratio * 8, 5.0)

                payload = {
                    "source_ip": ip,
                    "packets_per_sec": round(pps, 2),
                    "bytes_per_packet": round(min(bpp, 1500), 2),
                    "syn_ratio": round(syn_ratio_est, 3),
                    "udp_ratio": 0.01,
                    "window_size": f"{BATCH_INTERVAL}s",
                }
                try:
                    resp = await client.post(
                        f"{self.shield_url}/api/v1/analyze/traffic",
                        json=payload,
                        headers={"X-Shield-API-Key": self.api_key, "X-Agent-Version": VERSION},
                    )
                    if resp.status_code == 200:
                        data = resp.json()
                        if data.get("is_attack"):
                            logger.warning(
                                f"🚨 {ip} → {data['attack_type']} | conf={data['confidence']:.0%} | "
                                f"action={data['action']} | req/s={pps:.1f}"
                            )
                except Exception as e:
                    logger.debug(f"Submit error for {ip}: {e}")

        # Reset window
        self._ip_counts.clear()
        self._ip_bytes.clear()
        self._ip_errors.clear()
        self._window_start = now
        self._total_requests = 0

    async def tail(self):
        """Tail the log file and submit periodic batches."""
        logger.info(f"Tailing log: {self.log_path}")
        if not os.path.exists(self.log_path):
            logger.error(f"Log file not found: {self.log_path}")
            return

        with open(self.log_path, "r") as f:
            # Seek to end of file
            f.seek(0, 2)
            last_flush = time.time()
            while True:
                line = f.readline()
                if line:
                    parsed = self._parse_line(line)
                    if parsed:
                        self._record(parsed)
                else:
                    await asyncio.sleep(0.1)

                if time.time() - last_flush >= BATCH_INTERVAL:
                    if self._total_requests > 0:
                        await self._flush_and_submit()
                    last_flush = time.time()


async def _main():
    parser = argparse.ArgumentParser(description="DDoS Shield Nginx Log Tailer")
    parser.add_argument("--api-key", required=True)
    parser.add_argument("--shield-url", default="http://localhost:8000")
    parser.add_argument("--log", default="/var/log/nginx/access.log", help="Path to Nginx access log")
    args = parser.parse_args()

    tailer = NginxLogTailer(args.api_key, args.shield_url, args.log)
    await tailer.tail()


if __name__ == "__main__":
    asyncio.run(_main())
