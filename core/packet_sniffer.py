import os
import sys
import time
import logging
import asyncio
import threading
from typing import Optional

try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP
    HAS_SCAPY = True
except ImportError:
    HAS_SCAPY = False

from ml.inference import predict_traffic
from core.config import settings

logger = logging.getLogger("packet_sniffer")

class RealPacketSniffer:
    """
    Live promiscuous raw network packet sniffer using Scapy.
    Captures every IP frame on NIC interface, aggregates metrics into sliding flow windows,
    and forwards aggregated packet flow telemetry directly to the ML inference engine.
    """

    def __init__(self, interface: Optional[str] = None, window_seconds: float = 2.0):
        self.interface = interface
        self.window_seconds = window_seconds
        self._running = False
        self._flow_data = {}
        self._flow_lock = threading.Lock()  # Thread-safe access to _flow_data
        self._loop = None
        self._max_tracked_ips = 10000  # Prevent unbounded memory growth

    def start(self, loop=None):
        if not HAS_SCAPY:
            logger.warning("[SNIFFER] Scapy library not available or insufficient raw socket privileges. Falling back to agent/proxy mode.")
            return

        self._loop = loop or asyncio.get_event_loop()
        self._running = True
        logger.info(f"[SNIFFER] 📡 Starting raw packet promiscuous capture on interface: {self.interface or 'default'}...")
        
        # Run Scapy sniffer loop in background thread
        t = threading.Thread(target=self._sniff_thread, daemon=True)
        t.start()

    def _sniff_thread(self):
        try:
            sniff(
                iface=self.interface,
                prn=self._process_packet,
                store=False,
                stop_filter=lambda p: not self._running
            )
        except Exception as e:
            logger.error(f"[SNIFFER] Capture error (requires root/sudo for raw network sockets): {e}")

    def _process_packet(self, pkt):
        if not pkt.haslayer(IP):
            return

        src_ip = pkt[IP].src
        pkt_len = len(pkt)
        now = time.time()

        with self._flow_lock:
            if src_ip not in self._flow_data:
                # Evict oldest entry if we're at capacity
                if len(self._flow_data) >= self._max_tracked_ips:
                    oldest_ip = min(self._flow_data, key=lambda k: self._flow_data[k]["start_time"])
                    del self._flow_data[oldest_ip]
                self._flow_data[src_ip] = {
                    "packets": 0,
                    "bytes": 0,
                    "syn_count": 0,
                    "udp_count": 0,
                    "icmp_count": 0,
                    "start_time": now
                }

            stats = self._flow_data[src_ip]
            stats["packets"] += 1
            stats["bytes"] += pkt_len

            if pkt.haslayer(TCP):
                flags = pkt[TCP].flags
                if flags & 0x02:  # SYN flag bit
                    stats["syn_count"] += 1
            elif pkt.haslayer(UDP):
                stats["udp_count"] += 1
            elif pkt.haslayer(ICMP):
                stats["icmp_count"] += 1

            # Check if flow aggregation window has elapsed
            elapsed = now - stats["start_time"]
            if elapsed >= self.window_seconds:
                pps = stats["packets"] / elapsed
                bpp = stats["bytes"] / max(stats["packets"], 1)
                syn_ratio = stats["syn_count"] / max(stats["packets"], 1) * 5.0
                udp_ratio = stats["udp_count"] / max(stats["packets"], 1)

                payload = {
                    "source_ip": src_ip,
                    "packets_per_sec": float(pps),
                    "bytes_per_packet": float(bpp),
                    "syn_ratio": float(syn_ratio),
                    "udp_ratio": float(udp_ratio),
                    "window_size": f"{self.window_seconds}s"
                }

                # Reset window stats
                self._flow_data[src_ip] = {
                    "packets": 0, "bytes": 0, "syn_count": 0,
                    "udp_count": 0, "icmp_count": 0, "start_time": now
                }

                # Pass live network packet directly to AI model inference
                if self._loop and self._loop.is_running():
                    asyncio.run_coroutine_threadsafe(predict_traffic(payload), self._loop)

    def stop(self):
        self._running = False
        logger.info("[SNIFFER] Stopped live packet capture.")

packet_sniffer = RealPacketSniffer()
