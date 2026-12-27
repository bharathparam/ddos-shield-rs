"""
Connection tracker using Redis sliding window per-IP.
Extracts real traffic features from live HTTP request metadata.
"""
import time
import logging
from typing import Dict, Any, Optional
from core.redis_client import redis_manager

logger = logging.getLogger(__name__)

class ConnectionTracker:
    """
    Tracks per-IP connection statistics using Redis sorted sets
    to maintain sliding windows over 1s and 10s intervals.
    """
    WINDOW_1S = 1
    WINDOW_10S = 10
    WINDOW_60S = 60

    async def record_request(self, ip: str, byte_count: int = 500, is_syn_like: bool = False):
        """Record an incoming request from an IP."""
        try:
            r = await redis_manager.get_client()
            if r is None:
                return
            now = time.time()
            pipe = r.pipeline()

            # Sliding window sorted sets
            for key_suffix, window in [("1s", self.WINDOW_1S), ("10s", self.WINDOW_10S), ("60s", self.WINDOW_60S)]:
                key = f"ct:{ip}:{key_suffix}"
                cutoff = now - window
                pipe.zadd(key, {str(now): now})
                pipe.zremrangebyscore(key, "-inf", cutoff)
                pipe.expire(key, window + 5)

            # Byte tracking
            pipe.incrbyfloat(f"ct:{ip}:bytes_60s", byte_count)
            pipe.expire(f"ct:{ip}:bytes_60s", 65)

            # SYN-like burst tracking (high-rate requests without response)
            if is_syn_like:
                pipe.incr(f"ct:{ip}:syn_like")
                pipe.expire(f"ct:{ip}:syn_like", 10)

            await pipe.execute()
        except Exception as e:
            logger.debug(f"ConnectionTracker.record_request error: {e}")

    async def get_flow_features(self, ip: str) -> Dict[str, Any]:
        """
        Returns a feature dict compatible with ml/feature_extractor.py
        based on real observed traffic from this IP.
        """
        try:
            r = await redis_manager.get_client()
            if r is None:
                return self._default_features(ip)

            now = time.time()
            pipe = r.pipeline()

            # Count requests in each window
            pipe.zcount(f"ct:{ip}:1s", now - 1, now)
            pipe.zcount(f"ct:{ip}:10s", now - 10, now)
            pipe.zcount(f"ct:{ip}:60s", now - 60, now)
            pipe.get(f"ct:{ip}:bytes_60s")
            pipe.get(f"ct:{ip}:syn_like")

            results = await pipe.execute()
            req_1s, req_10s, req_60s, bytes_60s_raw, syn_like_raw = results

            req_1s = int(req_1s or 0)
            req_10s = int(req_10s or 0)
            req_60s = int(req_60s or 0)
            bytes_60s = float(bytes_60s_raw or 0)
            syn_like = int(syn_like_raw or 0)

            # Estimate PPS (HTTP layer approximation)
            pps = req_1s if req_1s > 0 else (req_10s / 10.0)
            bpp = (bytes_60s / req_60s) if req_60s > 0 else 500.0
            syn_ratio = (syn_like / req_10s) if req_10s > 0 else 0.05

            return {
                "source_ip": ip,
                "packets_per_sec": pps,
                "bytes_per_packet": min(bpp, 1500),
                "syn_ratio": syn_ratio,
                "syn_count": syn_like,
                "udp_ratio": 0.01,  # HTTP layer — no UDP
                "req_10s": req_10s,
                "req_60s": req_60s,
            }
        except Exception as e:
            logger.debug(f"ConnectionTracker.get_flow_features error: {e}")
            return self._default_features(ip)

    def _default_features(self, ip: str) -> Dict[str, Any]:
        return {
            "source_ip": ip,
            "packets_per_sec": 1.0,
            "bytes_per_packet": 500.0,
            "syn_ratio": 0.05,
            "syn_count": 0,
            "udp_ratio": 0.01,
            "req_10s": 0,
            "req_60s": 0,
        }

connection_tracker = ConnectionTracker()
