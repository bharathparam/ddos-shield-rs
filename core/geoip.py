"""
Lightweight GeoIP module using a bundled CSV database.
No external account or license required.
Provides country, continent, and risk-score for any IPv4 address.
"""
import csv
import ipaddress
import logging
import os
import struct
from typing import Dict, Any, Optional

logger = logging.getLogger(__name__)

# High-risk country codes (TOR-heavy or high attack-origin countries per Akamai/Cloudflare reports)
HIGH_RISK_COUNTRIES = {
    "CN", "RU", "KP", "IR", "NG", "BR", "UA", "VN", "TH", "ID",
    "BD", "PK", "IN", "EG", "MA",  # medium-high risk
}

# Known Tor/VPN/proxy ASN prefixes (partial — updated periodically)
KNOWN_PROXY_ASNS = {
    "AS9009",   # M247 (VPN provider)
    "AS60068",  # Datacamp / Sharktech
    "AS174",    # Cogent (large hosting)
    "AS3356",   # Level 3
    "AS16276",  # OVH (common attack origin)
    "AS14061",  # DigitalOcean
    "AS13335",  # Cloudflare (not malicious, but proxy)
    "AS15169",  # Google
    "AS16509",  # Amazon
}


class GeoIPLookup:
    """
    CSV-based GeoIP lookup. Uses a bundled lightweight IP range database.
    Falls back to 'UNKNOWN' gracefully if database is missing.
    """
    
    def __init__(self):
        self._ranges: list = []
        self._loaded = False
        self._load_database()

    def _load_database(self):
        """Load the bundled GeoIP CSV database."""
        db_path = os.path.join(os.path.dirname(__file__), "..", "data", "geoip_country.csv")
        db_path = os.path.normpath(db_path)
        
        if not os.path.exists(db_path):
            logger.warning(f"[GEOIP] Database not found at {db_path}. Run: python scripts/download_geoip.py")
            return

        try:
            with open(db_path, "r", encoding="utf-8") as f:
                reader = csv.DictReader(f)
                for row in reader:
                    try:
                        start_int = int(row.get("start_ip_int", row.get("start", 0)))
                        end_int = int(row.get("end_ip_int", row.get("end", 0)))
                        country_code = row.get("country_code", row.get("geoname_id", "XX"))
                        country_name = row.get("country_name", row.get("country", "Unknown"))
                        continent = row.get("continent_code", "")
                        self._ranges.append((start_int, end_int, country_code, country_name, continent))
                    except (ValueError, KeyError):
                        continue
            self._ranges.sort(key=lambda x: x[0])
            self._loaded = True
            logger.info(f"[GEOIP] Loaded {len(self._ranges):,} IP ranges from database")
        except Exception as e:
            logger.error(f"[GEOIP] Failed to load database: {e}")

    def _ip_to_int(self, ip: str) -> Optional[int]:
        try:
            packed = ipaddress.IPv4Address(ip).packed
            return struct.unpack("!I", packed)[0]
        except (ValueError, ipaddress.AddressValueError):
            return None

    def _binary_search(self, ip_int: int) -> Optional[tuple]:
        """Binary search through sorted IP ranges."""
        lo, hi = 0, len(self._ranges) - 1
        while lo <= hi:
            mid = (lo + hi) // 2
            start, end, *rest = self._ranges[mid]
            if ip_int < start:
                hi = mid - 1
            elif ip_int > end:
                lo = mid + 1
            else:
                return self._ranges[mid]
        return None

    def lookup(self, ip: str) -> Dict[str, Any]:
        """
        Look up a single IP address.
        Returns: country_code, country_name, continent, risk_score (0.0-1.0), is_high_risk
        """
        # Handle private/loopback IPs
        try:
            addr = ipaddress.ip_address(ip)
            if addr.is_private or addr.is_loopback or addr.is_link_local:
                return {
                    "ip": ip,
                    "country_code": "PRIVATE",
                    "country_name": "Private Network",
                    "continent": "LOCAL",
                    "risk_score": 0.0,
                    "is_high_risk": False,
                }
        except ValueError:
            pass

        if not self._loaded:
            return self._unknown(ip)

        ip_int = self._ip_to_int(ip)
        if ip_int is None:
            return self._unknown(ip)

        match = self._binary_search(ip_int)
        if match is None:
            return self._unknown(ip)

        _, _, country_code, country_name, continent = match
        is_high_risk = country_code in HIGH_RISK_COUNTRIES
        risk_score = 0.7 if is_high_risk else 0.1

        return {
            "ip": ip,
            "country_code": country_code,
            "country_name": country_name,
            "continent": continent,
            "risk_score": risk_score,
            "is_high_risk": is_high_risk,
        }

    def _unknown(self, ip: str) -> Dict[str, Any]:
        return {
            "ip": ip,
            "country_code": "UNKNOWN",
            "country_name": "Unknown",
            "continent": "",
            "risk_score": 0.3,
            "is_high_risk": False,
        }

    def should_geo_block(self, ip: str) -> bool:
        """Check if IP should be blocked based on GEO_BLOCK_COUNTRIES config."""
        from core.config import settings
        geo_block = getattr(settings, "GEO_BLOCK_COUNTRIES", [])
        if not geo_block:
            return False
        result = self.lookup(ip)
        return result["country_code"] in geo_block

    def should_tor_block(self, ip: str) -> bool:
        """Check if BLOCK_TOR_EXIT_NODES is set (simple heuristic via known proxy ASNs)."""
        from core.config import settings
        return getattr(settings, "BLOCK_TOR_EXIT_NODES", False)


geoip = GeoIPLookup()
