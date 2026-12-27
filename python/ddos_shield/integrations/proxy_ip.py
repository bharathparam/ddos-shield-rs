"""Secure client IP extraction with trusted proxy CIDR validation."""

from __future__ import annotations

import ipaddress
from typing import Iterable, List, Optional, Union

IPNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]

MAX_FORWARDED_HEADER_LEN = 1024
MAX_FORWARDED_HOPS = 10


def parse_trusted_proxies(proxies: Optional[Iterable[str]]) -> List[IPNetwork]:
    networks: List[IPNetwork] = []
    if not proxies:
        return networks
    for entry in proxies:
        networks.append(ipaddress.ip_network(entry.strip(), strict=False))
    return networks


def _is_trusted(ip: Union[ipaddress.IPv4Address, ipaddress.IPv6Address], trusted: List[IPNetwork]) -> bool:
    return any(ip in net for net in trusted)


def extract_client_ip(
    peer_ip: str,
    x_forwarded_for: Optional[str],
    trusted_proxies: List[IPNetwork],
) -> str:
    """Return normalized client IP, honoring X-Forwarded-For only from trusted proxies."""
    try:
        peer = ipaddress.ip_address(peer_ip.strip())
    except ValueError:
        return "0.0.0.0"

    if not trusted_proxies or not _is_trusted(peer, trusted_proxies) or not x_forwarded_for:
        return str(peer)

    if len(x_forwarded_for) > MAX_FORWARDED_HEADER_LEN:
        return str(peer)

    parts = [p.strip() for p in x_forwarded_for.split(",") if p.strip()]
    if not parts or len(parts) > MAX_FORWARDED_HOPS:
        return str(peer)

    # Walk right-to-left: stop at the first untrusted hop
    for raw in reversed(parts):
        try:
            addr = ipaddress.ip_address(raw)
        except ValueError:
            return str(peer)
        if not _is_trusted(addr, trusted_proxies):
            return str(addr)

    return str(peer)
