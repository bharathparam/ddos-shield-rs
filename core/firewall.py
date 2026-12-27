"""
OS-level firewall enforcement module.
Supports Linux (iptables), macOS (pfctl), and Windows (netsh).
Falls back to Redis-only blocking when FIREWALL_ENABLED=False or when not running as root.
"""
import asyncio
import logging
import os
import platform
import subprocess
from typing import List, Optional

logger = logging.getLogger(__name__)


def _detect_os() -> str:
    system = platform.system().lower()
    if system == "linux":
        return "linux"
    elif system == "darwin":
        return "macos"
    elif system == "windows":
        return "windows"
    return "unknown"


def _is_root() -> bool:
    try:
        return os.geteuid() == 0
    except AttributeError:
        # Windows — check for admin
        try:
            import ctypes
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        except Exception:
            return False


class FirewallEnforcer:
    """
    Applies real OS-level firewall rules for blocked IPs.
    
    Set FIREWALL_ENABLED=true in .env to activate.
    When disabled (default), only Redis blacklist is used — safe for all environments.
    """

    def __init__(self):
        self.os_type = _detect_os()
        self.has_root = _is_root()
        self._blocked_ips: set = set()
        
        from core.config import settings
        self.enabled = getattr(settings, "FIREWALL_ENABLED", False)
        self.dry_run = not self.enabled or not self.has_root
        
        if self.enabled and not self.has_root:
            logger.warning(
                "[FIREWALL] FIREWALL_ENABLED=true but process is not running as root/admin. "
                "Falling back to dry-run mode. Restart with sudo or as root to enforce real rules."
            )
        elif self.enabled:
            logger.info(f"[FIREWALL] Real enforcement ACTIVE on {self.os_type}. Root: {self.has_root}")
        else:
            logger.info("[FIREWALL] Dry-run mode. Set FIREWALL_ENABLED=true to enforce real iptables/pfctl rules.")

    async def block_ip(self, ip: str, reason: str = "DDoS Shield") -> bool:
        """Block an IP at the OS firewall level."""
        if ip in self._blocked_ips:
            return True

        if self.dry_run:
            logger.info(f"[FIREWALL DRY-RUN] Would block IP: {ip} | Reason: {reason}")
            self._blocked_ips.add(ip)
            return True

        success = await self._execute_block(ip)
        if success:
            self._blocked_ips.add(ip)
            logger.info(f"[FIREWALL] Blocked IP: {ip} | Reason: {reason}")
        return success

    async def unblock_ip(self, ip: str) -> bool:
        """Remove an IP from the firewall block list."""
        if ip not in self._blocked_ips:
            return True

        if self.dry_run:
            logger.info(f"[FIREWALL DRY-RUN] Would unblock IP: {ip}")
            self._blocked_ips.discard(ip)
            return True

        success = await self._execute_unblock(ip)
        if success:
            self._blocked_ips.discard(ip)
            logger.info(f"[FIREWALL] Unblocked IP: {ip}")
        return success

    async def list_blocked(self) -> List[str]:
        """Return list of currently blocked IPs."""
        return list(self._blocked_ips)

    async def _execute_block(self, ip: str) -> bool:
        try:
            if self.os_type == "linux":
                cmd = ["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"]
            elif self.os_type == "macos":
                # Requires: sudo pfctl -e && echo "table <ddos_block> persist" | sudo pfctl -f -
                cmd = ["pfctl", "-t", "ddos_block", "-T", "add", ip]
            elif self.os_type == "windows":
                cmd = [
                    "netsh", "advfirewall", "firewall", "add", "rule",
                    f"name=DDoS_Block_{ip}", "dir=in", "action=block",
                    f"remoteip={ip}"
                ]
            else:
                logger.warning(f"[FIREWALL] Unknown OS — cannot block {ip}")
                return False

            result = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            _, stderr = await result.communicate()
            if result.returncode != 0:
                logger.error(f"[FIREWALL] Block command failed for {ip}: {stderr.decode()}")
                return False
            return True
        except FileNotFoundError:
            logger.error(f"[FIREWALL] Firewall command not found on {self.os_type}")
            return False
        except Exception as e:
            logger.error(f"[FIREWALL] Exception blocking {ip}: {e}")
            return False

    async def _execute_unblock(self, ip: str) -> bool:
        try:
            if self.os_type == "linux":
                cmd = ["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"]
            elif self.os_type == "macos":
                cmd = ["pfctl", "-t", "ddos_block", "-T", "delete", ip]
            elif self.os_type == "windows":
                cmd = [
                    "netsh", "advfirewall", "firewall", "delete", "rule",
                    f"name=DDoS_Block_{ip}"
                ]
            else:
                return False

            result = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            await result.communicate()
            return result.returncode == 0
        except Exception as e:
            logger.error(f"[FIREWALL] Exception unblocking {ip}: {e}")
            return False

    def generate_iptables_restore_file(self, output_path: str = "/etc/iptables/ddos-shield.rules"):
        """Generate an iptables-restore compatible rules file for persistence across reboots."""
        if self.os_type != "linux":
            return
        rules = ["*filter", ":DDOS_BLOCK - [0:0]", "-A INPUT -j DDOS_BLOCK"]
        for ip in self._blocked_ips:
            rules.append(f"-A DDOS_BLOCK -s {ip} -j DROP")
        rules.append("COMMIT")
        try:
            with open(output_path, "w") as f:
                f.write("\n".join(rules))
            logger.info(f"[FIREWALL] iptables-restore file written to {output_path}")
        except PermissionError:
            logger.warning(f"[FIREWALL] Cannot write to {output_path} — try running as root")


firewall = FirewallEnforcer()
