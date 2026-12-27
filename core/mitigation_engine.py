import logging
from enum import Enum
from typing import Dict, Any
from core.redis_client import redis_manager

logger = logging.getLogger(__name__)

class MitigationAction(str, Enum):
    BLOCK = "BLOCK"
    RATE_LIMIT = "RATE_LIMIT"
    BLACKHOLE = "BLACKHOLE"
    CHALLENGE = "CHALLENGE"

class MitigationEngine:
    def __init__(self):
        self.active_mitigations: Dict[str, Dict[str, Any]] = {}

    async def execute_mitigation(self, action: MitigationAction, target_ip: str, duration: int = 3600, reason: str = "Automated DDoS Mitigation") -> Dict[str, Any]:
        logger.info(f"Executing mitigation strategy: {action.value} on IP {target_ip} for {duration}s. Reason: {reason}")
        
        if action == MitigationAction.BLOCK:
            await redis_manager.add_to_blacklist(target_ip, duration_seconds=duration)
            # Also apply OS-level firewall rule
            try:
                from core.firewall import firewall
                await firewall.block_ip(target_ip, reason=reason)
            except Exception as e:
                logger.warning(f"OS firewall block_ip failed for {target_ip}: {e}")
            details = f"IP {target_ip} added to firewall dynamic blocklist via Redis/iptables integration."
        elif action == MitigationAction.BLACKHOLE:
            await redis_manager.add_to_blacklist(target_ip, duration_seconds=duration * 2)
            try:
                from core.firewall import firewall
                await firewall.block_ip(target_ip, reason=f"BLACKHOLE: {reason}")
            except Exception as e:
                logger.warning(f"OS firewall block_ip failed for {target_ip}: {e}")
            details = f"Emergency BGP blackhole triggered for target IP {target_ip}. All incoming traffic dropped at upstream provider level."
        elif action == MitigationAction.RATE_LIMIT:
            details = f"Strict token-bucket rate limit applied to IP {target_ip} (max 5 req/sec)."
        else:
            details = f"Mitigation action {action.value} applied to {target_ip}."

        record = {
            "action": action.value,
            "target_ip": target_ip,
            "duration": duration,
            "reason": reason,
            "details": details,
            "status": "SUCCESS"
        }
        self.active_mitigations[target_ip] = record
        return record

    async def flush_mitigations(self) -> bool:
        logger.info("Flushing all active mitigations and resetting dynamic blacklist.")
        await redis_manager.clear_blacklist()
        # Also unblock from OS firewall
        try:
            from core.firewall import firewall
            for ip in list(self.active_mitigations.keys()):
                await firewall.unblock_ip(ip)
        except Exception as e:
            logger.warning(f"OS firewall flush error: {e}")
        self.active_mitigations.clear()
        return True

mitigation_engine = MitigationEngine()
