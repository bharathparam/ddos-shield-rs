import logging
from typing import Optional, Set
import redis.asyncio as redis
from core.config import settings

logger = logging.getLogger(__name__)

class RedisManager:
    def __init__(self):
        self.client: Optional[redis.Redis] = None
        self._fallback_blacklist: Set[str] = set()

    async def connect(self):
        try:
            self.client = redis.from_url(settings.REDIS_URL, decode_responses=True)
            await self.client.ping()
            logger.info("Connected to Redis successfully.")
        except Exception as e:
            logger.warning(f"Could not connect to Redis ({e}). Operating with in-memory fallback.")
            self.client = None

    async def close(self):
        if self.client:
            await self.client.close()
            logger.info("Redis connection closed.")

    async def get_client(self) -> Optional[redis.Redis]:
        """Return the raw Redis client (used by proxy/connection_tracker)."""
        return self.client

    async def add_to_blacklist(self, ip: str, duration_seconds: int = 3600) -> bool:
        if self.client:
            try:
                await self.client.setex(f"blacklist:{ip}", duration_seconds, "blocked")
                await self.client.sadd("blacklisted_ips", ip)
                # Also expire the set membership tracking key per-IP so stale entries clean up
                await self.client.setex(f"blacklist_member:{ip}", duration_seconds, "1")
                return True
            except Exception as e:
                logger.error(f"Redis error on add_to_blacklist: {e}")
        self._fallback_blacklist.add(ip)
        return True

    async def remove_from_blacklist(self, ip: str) -> bool:
        if self.client:
            try:
                await self.client.delete(f"blacklist:{ip}")
                await self.client.delete(f"blacklist_member:{ip}")
                await self.client.srem("blacklisted_ips", ip)
                return True
            except Exception as e:
                logger.error(f"Redis error on remove_from_blacklist: {e}")
        self._fallback_blacklist.discard(ip)
        return True

    async def get_blacklist(self) -> list[str]:
        if self.client:
            try:
                ips = await self.client.smembers("blacklisted_ips")
                # Filter out stale entries whose TTL key has expired
                active_ips = []
                for ip in ips:
                    if await self.client.exists(f"blacklist:{ip}"):
                        active_ips.append(ip)
                    else:
                        # Clean up stale set member
                        await self.client.srem("blacklisted_ips", ip)
                return active_ips
            except Exception as e:
                logger.error(f"Redis error on get_blacklist: {e}")
        return list(self._fallback_blacklist)

    async def clear_blacklist(self) -> bool:
        if self.client:
            try:
                ips = await self.client.smembers("blacklisted_ips")
                for ip in ips:
                    await self.client.delete(f"blacklist:{ip}")
                    await self.client.delete(f"blacklist_member:{ip}")
                await self.client.delete("blacklisted_ips")
                return True
            except Exception as e:
                logger.error(f"Redis error on clear_blacklist: {e}")
        self._fallback_blacklist.clear()
        return True

    async def is_blacklisted(self, ip: str) -> bool:
        if self.client:
            try:
                val = await self.client.get(f"blacklist:{ip}")
                return val is not None
            except Exception as e:
                logger.error(f"Redis error on is_blacklisted: {e}")
        return ip in self._fallback_blacklist

redis_manager = RedisManager()

