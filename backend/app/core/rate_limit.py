"""Sliding/fixed-window rate limiter backed by Redis with safe test-friendly fallback."""

import asyncio
import time
from collections import defaultdict

from redis.asyncio import Redis

from app.core.exceptions import RateLimitExceededError
from app.core.logging import get_logger

logger = get_logger(__name__)


class RateLimiter:
    """Enforces per-key request budgets over a time window."""

    def __init__(self, redis_client: Redis | None = None) -> None:
        self._redis = redis_client
        self._lock = asyncio.Lock()
        self._memory_buckets: dict[str, list[float]] = defaultdict(list)

    async def check(self, key: str, limit: int, window_seconds: int) -> None:
        """Raise RateLimitExceededError if `key` exceeds `limit` requests in `window_seconds`."""
        if self._redis is not None:
            try:
                redis_key = f"rl:{key}:{int(time.time() // window_seconds)}"
                count = await self._redis.incr(redis_key)
                if count == 1:
                    await self._redis.expire(redis_key, window_seconds)
                if count > limit:
                    ttl = await self._redis.ttl(redis_key)
                    raise RateLimitExceededError(retry_after_seconds=max(1, ttl))
                return
            except RateLimitExceededError:
                raise
            except Exception as exc:
                logger.warning("Redis rate limiter fallback active: %s", exc)

        now = time.monotonic()
        cutoff = now - window_seconds
        async with self._lock:
            timestamps = [ts for ts in self._memory_buckets[key] if ts > cutoff]
            if len(timestamps) >= limit:
                self._memory_buckets[key] = timestamps
                retry_after = max(1, int(window_seconds - (now - timestamps[0])))
                raise RateLimitExceededError(retry_after_seconds=retry_after)
            timestamps.append(now)
            self._memory_buckets[key] = timestamps
