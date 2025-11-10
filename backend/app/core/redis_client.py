from __future__ import annotations

import json
from typing import Any

import redis.asyncio as aioredis
from app.core.config import settings


class RedisClient:
    """Async Redis client wrapper for Auth Guard agent."""

    def __init__(self, redis_url: str | None = None) -> None:
        self.redis_url = redis_url or settings.redis_url
        self._client: aioredis.Redis | None = None

    async def connect(self) -> None:
        """Connect to Redis."""
        if self._client is None:
            self._client = await aioredis.from_url(
                self.redis_url, encoding="utf-8", decode_responses=True
            )

    async def disconnect(self) -> None:
        """Disconnect from Redis."""
        if self._client:
            await self._client.close()
            self._client = None

    async def get(self, key: str) -> str | None:
        """Get a value from Redis."""
        if self._client is None:
            await self.connect()
        return await self._client.get(key)

    async def set(self, key: str, value: str, ex: int | None = None) -> bool:
        """Set a value in Redis with optional expiration (seconds)."""
        if self._client is None:
            await self.connect()
        return await self._client.set(key, value, ex=ex)

    async def incr(self, key: str) -> int:
        """Increment a counter in Redis."""
        if self._client is None:
            await self.connect()
        return await self._client.incr(key)

    async def delete(self, *keys: str) -> int:
        """Delete one or more keys from Redis."""
        if self._client is None:
            await self.connect()
        return await self._client.delete(*keys)

    async def exists(self, *keys: str) -> int:
        """Check if one or more keys exist."""
        if self._client is None:
            await self.connect()
        return await self._client.exists(*keys)

    async def keys(self, pattern: str) -> list[str]:
        """Get all keys matching a pattern."""
        if self._client is None:
            await self.connect()
        return await self._client.keys(pattern)

    async def get_json(self, key: str) -> dict[str, Any] | None:
        """Get a JSON value from Redis."""
        value = await self.get(key)
        if value is None:
            return None
        try:
            return json.loads(value)
        except (json.JSONDecodeError, TypeError):
            return None

    async def set_json(self, key: str, value: dict[str, Any], ex: int | None = None) -> bool:
        """Set a JSON value in Redis."""
        return await self.set(key, json.dumps(value), ex=ex)

    async def expire(self, key: str, seconds: int) -> bool:
        """Set expiration on a key."""
        if self._client is None:
            await self.connect()
        return await self._client.expire(key, seconds)

    async def ttl(self, key: str) -> int:
        """Get time to live for a key."""
        if self._client is None:
            await self.connect()
        return await self._client.ttl(key)

    async def lpush(self, key: str, *values: str) -> int:
        """Push values to the left of a list."""
        if self._client is None:
            await self.connect()
        return await self._client.lpush(key, *values)

    async def lrange(self, key: str, start: int, end: int) -> list[str]:
        """Get a range of elements from a list."""
        if self._client is None:
            await self.connect()
        return await self._client.lrange(key, start, end)

