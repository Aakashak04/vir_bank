from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from app.core.redis_client import RedisClient


class TokenBucket:
    """Token bucket rate limiter implementation using Redis."""

    def __init__(
        self,
        redis_client: RedisClient,
        key: str,
        capacity: int,
        refill_rate: float,  # tokens per second
        initial_tokens: int | None = None,
    ) -> None:
        """
        Initialize a token bucket.

        Args:
            redis_client: Redis client instance
            key: Redis key for this bucket
            capacity: Maximum number of tokens
            refill_rate: Tokens added per second
            initial_tokens: Initial token count (defaults to capacity)
        """
        self.redis_client = redis_client
        self.key = key
        self.capacity = capacity
        self.refill_rate = refill_rate
        self.initial_tokens = initial_tokens or capacity

    async def consume(self, tokens: int = 1) -> tuple[bool, int]:
        """
        Try to consume tokens from the bucket.

        Returns:
            (allowed, tokens_remaining)
        """
        now = datetime.now(timezone.utc)
        now_ts = now.timestamp()

        # Get current bucket state
        bucket_data = await self.redis_client.get_json(self.key)
        
        if bucket_data is None:
            # Initialize bucket
            bucket_data = {
                "tokens": self.initial_tokens,
                "last_refill": now_ts,
            }
        else:
            # Refill tokens based on time elapsed
            time_elapsed = now_ts - bucket_data["last_refill"]
            tokens_to_add = int(time_elapsed * self.refill_rate)
            
            if tokens_to_add > 0:
                bucket_data["tokens"] = min(
                    self.capacity,
                    bucket_data["tokens"] + tokens_to_add
                )
                bucket_data["last_refill"] = now_ts

        # Check if we have enough tokens
        if bucket_data["tokens"] >= tokens:
            bucket_data["tokens"] -= tokens
            tokens_remaining = bucket_data["tokens"]
            allowed = True
        else:
            tokens_remaining = bucket_data["tokens"]
            allowed = False

        # Update bucket in Redis with TTL
        # TTL = time to refill to capacity from empty
        ttl = int(self.capacity / self.refill_rate) + 60  # Add 60s buffer
        await self.redis_client.set_json(self.key, bucket_data, ex=ttl)

        return allowed, tokens_remaining

    async def get_tokens(self) -> int:
        """Get current token count (with refill)."""
        bucket_data = await self.redis_client.get_json(self.key)
        
        if bucket_data is None:
            return self.initial_tokens

        # Refill if needed
        now_ts = datetime.now(timezone.utc).timestamp()
        time_elapsed = now_ts - bucket_data["last_refill"]
        tokens_to_add = int(time_elapsed * self.refill_rate)
        
        if tokens_to_add > 0:
            bucket_data["tokens"] = min(
                self.capacity,
                bucket_data["tokens"] + tokens_to_add
            )
            bucket_data["last_refill"] = now_ts
            ttl = int(self.capacity / self.refill_rate) + 60
            await self.redis_client.set_json(self.key, bucket_data, ex=ttl)

        return int(bucket_data["tokens"])

