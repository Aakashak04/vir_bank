from __future__ import annotations

import json
from datetime import datetime, timezone, timedelta
from typing import Any

from app.core.redis_client import RedisClient
from app.core.config import settings


class FeatureStore:
    """Streaming feature store using Redis lists."""

    def __init__(self, redis_client: RedisClient | None = None) -> None:
        self.redis_client = redis_client or RedisClient()
        self.feature_list_key = "anomaly:features"
        self.window_minutes = settings.anomaly_window_minutes

    async def add_feature(
        self,
        ip: str,
        user_id: str | None,
        endpoint: str,
        payload_len: int,
        resp_status: int,
        timestamp: str | None = None,
    ) -> None:
        """Add a feature vector to the store."""
        if timestamp is None:
            timestamp = datetime.now(timezone.utc).isoformat()

        feature = {
            "ip": ip,
            "user_id": user_id,
            "endpoint": endpoint,
            "payload_len": payload_len,
            "resp_status": resp_status,
            "timestamp": timestamp,
        }

        # Add to Redis list (left push for recent first)
        await self.redis_client.connect()
        feature_json = json.dumps(feature)
        await self.redis_client.lpush(self.feature_list_key, feature_json)

        # Trim list to keep only recent features (within window)
        cutoff_time = datetime.now(timezone.utc) - timedelta(minutes=self.window_minutes)
        await self._trim_old_features(cutoff_time)

    async def get_features(
        self, limit: int | None = None, since: datetime | None = None
    ) -> list[dict[str, Any]]:
        """Get features from the store."""
        await self.redis_client.connect()

        # Get all features from list
        features_json = await self.redis_client.lrange(self.feature_list_key, 0, -1)

        features: list[dict[str, Any]] = []
        for feature_json in features_json:
            try:
                feature = json.loads(feature_json)
                feature_time = datetime.fromisoformat(feature["timestamp"])

                # Filter by time if specified
                if since and feature_time < since:
                    continue

                features.append(feature)
            except (json.JSONDecodeError, KeyError, ValueError):
                continue

        # Sort by timestamp (newest first)
        features.sort(key=lambda x: x["timestamp"], reverse=True)

        if limit:
            features = features[:limit]

        return features

    async def get_training_features(self, sample_size: int) -> list[dict[str, Any]]:
        """Get features for training (last N within window)."""
        cutoff_time = datetime.now(timezone.utc) - timedelta(minutes=self.window_minutes)
        all_features = await self.get_features(since=cutoff_time)

        # Return up to sample_size features
        return all_features[:sample_size]

    async def _trim_old_features(self, cutoff_time: datetime) -> None:
        """Remove features older than cutoff_time."""
        await self.redis_client.connect()

        # Get all features
        features_json = await self.redis_client.lrange(self.feature_list_key, 0, -1)
        features_to_keep: list[str] = []

        for feature_json in features_json:
            try:
                feature = json.loads(feature_json)
                feature_time = datetime.fromisoformat(feature["timestamp"])

                if feature_time >= cutoff_time:
                    features_to_keep.append(feature_json)
            except (json.JSONDecodeError, KeyError, ValueError):
                continue

        # Rebuild list with only recent features
        if features_to_keep:
            await self.redis_client.delete(self.feature_list_key)
            for feature_json in features_to_keep:
                await self.redis_client.lpush(self.feature_list_key, feature_json)
        else:
            await self.redis_client.delete(self.feature_list_key)

    async def clear(self) -> None:
        """Clear all features."""
        await self.redis_client.connect()
        await self.redis_client.delete(self.feature_list_key)

