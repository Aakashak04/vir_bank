from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from app.core.agents.base import Agent
from app.core.config import settings
from app.core.redis_client import RedisClient
from app.core.anomaly import FeatureStore, AnomalyModel
from app.core.repository import SecurityAlertsRepository


class AnomalyDetectorAgent(Agent):
    """Agent that detects anomalies using Isolation Forest."""

    def __init__(self, redis_client: RedisClient | None = None) -> None:
        super().__init__(
            name="anomaly_detector_agent",
            config={
                "description": "Detects anomalies in request patterns using machine learning.",
                "capabilities": ["anomaly-detection", "ml-based-security"],
            },
        )
        self.redis_client = redis_client or RedisClient()
        self.feature_store = FeatureStore(redis_client=self.redis_client)
        self.model = AnomalyModel()
        self._training_count = 0

    async def start(self) -> Any:
        """Start the Anomaly Detector agent."""
        from app.core.agents.base import AgentState

        await self.redis_client.connect()

        # Try to load existing model
        self.model.load()

        self.state = AgentState.RUNNING
        self.last_heartbeat = datetime.now(timezone.utc)
        return self.state

    async def stop(self) -> Any:
        """Stop the agent and disconnect from Redis."""
        await self.redis_client.disconnect()
        return await super().stop()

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
        await self.feature_store.add_feature(
            ip=ip,
            user_id=user_id,
            endpoint=endpoint,
            payload_len=payload_len,
            resp_status=resp_status,
            timestamp=timestamp,
        )

    async def train_model(self, sample_size: int | None = None) -> dict[str, Any]:
        """
        Train the anomaly detection model on recent features.

        Returns:
            Training statistics
        """
        if sample_size is None:
            sample_size = settings.train_sample_size

        # Get training features
        features = await self.feature_store.get_training_features(sample_size)

        if len(features) < 10:
            raise ValueError(f"Insufficient features for training. Got {len(features)}, need at least 10.")

        # Train model
        contamination = 0.1  # Expect 10% anomalies
        self.model.train(features, contamination=contamination)

        # Save model
        self.model.save()

        self._training_count += 1

        return {
            "features_used": len(features),
            "sample_size": sample_size,
            "contamination": contamination,
            "training_count": self._training_count,
        }

    async def score_feature(
        self,
        ip: str,
        user_id: str | None,
        endpoint: str,
        payload_len: int,
        resp_status: int,
    ) -> dict[str, Any]:
        """
        Score a feature vector for anomalies.

        Returns:
            {
                "anomaly_score": float,
                "decision": "anomaly" | "normal"
            }
        """
        if not self.model.is_trained():
            return {
                "anomaly_score": 0.0,
                "decision": "normal",
                "error": "Model not trained",
            }

        feature = {
            "ip": ip,
            "user_id": user_id,
            "endpoint": endpoint,
            "payload_len": payload_len,
            "resp_status": resp_status,
        }

        score, decision = self.model.predict(feature)

        # Create alert if anomaly detected
        if decision == "anomaly":
            await self._create_alert(feature, score)

        return {
            "anomaly_score": score,
            "decision": decision,
        }

    async def _create_alert(self, feature: dict[str, Any], score: float) -> None:
        """Create a security alert for detected anomaly."""
        alerts_repo = SecurityAlertsRepository(settings.database_path)
        alert_id = str(uuid.uuid4())

        snippet = f"Anomaly detected (score: {score:.4f})\n"
        snippet += f"IP: {feature.get('ip')}, Endpoint: {feature.get('endpoint')}\n"
        snippet += f"Payload: {feature.get('payload_len')} bytes, Status: {feature.get('resp_status')}"
        if feature.get("user_id"):
            snippet += f"\nUser ID: {feature.get('user_id')}"

        alerts_repo.create_alert(
            alert_id=alert_id,
            agent="anomaly_detector_agent",
            rule="anomaly_detected",
            severity="medium",
            source_ip=feature.get("ip"),
            path=feature.get("endpoint"),
            snippet=snippet,
            timestamp=datetime.now(timezone.utc).isoformat(),
        )

    async def get_top_suspects(self, limit: int = 20) -> dict[str, Any]:
        """Get top anomalous IPs and users."""
        if not self.model.is_trained():
            return {
                "top_ips": [],
                "top_users": [],
                "error": "Model not trained",
            }

        # Get recent features
        features = await self.feature_store.get_features(limit=1000)

        if not features:
            return {"top_ips": [], "top_users": []}

        # Score all features
        scores = self.model.predict_batch(features)

        # Aggregate by IP and user_id
        ip_scores: dict[str, list[float]] = {}
        user_scores: dict[str, list[float]] = {}

        for feature, (score, decision) in zip(features, scores):
            if decision == "anomaly":
                ip = feature.get("ip", "unknown")
                if ip not in ip_scores:
                    ip_scores[ip] = []
                ip_scores[ip].append(score)

                user_id = feature.get("user_id")
                if user_id:
                    if user_id not in user_scores:
                        user_scores[user_id] = []
                    user_scores[user_id].append(score)

        # Calculate average scores and sort
        top_ips = sorted(
            [
                {"ip": ip, "avg_score": sum(scores) / len(scores), "count": len(scores)}
                for ip, scores in ip_scores.items()
            ],
            key=lambda x: x["avg_score"],
        )[:limit]

        top_users = sorted(
            [
                {"user_id": user_id, "avg_score": sum(scores) / len(scores), "count": len(scores)}
                for user_id, scores in user_scores.items()
            ],
            key=lambda x: x["avg_score"],
        )[:limit]

        return {
            "top_ips": top_ips,
            "top_users": top_users,
        }

    async def config(self) -> dict[str, Any]:
        """Get agent configuration."""
        config = await super().config()
        config["model_trained"] = self.model.is_trained()
        config["training_count"] = self._training_count
        config["window_minutes"] = settings.anomaly_window_minutes
        config["train_sample_size"] = settings.train_sample_size
        return config

    async def metrics(self) -> dict[str, Any]:
        """Get Anomaly Detector agent metrics."""
        from app.core.repository import SecurityAlertsRepository

        alerts_repo = SecurityAlertsRepository(settings.database_path)
        recent_alerts = alerts_repo.list_alerts(limit=10, agent=self.name)

        features_count = len(await self.feature_store.get_features())

        return {
            "model_trained": self.model.is_trained(),
            "training_count": self._training_count,
            "features_stored": features_count,
            "recent_anomalies": len(recent_alerts),
        }


