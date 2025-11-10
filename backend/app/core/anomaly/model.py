from __future__ import annotations

import pickle
from pathlib import Path
from typing import Any

import numpy as np
from sklearn.ensemble import IsolationForest

from app.core.config import settings


class AnomalyModel:
    """Isolation Forest model for anomaly detection."""

    def __init__(self) -> None:
        self.model: IsolationForest | None = None
        self.feature_names = ["payload_len", "resp_status", "endpoint_hash", "ip_hash"]
        self.model_path = Path(settings.data_dir) / "anomaly_model.pkl"

    def train(self, features: list[dict[str, Any]], contamination: float = 0.1) -> None:
        """
        Train Isolation Forest model on features.

        Args:
            features: List of feature dictionaries
            contamination: Expected proportion of anomalies (0.0 to 0.5)
        """
        if len(features) < 10:
            raise ValueError("Need at least 10 features for training")

        # Extract feature vectors
        X = self._extract_features(features)

        # Train Isolation Forest
        self.model = IsolationForest(
            contamination=contamination,
            random_state=42,
            n_estimators=100,
        )
        self.model.fit(X)

    def predict(self, feature: dict[str, Any]) -> tuple[float, str]:
        """
        Predict anomaly score for a single feature.

        Returns:
            (anomaly_score, decision) where decision is "anomaly" or "normal"
        """
        if self.model is None:
            raise ValueError("Model not trained. Call train() first.")

        X = self._extract_features([feature])
        score = self.model.score_samples(X)[0]
        prediction = self.model.predict(X)[0]

        # Isolation Forest: -1 = anomaly, 1 = normal
        # Lower score = more anomalous
        decision = "anomaly" if prediction == -1 else "normal"

        return float(score), decision

    def predict_batch(self, features: list[dict[str, Any]]) -> list[tuple[float, str]]:
        """Predict anomaly scores for multiple features."""
        if self.model is None:
            raise ValueError("Model not trained. Call train() first.")

        X = self._extract_features(features)
        scores = self.model.score_samples(X)
        predictions = self.model.predict(X)

        results: list[tuple[float, str]] = []
        for score, pred in zip(scores, predictions):
            decision = "anomaly" if pred == -1 else "normal"
            results.append((float(score), decision))

        return results

    def _extract_features(self, features: list[dict[str, Any]]) -> np.ndarray:
        """Extract numerical features from feature dictionaries."""
        X = []

        for feature in features:
            # Payload length (normalized)
            payload_len = feature.get("payload_len", 0)
            # Normalize to 0-1 range (assuming max 1MB)
            payload_norm = min(payload_len / 1_000_000, 1.0)

            # Response status (encode as binary: 2xx=0, 4xx=0.5, 5xx=1.0, other=0.25)
            resp_status = feature.get("resp_status", 200)
            if 200 <= resp_status < 300:
                status_encoded = 0.0
            elif 400 <= resp_status < 500:
                status_encoded = 0.5
            elif resp_status >= 500:
                status_encoded = 1.0
            else:
                status_encoded = 0.25

            # Endpoint hash (simple hash to numeric)
            endpoint = feature.get("endpoint", "")
            endpoint_hash = hash(endpoint) % 1000 / 1000.0  # Normalize to 0-1

            # IP hash (simple hash to numeric)
            ip = feature.get("ip", "")
            ip_hash = hash(ip) % 1000 / 1000.0  # Normalize to 0-1

            X.append([payload_norm, status_encoded, endpoint_hash, ip_hash])

        return np.array(X)

    def save(self) -> None:
        """Save model to disk."""
        if self.model is None:
            raise ValueError("Model not trained. Cannot save.")

        self.model_path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.model_path, "wb") as f:
            pickle.dump(self.model, f)

    def load(self) -> bool:
        """Load model from disk."""
        if not self.model_path.exists():
            return False

        try:
            with open(self.model_path, "rb") as f:
                self.model = pickle.load(f)
            return True
        except Exception:
            return False

    def is_trained(self) -> bool:
        """Check if model is trained."""
        return self.model is not None


