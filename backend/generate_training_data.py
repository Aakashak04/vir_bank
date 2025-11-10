#!/usr/bin/env python3
"""
Generate seed training data for Anomaly Detector.

Creates benign feature vectors to populate the feature store for initial training.
"""

import asyncio
import random
from datetime import datetime, timezone

import httpx


BASE_URL = "http://localhost:9000"


def generate_benign_features(count: int) -> list[dict]:
    """Generate benign feature vectors."""
    features = []
    endpoints = [
        "/api/users",
        "/api/accounts",
        "/api/transactions",
        "/api/balance",
        "/api/transfers",
        "/api/statements",
        "/api/cards",
        "/api/loans",
    ]
    statuses = [200, 200, 200, 200, 201, 404, 400, 401]  # Mostly successful

    for i in range(count):
        features.append({
            "ip": f"192.168.1.{random.randint(1, 100)}",
            "user_id": f"user{random.randint(1, 500)}",
            "endpoint": random.choice(endpoints),
            "payload_len": random.randint(100, 10000),  # Normal payload sizes
            "resp_status": random.choice(statuses),
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })
    return features


async def seed_training_data(count: int = 10000) -> None:
    """Seed the feature store with training data."""
    print(f"Generating {count} benign features...")
    features = generate_benign_features(count)

    print(f"Sending features to {BASE_URL}/probe/feature...")
    async with httpx.AsyncClient() as client:
        success_count = 0
        error_count = 0

        for i, feature in enumerate(features):
            try:
                response = await client.post(
                    f"{BASE_URL}/probe/feature",
                    json=feature,
                    timeout=5.0,
                )
                if response.status_code == 200:
                    success_count += 1
                else:
                    error_count += 1

                if (i + 1) % 1000 == 0:
                    print(f"  Sent {i + 1}/{count} features...")

            except Exception as e:
                error_count += 1
                print(f"  Error: {e}")

    print()
    print(f"Complete: {success_count} successful, {error_count} errors")
    print()
    print("Next steps:")
    print("  1. Train the model: POST /anomaly/train")
    print("  2. Evaluate: python evaluate_anomaly_detector.py")


if __name__ == "__main__":
    import sys

    count = int(sys.argv[1]) if len(sys.argv) > 1 else 10000
    asyncio.run(seed_training_data(count))


