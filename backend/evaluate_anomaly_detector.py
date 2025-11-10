#!/usr/bin/env python3
"""
Evaluation script for Anomaly Detector agent.

Creates synthetic anomalies and evaluates model precision/recall metrics.
"""

import asyncio
import random
from datetime import datetime, timezone
from typing import Any

import httpx
import numpy as np
from sklearn.metrics import precision_score, recall_score, f1_score, confusion_matrix


BASE_URL = "http://localhost:9000"


def generate_benign_features(count: int) -> list[dict[str, Any]]:
    """Generate benign feature vectors."""
    features = []
    endpoints = ["/api/users", "/api/accounts", "/api/transactions", "/api/balance"]
    statuses = [200, 200, 200, 200, 201, 404, 400]  # Mostly successful

    for i in range(count):
        features.append({
            "ip": f"192.168.1.{random.randint(1, 50)}",
            "user_id": f"user{random.randint(1, 100)}",
            "endpoint": random.choice(endpoints),
            "payload_len": random.randint(100, 5000),  # Normal payload sizes
            "resp_status": random.choice(statuses),
        })
    return features


def generate_anomalous_features(count: int) -> list[dict[str, Any]]:
    """Generate anomalous feature vectors."""
    features = []
    endpoints = ["/api/users", "/api/admin", "/api/secret", "/api/internal"]

    for i in range(count):
        anomaly_type = random.choice(["burst", "huge_payload", "many_endpoints", "error_burst"])

        if anomaly_type == "burst":
            # Burst traffic from single IP
            ip = "10.0.0.1"  # Single suspicious IP
            user_id = f"user{random.randint(1, 10)}"
            endpoint = random.choice(endpoints)
            payload_len = random.randint(100, 2000)
            resp_status = 200

        elif anomaly_type == "huge_payload":
            # Huge payload sizes
            ip = f"192.168.1.{random.randint(1, 50)}"
            user_id = f"user{random.randint(1, 100)}"
            endpoint = random.choice(endpoints)
            payload_len = random.randint(10_000_000, 100_000_000)  # 10-100 MB
            resp_status = 200

        elif anomaly_type == "many_endpoints":
            # Rapid access to many different endpoints
            ip = "172.16.0.1"
            user_id = f"user{random.randint(1, 5)}"
            endpoint = f"/api/endpoint{random.randint(1, 50)}"  # Many unique endpoints
            payload_len = random.randint(100, 2000)
            resp_status = 200

        elif anomaly_type == "error_burst":
            # Burst of error responses
            ip = f"192.168.1.{random.randint(1, 50)}"
            user_id = f"user{random.randint(1, 100)}"
            endpoint = random.choice(endpoints)
            payload_len = random.randint(100, 2000)
            resp_status = random.choice([500, 503, 502, 504])  # Server errors

        features.append({
            "ip": ip,
            "user_id": user_id,
            "endpoint": endpoint,
            "payload_len": payload_len,
            "resp_status": resp_status,
        })

    return features


async def send_features(features: list[dict[str, Any]], client: httpx.AsyncClient) -> None:
    """Send features to the API."""
    for feature in features:
        try:
            await client.post(
                f"{BASE_URL}/probe/feature",
                json=feature,
                timeout=5.0,
            )
        except Exception as e:
            print(f"Error sending feature: {e}")


async def train_model(client: httpx.AsyncClient, sample_size: int = 10000) -> dict[str, Any]:
    """Train the anomaly detection model."""
    response = await client.post(
        f"{BASE_URL}/anomaly/train",
        params={"sample_size": sample_size},
        timeout=30.0,
    )
    return response.json()


async def score_features(
    features: list[dict[str, Any]], client: httpx.AsyncClient
) -> list[dict[str, Any]]:
    """Score features using the model."""
    results = []
    for feature in features:
        try:
            response = await client.post(
                f"{BASE_URL}/anomaly/score",
                json=feature,
                timeout=5.0,
            )
            result = response.json()
            results.append(result)
        except Exception as e:
            print(f"Error scoring feature: {e}")
            results.append({"decision": "normal", "anomaly_score": 0.0})

    return results


async def evaluate_model() -> None:
    """Run evaluation of the anomaly detection model."""
    print("=" * 60)
    print("Anomaly Detector Evaluation")
    print("=" * 60)
    print()

    async with httpx.AsyncClient() as client:
        # Step 1: Generate and send benign features for training
        print("Step 1: Generating benign training data...")
        benign_train = generate_benign_features(5000)
        await send_features(benign_train, client)
        print(f"  Sent {len(benign_train)} benign features")
        print()

        # Step 2: Train model
        print("Step 2: Training model...")
        try:
            train_result = await train_model(client, sample_size=5000)
            print(f"  Training successful: {train_result}")
        except Exception as e:
            print(f"  Training failed: {e}")
            return
        print()

        # Step 3: Generate test data (benign + anomalous)
        print("Step 3: Generating test data...")
        benign_test = generate_benign_features(500)
        anomalous_test = generate_anomalous_features(200)
        print(f"  Benign test samples: {len(benign_test)}")
        print(f"  Anomalous test samples: {len(anomalous_test)}")
        print()

        # Step 4: Score test data
        print("Step 4: Scoring test data...")
        benign_scores = await score_features(benign_test, client)
        anomalous_scores = await score_features(anomalous_test, client)
        print("  Scoring complete")
        print()

        # Step 5: Calculate metrics
        print("Step 5: Calculating metrics...")
        y_true = [0] * len(benign_test) + [1] * len(anomalous_test)  # 0=normal, 1=anomaly
        y_pred = [
            (1 if score["decision"] == "anomaly" else 0)
            for score in benign_scores + anomalous_scores
        ]

        precision = precision_score(y_true, y_pred, zero_division=0)
        recall = recall_score(y_true, y_pred, zero_division=0)
        f1 = f1_score(y_true, y_pred, zero_division=0)
        cm = confusion_matrix(y_true, y_pred)

        print("=" * 60)
        print("Evaluation Results")
        print("=" * 60)
        print(f"Precision: {precision:.4f}")
        print(f"Recall:    {recall:.4f}")
        print(f"F1 Score:  {f1:.4f}")
        print()
        print("Confusion Matrix:")
        print("                Predicted")
        print("              Normal  Anomaly")
        print(f"Actual Normal   {cm[0][0]:4d}    {cm[0][1]:4d}")
        print(f"       Anomaly  {cm[1][0]:4d}    {cm[1][1]:4d}")
        print()

        # Step 6: Get top suspects
        print("Step 6: Top suspects...")
        try:
            suspects_response = await client.get(f"{BASE_URL}/anomaly/top_suspects?limit=10")
            suspects = suspects_response.json()
            print("  Top IPs:")
            for ip_info in suspects.get("top_ips", [])[:5]:
                print(f"    {ip_info['ip']}: score={ip_info['avg_score']:.4f}, count={ip_info['count']}")
            print("  Top Users:")
            for user_info in suspects.get("top_users", [])[:5]:
                print(f"    {user_info['user_id']}: score={user_info['avg_score']:.4f}, count={user_info['count']}")
        except Exception as e:
            print(f"  Error getting suspects: {e}")

        print()
        print("=" * 60)
        print("Evaluation Complete")
        print("=" * 60)


if __name__ == "__main__":
    asyncio.run(evaluate_model())


