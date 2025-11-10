#!/usr/bin/env python3
"""
DDoS Spike Attack Simulator

⚠️  WARNING: FOR USE ONLY AGAINST AUTHORIZED LOCAL DEV INSTANCES ⚠️
This script is designed for security testing of your own development environment only.
DO NOT use this against any system without explicit authorization.
Unauthorized use may be illegal and unethical.

This simulator:
- Generates high-rate requests using asyncio
- Tests rate limiting via RateLimiter /probe/req endpoint
- Simulates traffic spikes
"""

import asyncio
import sys
from typing import Optional
import aiohttp
import json
from datetime import datetime
import random


# Configuration
BANK_BASE_URL = "http://localhost:8000"  # Bank app URL
DEFENDER_BASE_URL = "http://localhost:9000"  # Defender URL
RATELIMIT_PROBE_ENDPOINT = f"{DEFENDER_BASE_URL}/probe/req"

# Test endpoints
TEST_ENDPOINTS = [
    "/api/users",
    "/api/accounts",
    "/api/transactions",
    "/api/balance",
    "/api/transfer",
]


async def send_rate_limit_probe(
    session: aiohttp.ClientSession,
    ip: str,
    user_id: Optional[str],
    path: str,
    method: str = "GET",
) -> dict:
    """Send request event to Rate Limiter probe endpoint."""
    try:
        async with session.post(
            RATELIMIT_PROBE_ENDPOINT,
            json={
                "ip": ip,
                "user_id": user_id,
                "path": path,
                "method": method,
                "timestamp": datetime.utcnow().isoformat(),
            },
        ) as resp:
            result = await resp.json()
            return result
    except Exception as e:
        return {"error": str(e)}


async def attack_bank_endpoint(
    session: aiohttp.ClientSession,
    endpoint: str,
    ip: str,
) -> Optional[int]:
    """Send request to bank endpoint (if configured)."""
    try:
        async with session.get(
            f"{BANK_BASE_URL}{endpoint}",
            headers={"X-Forwarded-For": ip},
            timeout=aiohttp.ClientTimeout(total=2),
        ) as resp:
            return resp.status
    except (aiohttp.ClientError, asyncio.TimeoutError):
        return None


async def request_worker(
    session: aiohttp.ClientSession,
    worker_id: int,
    ip: str,
    user_id: Optional[str],
    endpoint: str,
    attack_bank: bool,
    duration: float,
    requests_per_second: float,
) -> dict:
    """Worker coroutine that sends requests at specified rate."""
    stats = {
        "worker_id": worker_id,
        "total_requests": 0,
        "allowed": 0,
        "throttled": 0,
        "blocked": 0,
        "errors": 0,
    }

    start_time = asyncio.get_event_loop().time()
    interval = 1.0 / requests_per_second

    while (asyncio.get_event_loop().time() - start_time) < duration:
        request_start = asyncio.get_event_loop().time()

        # Send to bank (if enabled)
        if attack_bank:
            await attack_bank_endpoint(session, endpoint, ip)

        # Send to Rate Limiter
        result = await send_rate_limit_probe(session, ip, user_id, endpoint, "GET")

        stats["total_requests"] += 1
        action = result.get("action", "unknown")
        
        if action == "allow":
            stats["allowed"] += 1
        elif action == "throttle":
            stats["throttled"] += 1
        elif action == "block":
            stats["blocked"] += 1
        else:
            stats["errors"] += 1

        # Rate limiting
        elapsed = asyncio.get_event_loop().time() - request_start
        sleep_time = max(0, interval - elapsed)
        if sleep_time > 0:
            await asyncio.sleep(sleep_time)

    return stats


async def simulate_ddos_spike(
    source_ip: str = "192.168.1.100",
    user_id: Optional[str] = None,
    num_workers: int = 10,
    requests_per_second: float = 50.0,
    duration: float = 10.0,
    endpoint: Optional[str] = None,
    attack_bank: bool = False,
) -> None:
    """Run DDoS spike simulation."""
    print("\n" + "=" * 70)
    print("🔴 DDOS SPIKE ATTACK SIMULATOR")
    print("=" * 70)
    print(f"Source IP: {source_ip}")
    print(f"User ID: {user_id or 'None (per-IP rate limit)'}")
    print(f"Workers: {num_workers}")
    print(f"Target RPS per worker: {requests_per_second}")
    print(f"Total target RPS: {num_workers * requests_per_second:.1f}")
    print(f"Duration: {duration} seconds")
    print(f"Endpoint: {endpoint or 'Random'}")
    print(f"Bank endpoint: {'Enabled' if attack_bank else 'Disabled (defender only)'}")
    print("=" * 70 + "\n")

    target_endpoint = endpoint or random.choice(TEST_ENDPOINTS)

    async with aiohttp.ClientSession() as session:
        # Start workers
        print(f"🚀 Starting {num_workers} workers...")
        tasks = [
            request_worker(
                session,
                i,
                source_ip,
                user_id,
                target_endpoint,
                attack_bank,
                duration,
                requests_per_second,
            )
            for i in range(num_workers)
        ]

        # Wait for all workers
        results = await asyncio.gather(*tasks)

        # Aggregate stats
        total_stats = {
            "total_requests": 0,
            "allowed": 0,
            "throttled": 0,
            "blocked": 0,
            "errors": 0,
        }

        for stats in results:
            for key in total_stats:
                total_stats[key] += stats[key]

        print("=" * 70)
        print("📊 SIMULATION RESULTS")
        print("=" * 70)
        print(f"Total requests: {total_stats['total_requests']}")
        print(f"  ✅ Allowed: {total_stats['allowed']} ({100 * total_stats['allowed'] / max(total_stats['total_requests'], 1):.1f}%)")
        print(f"  ⚠️  Throttled: {total_stats['throttled']} ({100 * total_stats['throttled'] / max(total_stats['total_requests'], 1):.1f}%)")
        print(f"  🛑 Blocked: {total_stats['blocked']} ({100 * total_stats['blocked'] / max(total_stats['total_requests'], 1):.1f}%)")
        print(f"  ❌ Errors: {total_stats['errors']} ({100 * total_stats['errors'] / max(total_stats['total_requests'], 1):.1f}%)")
        
        actual_rps = total_stats['total_requests'] / duration
        print(f"\nActual RPS: {actual_rps:.1f}")
        print(f"Target RPS: {num_workers * requests_per_second:.1f}")
        print("=" * 70)
        print("✅ DDoS spike simulation complete")
        print("=" * 70 + "\n")


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="DDoS Spike Attack Simulator")
    parser.add_argument("--source-ip", default="192.168.1.100", help="Source IP address")
    parser.add_argument("--user-id", default=None, help="User ID (for per-account rate limit)")
    parser.add_argument("--workers", type=int, default=10, help="Number of concurrent workers")
    parser.add_argument("--rps", type=float, default=50.0, help="Requests per second per worker")
    parser.add_argument("--duration", type=float, default=10.0, help="Duration in seconds")
    parser.add_argument("--endpoint", default=None, help="Target endpoint")
    parser.add_argument("--attack-bank", action="store_true", help="Also attack bank endpoint")
    parser.add_argument("--bank-url", default=BANK_BASE_URL, help="Bank base URL")

    args = parser.parse_args()
    BANK_BASE_URL = args.bank_url

    asyncio.run(
        simulate_ddos_spike(
            args.source_ip,
            args.user_id,
            args.workers,
            args.rps,
            args.duration,
            args.endpoint,
            args.attack_bank,
        )
    )

