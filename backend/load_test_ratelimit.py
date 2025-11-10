#!/usr/bin/env python3
"""
Load test script for Rate Limiter agent.

Simulates 500 requests/second from a single IP to demonstrate throttling.
"""

import asyncio
import time
from datetime import datetime
from typing import Dict, List

import httpx


async def send_request(
    client: httpx.AsyncClient,
    url: str,
    ip: str,
    user_id: str | None = None,
    path: str = "/api/test",
    method: str = "GET",
) -> Dict:
    """Send a single rate limit probe request."""
    payload = {
        "ip": ip,
        "path": path,
        "method": method,
    }
    if user_id:
        payload["user_id"] = user_id

    try:
        response = await client.post(url, json=payload, timeout=5.0)
        return {
            "status_code": response.status_code,
            "data": response.json() if response.status_code == 200 else None,
            "error": None,
        }
    except Exception as e:
        return {
            "status_code": 0,
            "data": None,
            "error": str(e),
        }


async def run_load_test(
    base_url: str = "http://localhost:9000",
    target_rps: int = 500,
    duration_seconds: int = 10,
    test_ip: str = "192.168.1.100",
    user_id: str | None = None,
) -> None:
    """
    Run load test against rate limiter.

    Args:
        base_url: Base URL of the defender backend
        target_rps: Target requests per second
        duration_seconds: Test duration in seconds
        test_ip: IP address to use for testing
        user_id: Optional user ID for per-account limits
    """
    url = f"{base_url}/probe/req"
    results: List[Dict] = []
    start_time = time.time()
    end_time = start_time + duration_seconds

    print(f"Starting load test:")
    print(f"  Target: {target_rps} requests/second")
    print(f"  Duration: {duration_seconds} seconds")
    print(f"  IP: {test_ip}")
    if user_id:
        print(f"  User ID: {user_id}")
    print()

    async with httpx.AsyncClient() as client:
        request_count = 0
        allowed_count = 0
        throttled_count = 0
        blocked_count = 0
        error_count = 0

        # Calculate delay between requests to achieve target RPS
        delay = 1.0 / target_rps if target_rps > 0 else 0

        # Create tasks for concurrent requests
        tasks = []
        last_request_time = time.time()

        while time.time() < end_time:
            current_time = time.time()
            elapsed = current_time - last_request_time

            # Send requests to maintain target RPS
            if elapsed >= delay:
                task = asyncio.create_task(
                    send_request(client, url, test_ip, user_id)
                )
                tasks.append(task)
                request_count += 1
                last_request_time = current_time

            # Process completed tasks
            if len(tasks) >= 100 or (time.time() >= end_time and tasks):
                done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
                tasks = list(pending)

                for task in done:
                    result = await task
                    results.append(result)

                    if result["error"]:
                        error_count += 1
                    elif result["status_code"] == 200 and result["data"]:
                        action = result["data"].get("action", "unknown")
                        if action == "allow":
                            allowed_count += 1
                        elif action == "throttle":
                            throttled_count += 1
                        elif action == "block":
                            blocked_count += 1

            # Small sleep to prevent busy waiting
            await asyncio.sleep(0.001)

        # Wait for remaining tasks
        if tasks:
            remaining_results = await asyncio.gather(*tasks, return_exceptions=True)
            for result in remaining_results:
                if isinstance(result, dict):
                    results.append(result)
                    if result.get("error"):
                        error_count += 1
                    elif result.get("status_code") == 200 and result.get("data"):
                        action = result["data"].get("action", "unknown")
                        if action == "allow":
                            allowed_count += 1
                        elif action == "throttle":
                            throttled_count += 1
                        elif action == "block":
                            blocked_count += 1

    total_time = time.time() - start_time
    actual_rps = request_count / total_time if total_time > 0 else 0

    # Print results
    print("=" * 60)
    print("Load Test Results")
    print("=" * 60)
    print(f"Total requests sent: {request_count}")
    print(f"Test duration: {total_time:.2f} seconds")
    print(f"Actual RPS: {actual_rps:.2f}")
    print()
    print("Response breakdown:")
    print(f"  Allowed: {allowed_count} ({allowed_count/request_count*100:.1f}%)")
    print(f"  Throttled: {throttled_count} ({throttled_count/request_count*100:.1f}%)")
    print(f"  Blocked: {blocked_count} ({blocked_count/request_count*100:.1f}%)")
    print(f"  Errors: {error_count} ({error_count/request_count*100:.1f}%)")
    print()

    # Show sample responses
    print("Sample responses:")
    sample_count = 0
    for result in results:
        if result.get("status_code") == 200 and result.get("data"):
            data = result["data"]
            print(f"  Action: {data.get('action')}, "
                  f"Tokens remaining: {data.get('token_remaining')}, "
                  f"Rule: {data.get('rule')}, "
                  f"Scope: {data.get('scope')}")
            sample_count += 1
            if sample_count >= 5:
                break

    # Check if throttling occurred
    if throttled_count > 0 or blocked_count > 0:
        print()
        print("✓ Throttling/blocking detected - rate limiter is working!")
    else:
        print()
        print("⚠ No throttling detected - rate limits may be too high or not configured")


if __name__ == "__main__":
    import sys

    # Parse command line arguments
    target_rps = 500
    duration = 10
    test_ip = "192.168.1.100"
    user_id = None

    if len(sys.argv) > 1:
        target_rps = int(sys.argv[1])
    if len(sys.argv) > 2:
        duration = int(sys.argv[2])
    if len(sys.argv) > 3:
        test_ip = sys.argv[3]
    if len(sys.argv) > 4:
        user_id = sys.argv[4]

    print(f"Rate Limiter Load Test")
    print(f"Usage: python load_test_ratelimit.py [rps] [duration] [ip] [user_id]")
    print()

    asyncio.run(
        run_load_test(
            target_rps=target_rps,
            duration_seconds=duration,
            test_ip=test_ip,
            user_id=user_id,
        )
    )

