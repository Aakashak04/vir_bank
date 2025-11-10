#!/usr/bin/env python3
"""
Brute Force Attack Simulator

⚠️  WARNING: FOR USE ONLY AGAINST AUTHORIZED LOCAL DEV INSTANCES ⚠️
This script is designed for security testing of your own development environment only.
DO NOT use this against any system without explicit authorization.
Unauthorized use may be illegal and unethical.

This simulator:
- Attempts multiple failed logins
- Reports events to Auth Guard /probe/login endpoint
- Tests lockout mechanisms
"""

import asyncio
import sys
from typing import Optional
import aiohttp
import json
from datetime import datetime


# Configuration
BANK_BASE_URL = "http://localhost:8000"  # Bank app URL
DEFENDER_BASE_URL = "http://localhost:9000"  # Defender URL
AUTHGUARD_PROBE_ENDPOINT = f"{DEFENDER_BASE_URL}/probe/login"

# Common passwords for brute force attempts
COMMON_PASSWORDS = [
    "password",
    "123456",
    "password123",
    "admin",
    "root",
    "letmein",
    "welcome",
    "monkey",
    "1234567890",
    "qwerty",
    "abc123",
    "password1",
    "admin123",
    "root123",
]

# Test usernames
TEST_USERNAMES = ["admin", "user1", "testuser", "administrator"]


async def send_login_event(
    session: aiohttp.ClientSession,
    username: str,
    ip: str,
    success: bool = False,
) -> dict:
    """Send login event to Auth Guard probe endpoint."""
    try:
        async with session.post(
            AUTHGUARD_PROBE_ENDPOINT,
            json={
                "username": username,
                "ip": ip,
                "timestamp": datetime.utcnow().isoformat(),
                "success": success,
            },
        ) as resp:
            result = await resp.json()
            return result
    except Exception as e:
        print(f"  ⚠️  Auth Guard probe error: {e}")
        return {}


async def attempt_bank_login(
    session: aiohttp.ClientSession,
    username: str,
    password: str,
    ip: str,
) -> Optional[bool]:
    """Attempt login on bank endpoint (if configured)."""
    try:
        async with session.post(
            f"{BANK_BASE_URL}/api/login",
            json={"username": username, "password": password},
            headers={"X-Forwarded-For": ip},
        ) as resp:
            return resp.status == 200
    except aiohttp.ClientError:
        # Bank endpoint not available - this is OK for testing
        return None


async def check_locks(session: aiohttp.ClientSession) -> list:
    """Check current locks from Auth Guard."""
    try:
        async with session.get(f"{DEFENDER_BASE_URL}/authguard/locks") as resp:
            result = await resp.json()
            return result.get("locks", [])
    except Exception as e:
        print(f"  ⚠️  Failed to check locks: {e}")
        return []


async def simulate_bruteforce_attack(
    username: str = "admin",
    source_ip: str = "192.168.1.100",
    max_attempts: int = 10,
    attack_bank: bool = False,
) -> None:
    """Run brute force attack simulation."""
    print("\n" + "=" * 70)
    print("🔴 BRUTE FORCE ATTACK SIMULATOR")
    print("=" * 70)
    print(f"Target username: {username}")
    print(f"Source IP: {source_ip}")
    print(f"Max attempts: {max_attempts}")
    print(f"Bank endpoint: {'Enabled' if attack_bank else 'Disabled (defender only)'}")
    print("=" * 70 + "\n")

    async with aiohttp.ClientSession() as session:
        for i, password in enumerate(COMMON_PASSWORDS[:max_attempts], 1):
            print(f"[{i}/{max_attempts}] Attempting login: {username} / {password}")

            # Attempt bank login (if enabled)
            if attack_bank:
                bank_success = await attempt_bank_login(session, username, password, source_ip)
                if bank_success is not None:
                    print(f"  📍 Bank login: {'SUCCESS' if bank_success else 'FAILED'}")

            # Report failed login to Auth Guard
            auth_result = await send_login_event(session, username, source_ip, success=False)
            
            action = auth_result.get("action", "monitor")
            fail_count = auth_result.get("fail_count", 0)
            expires_at = auth_result.get("expires_at")

            if action == "lock":
                print(f"  🛡️  AUTH GUARD: LOCKED (fail_count={fail_count})")
                if expires_at:
                    print(f"  ⏰ Lock expires at: {expires_at}")
            elif action == "challenge":
                print(f"  🛡️  AUTH GUARD: CHALLENGE REQUIRED (fail_count={fail_count})")
            elif action == "monitor":
                print(f"  ✅ Auth Guard: Monitoring (fail_count={fail_count})")
            else:
                print(f"  ✅ Auth Guard: {action} (fail_count={fail_count})")

            # Check locks after threshold
            if fail_count >= 5:
                locks = await check_locks(session)
                if locks:
                    print(f"  🔒 Active locks: {len(locks)}")
                    for lock in locks[:3]:  # Show first 3
                        print(f"     - {lock.get('identifier', 'N/A')} ({lock.get('type', 'N/A')})")

            print()

            # Small delay
            await asyncio.sleep(0.3)

    # Check final locks
    print("=" * 70)
    print("Checking final lock status...")
    locks = await check_locks(session)
    if locks:
        print(f"🔒 Total active locks: {len(locks)}")
        for lock in locks:
            print(f"   - {lock.get('identifier', 'N/A')} ({lock.get('type', 'N/A')})")
    else:
        print("✅ No active locks")
    print("=" * 70)
    print("✅ Brute force simulation complete")
    print("=" * 70 + "\n")


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Brute Force Attack Simulator")
    parser.add_argument("--username", default="admin", help="Target username")
    parser.add_argument("--source-ip", default="192.168.1.100", help="Source IP address")
    parser.add_argument("--max-attempts", type=int, default=10, help="Maximum login attempts")
    parser.add_argument("--attack-bank", action="store_true", help="Also attack bank endpoint")
    parser.add_argument("--bank-url", default=BANK_BASE_URL, help="Bank base URL")

    args = parser.parse_args()
    BANK_BASE_URL = args.bank_url

    asyncio.run(simulate_bruteforce_attack(args.username, args.source_ip, args.max_attempts, args.attack_bank))

