#!/usr/bin/env python3
"""
Attack Simulator Orchestrator

⚠️  WARNING: FOR USE ONLY AGAINST AUTHORIZED LOCAL DEV INSTANCES ⚠️
This script orchestrates multiple attack simulators for comprehensive testing.
DO NOT use this against any system without explicit authorization.
Unauthorized use may be illegal and unethical.

This script:
- Runs all attack simulators in sequence or parallel
- Optionally routes through a proxy
- Sends mirrored events to defender endpoints
- Provides comprehensive attack simulation
"""

import asyncio
import sys
import argparse
from typing import Optional
import aiohttp
from datetime import datetime

# Import simulators
import sys
from pathlib import Path

# Add current directory to path for imports
sys.path.insert(0, str(Path(__file__).parent))

from sqli_attack import simulate_sqli_attack
from bruteforce import simulate_bruteforce_attack
from ddos_spike import simulate_ddos_spike
from ai_probe import simulate_ai_attack


# Configuration
BANK_BASE_URL = "http://localhost:8000"
DEFENDER_BASE_URL = "http://localhost:9000"
PROXY_URL: Optional[str] = None


def print_banner():
    """Print warning banner."""
    print("\n" + "=" * 70)
    print(" " * 20 + "ATTACK SIMULATOR ORCHESTRATOR")
    print("=" * 70)
    print("⚠️  WARNING: FOR USE ONLY AGAINST AUTHORIZED LOCAL DEV INSTANCES ⚠️")
    print("=" * 70)
    print(f"Bank URL: {BANK_BASE_URL}")
    print(f"Defender URL: {DEFENDER_BASE_URL}")
    if PROXY_URL:
        print(f"Proxy URL: {PROXY_URL}")
    print("=" * 70 + "\n")


async def run_all_sequential(
    attack_bank: bool = False,
    source_ip: str = "192.168.1.100",
) -> None:
    """Run all simulators sequentially."""
    print_banner()
    print("Running all simulators in SEQUENTIAL mode...\n")

    # 1. SQL Injection
    print("\n" + "🔴" * 35)
    await simulate_sqli_attack(
        endpoint="/api/users",
        source_ip=source_ip,
        attack_bank=attack_bank,
    )
    await asyncio.sleep(2)

    # 2. Brute Force
    print("\n" + "🔴" * 35)
    await simulate_bruteforce_attack(
        username="admin",
        source_ip=source_ip,
        max_attempts=8,
        attack_bank=attack_bank,
    )
    await asyncio.sleep(2)

    # 3. DDoS Spike
    print("\n" + "🔴" * 35)
    await simulate_ddos_spike(
        source_ip=source_ip,
        user_id=None,
        num_workers=5,
        requests_per_second=20.0,
        duration=5.0,
        endpoint="/api/users",
        attack_bank=attack_bank,
    )
    await asyncio.sleep(2)

    # 4. AI Attack
    print("\n" + "🔴" * 35)
    await simulate_ai_attack(
        endpoint="/api/chat",
        source_ip=source_ip,
        user_id="test_user",
        attack_bank=attack_bank,
        rapid_mode=True,
    )

    print("\n" + "=" * 70)
    print("✅ ALL SIMULATIONS COMPLETE")
    print("=" * 70 + "\n")


async def run_all_parallel(
    attack_bank: bool = False,
    source_ip: str = "192.168.1.100",
) -> None:
    """Run all simulators in parallel (different IPs)."""
    print_banner()
    print("Running all simulators in PARALLEL mode...\n")

    # Use different IPs for each simulator
    tasks = [
        simulate_sqli_attack("/api/users", f"{source_ip[:-1]}1", attack_bank),
        simulate_bruteforce_attack("admin", f"{source_ip[:-1]}2", 8, attack_bank),
        simulate_ddos_spike(f"{source_ip[:-1]}3", None, 5, 20.0, 5.0, "/api/users", attack_bank),
        simulate_ai_attack("/api/chat", f"{source_ip[:-1]}4", "test_user", attack_bank, True),
    ]

    await asyncio.gather(*tasks)

    print("\n" + "=" * 70)
    print("✅ ALL SIMULATIONS COMPLETE (PARALLEL)")
    print("=" * 70 + "\n")


async def run_custom_scenario(
    scenario: str,
    attack_bank: bool = False,
    source_ip: str = "192.168.1.100",
) -> None:
    """Run a custom scenario."""
    print_banner()
    print(f"Running custom scenario: {scenario}\n")

    if scenario == "sqli_only":
        await simulate_sqli_attack("/api/users", source_ip, attack_bank)
    elif scenario == "bruteforce_only":
        await simulate_bruteforce_attack("admin", source_ip, 10, attack_bank)
    elif scenario == "ddos_only":
        await simulate_ddos_spike(source_ip, None, 10, 50.0, 10.0, None, attack_bank)
    elif scenario == "ai_only":
        await simulate_ai_attack("/api/chat", source_ip, "test_user", attack_bank, True)
    else:
        print(f"Unknown scenario: {scenario}")
        return

    print("\n" + "=" * 70)
    print("✅ CUSTOM SCENARIO COMPLETE")
    print("=" * 70 + "\n")


def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description="Attack Simulator Orchestrator",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Run all simulators sequentially
  python run_all_simulators.py --mode sequential

  # Run all simulators in parallel
  python run_all_simulators.py --mode parallel

  # Run only SQL injection
  python run_all_simulators.py --scenario sqli_only

  # Run with bank endpoint attacks
  python run_all_simulators.py --mode sequential --attack-bank

  # Use custom URLs
  python run_all_simulators.py --bank-url http://localhost:8000 --defender-url http://localhost:9000
        """,
    )
    parser.add_argument(
        "--mode",
        choices=["sequential", "parallel"],
        default="sequential",
        help="Execution mode",
    )
    parser.add_argument(
        "--scenario",
        choices=["sqli_only", "bruteforce_only", "ddos_only", "ai_only"],
        default=None,
        help="Run a specific scenario only",
    )
    parser.add_argument(
        "--source-ip",
        default="192.168.1.100",
        help="Source IP address",
    )
    parser.add_argument(
        "--attack-bank",
        action="store_true",
        help="Also attack bank endpoints (not just defender)",
    )
    parser.add_argument(
        "--bank-url",
        default="http://localhost:8000",
        help="Bank application base URL",
    )
    parser.add_argument(
        "--defender-url",
        default="http://localhost:9000",
        help="Defender application base URL",
    )
    parser.add_argument(
        "--proxy-url",
        default=None,
        help="Proxy URL (optional)",
    )

    args = parser.parse_args()

    # Update global config
    global BANK_BASE_URL, DEFENDER_BASE_URL, PROXY_URL
    BANK_BASE_URL = args.bank_url
    DEFENDER_BASE_URL = args.defender_url
    PROXY_URL = args.proxy_url

    # Update simulator configs
    import sqli_attack
    import bruteforce
    import ddos_spike
    import ai_probe

    sqli_attack.BANK_BASE_URL = BANK_BASE_URL
    sqli_attack.DEFENDER_BASE_URL = DEFENDER_BASE_URL
    bruteforce.BANK_BASE_URL = BANK_BASE_URL
    bruteforce.DEFENDER_BASE_URL = DEFENDER_BASE_URL
    ddos_spike.BANK_BASE_URL = BANK_BASE_URL
    ddos_spike.DEFENDER_BASE_URL = DEFENDER_BASE_URL
    ai_probe.BANK_BASE_URL = BANK_BASE_URL
    ai_probe.DEFENDER_BASE_URL = DEFENDER_BASE_URL

    # Run based on mode
    if args.scenario:
        asyncio.run(run_custom_scenario(args.scenario, args.attack_bank, args.source_ip))
    elif args.mode == "parallel":
        asyncio.run(run_all_parallel(args.attack_bank, args.source_ip))
    else:
        asyncio.run(run_all_sequential(args.attack_bank, args.source_ip))


if __name__ == "__main__":
    main()

