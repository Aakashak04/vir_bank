"""Unit tests for Auth Guard agent login tracking and lockout functionality."""

import pytest
from pathlib import Path
from datetime import datetime, timezone
import tempfile

from app.core.agents.auth_guard_agent import AuthGuardAgent
from app.core.redis_client import RedisClient
from app.core.repository import SecurityAlertsRepository
from app.core.config import settings


@pytest.fixture
def temp_db(tmp_path):
    """Create a temporary database for testing."""
    db_path = tmp_path / "test_defender.db"
    return db_path


@pytest.fixture
async def redis_client():
    """Create a Redis client for testing."""
    # Use a test Redis instance or mock
    # For testing, we'll use a real Redis if available, or skip if not
    client = RedisClient(redis_url="redis://localhost:6379/1")  # Use DB 1 for testing
    try:
        await client.connect()
        # Clear test data
        await client.delete(*await client.keys("authguard:*"))
        yield client
        # Cleanup
        await client.delete(*await client.keys("authguard:*"))
        await client.disconnect()
    except Exception:
        pytest.skip("Redis not available for testing")


@pytest.fixture
async def auth_agent(redis_client, temp_db):
    """Create an Auth Guard agent instance for testing."""
    agent = AuthGuardAgent(redis_client=redis_client)
    # Override database path for testing
    import app.core.repository
    original_path = settings.database_path
    settings.database_path = temp_db
    await agent.start()
    yield agent
    await agent.stop()
    settings.database_path = original_path


@pytest.mark.asyncio
async def test_successful_login_resets_counter(auth_agent):
    """Test that successful login resets the failure counter."""
    username = "testuser"
    ip = "192.168.1.1"

    # Simulate a failed login first
    result1 = await auth_agent.process_login(username=username, ip=ip, success=False)
    assert result1["fail_count"] == 1

    # Successful login should reset counter
    result2 = await auth_agent.process_login(username=username, ip=ip, success=True)
    assert result2["action"] is None
    assert result2["fail_count"] == 0

    # Next failure should start from 1 again
    result3 = await auth_agent.process_login(username=username, ip=ip, success=False)
    assert result3["fail_count"] == 1


@pytest.mark.asyncio
async def test_failed_login_increments_counter(auth_agent):
    """Test that failed logins increment the counter."""
    username = "testuser2"
    ip = "192.168.1.2"

    for i in range(1, settings.login_max_fails):
        result = await auth_agent.process_login(username=username, ip=ip, success=False)
        assert result["fail_count"] == i
        assert result["action"] in (None, "monitor")


@pytest.mark.asyncio
async def test_threshold_breach_creates_lock(auth_agent, temp_db):
    """Test that 6 failed logins (exceeding threshold) creates a lock and alert."""
    username = "attacker"
    ip = "10.0.0.1"

    # Simulate 5 failed logins (below threshold)
    for i in range(1, settings.login_max_fails):
        result = await auth_agent.process_login(username=username, ip=ip, success=False)
        assert result["fail_count"] == i
        assert result["action"] in (None, "monitor")

    # 6th failed login should breach threshold
    result = await auth_agent.process_login(username=username, ip=ip, success=False)
    assert result["fail_count"] >= settings.login_max_fails
    assert result["action"] in ("lock", "challenge", "monitor")
    assert result["expires_at"] is not None

    # Verify lock exists
    locks = await auth_agent.get_locks()
    assert len(locks) > 0
    lock_found = any(
        lock.get("username") == username or lock.get("ip") == ip for lock in locks
    )
    assert lock_found, "Lock should be created for username or IP"

    # Verify alert was created
    alerts_repo = SecurityAlertsRepository(temp_db)
    alerts = alerts_repo.list_alerts(limit=10, agent="auth_guard_agent")
    assert len(alerts) > 0
    alert_found = any(
        alert.get("rule") == "login_threshold_breach" and alert.get("source_ip") == ip
        for alert in alerts
    )
    assert alert_found, "Security alert should be created for threshold breach"


@pytest.mark.asyncio
async def test_locked_account_prevents_login(auth_agent):
    """Test that locked accounts return lock action."""
    username = "locked_user"
    ip = "192.168.1.10"

    # Create a lock by exceeding threshold
    for _ in range(settings.login_max_fails + 1):
        await auth_agent.process_login(username=username, ip=ip, success=False)

    # Attempt login should return lock
    result = await auth_agent.process_login(username=username, ip=ip, success=False)
    assert result["action"] == "lock"
    assert result["expires_at"] is not None


@pytest.mark.asyncio
async def test_unlock_username(auth_agent):
    """Test unlocking a username."""
    username = "locked_user2"
    ip = "192.168.1.20"

    # Create a lock
    for _ in range(settings.login_max_fails + 1):
        await auth_agent.process_login(username=username, ip=ip, success=False)

    # Verify locked
    locks_before = await auth_agent.get_locks()
    assert any(lock.get("username") == username for lock in locks_before)

    # Unlock
    unlocked = await auth_agent.unlock(username=username)
    assert unlocked is True

    # Verify unlocked
    locks_after = await auth_agent.get_locks()
    assert not any(lock.get("username") == username for lock in locks_after)

    # Should be able to login again
    result = await auth_agent.process_login(username=username, ip=ip, success=False)
    assert result["action"] != "lock"  # Should not be locked anymore


@pytest.mark.asyncio
async def test_unlock_ip(auth_agent):
    """Test unlocking an IP address."""
    username = "user1"
    ip = "192.168.1.30"

    # Create a lock
    for _ in range(settings.login_max_fails + 1):
        await auth_agent.process_login(username=username, ip=ip, success=False)

    # Unlock IP
    unlocked = await auth_agent.unlock(ip=ip)
    assert unlocked is True

    # Verify unlocked
    locks_after = await auth_agent.get_locks()
    assert not any(lock.get("ip") == ip for lock in locks_after)


@pytest.mark.asyncio
async def test_get_locks(auth_agent):
    """Test getting all current locks."""
    # Create multiple locks
    for i in range(3):
        username = f"user_{i}"
        ip = f"192.168.1.{100 + i}"
        for _ in range(settings.login_max_fails + 1):
            await auth_agent.process_login(username=username, ip=ip, success=False)

    locks = await auth_agent.get_locks()
    assert len(locks) >= 3
    assert all("username" in lock or "ip" in lock for lock in locks)
    assert all("expires_at" in lock for lock in locks)


@pytest.mark.asyncio
async def test_risk_score_calculation(auth_agent):
    """Test risk score calculation."""
    username = "risky_user"
    ip = "10.0.0.50"

    # No failures - low risk
    risk = await auth_agent.get_risk_score(username=username, ip=ip)
    assert risk["fail_count"] == 0
    assert risk["risk_score"] == 0

    # Some failures - medium risk
    for _ in range(3):
        await auth_agent.process_login(username=username, ip=ip, success=False)

    risk = await auth_agent.get_risk_score(username=username, ip=ip)
    assert risk["fail_count"] >= 3
    assert 0 < risk["risk_score"] < 100

    # Threshold breach - high risk
    for _ in range(settings.login_max_fails):
        await auth_agent.process_login(username=username, ip=ip, success=False)

    risk = await auth_agent.get_risk_score(username=username, ip=ip)
    assert risk["fail_count"] >= settings.login_max_fails
    assert risk["risk_score"] == 100  # Max risk when locked


@pytest.mark.asyncio
async def test_risk_score_recent_ips(auth_agent):
    """Test that risk score includes recent IPs."""
    username = "multi_ip_user"
    ips = ["192.168.1.100", "192.168.1.101", "192.168.1.102"]

    # Login from multiple IPs
    for ip in ips:
        await auth_agent.process_login(username=username, ip=ip, success=True)

    risk = await auth_agent.get_risk_score(username=username)
    assert len(risk["recent_ips"]) >= len(ips)
    assert all(ip in risk["recent_ips"] for ip in ips)


@pytest.mark.asyncio
async def test_counter_ttl_expiration(auth_agent):
    """Test that counters expire after TTL window."""
    username = "ttl_user"
    ip = "192.168.1.200"

    # Create some failures
    for _ in range(3):
        await auth_agent.process_login(username=username, ip=ip, success=False)

    # Check counter exists
    fail_key = auth_agent._key_fail_count(username, ip)
    count = await auth_agent.redis_client.get(fail_key)
    assert count is not None

    # Note: In a real test, we'd wait for TTL, but that's slow
    # Instead, we verify the TTL is set correctly
    ttl = await auth_agent.redis_client.ttl(fail_key)
    assert ttl > 0  # TTL should be set
    assert ttl <= settings.login_fails_window  # Should not exceed window

