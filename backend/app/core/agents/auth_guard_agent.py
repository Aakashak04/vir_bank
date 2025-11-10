from __future__ import annotations

import uuid
from datetime import datetime, timezone, timedelta
from typing import Any

from app.core.agents.base import Agent
from app.core.config import settings
from app.core.redis_client import RedisClient


class AuthGuardAgent(Agent):
    """Agent that monitors authentication flows and enforces lockout policies."""

    def __init__(self, redis_client: RedisClient | None = None) -> None:
        super().__init__(
            name="auth_guard_agent",
            config={
                "description": "Monitors authentication flows for suspicious activity.",
                "capabilities": ["credential-monitoring", "session-auditing"],
                "login_fails_window": settings.login_fails_window,
                "login_max_fails": settings.login_max_fails,
            },
        )
        self.redis_client = redis_client or RedisClient()
        self._lock_ttl = settings.login_fails_window * 2  # Lock expires after 2x window

    async def start(self) -> Any:
        """Start the Auth Guard agent and connect to Redis."""
        from app.core.agents.base import AgentState

        await self.redis_client.connect()
        self.state = AgentState.RUNNING
        self.last_heartbeat = datetime.now(timezone.utc)
        return self.state

    async def stop(self) -> Any:
        """Stop the agent and disconnect from Redis."""
        await self.redis_client.disconnect()
        return await super().stop()

    def _key_fail_count(self, username: str, ip: str) -> str:
        """Generate Redis key for failed login counter."""
        return f"authguard:fail:{username}:{ip}"

    def _key_lock_username(self, username: str) -> str:
        """Generate Redis key for username lock."""
        return f"authguard:lock:username:{username}"

    def _key_lock_ip(self, ip: str) -> str:
        """Generate Redis key for IP lock."""
        return f"authguard:lock:ip:{ip}"

    def _key_user_ips(self, username: str) -> str:
        """Generate Redis key for tracking IPs per username."""
        return f"authguard:ips:{username}"

    async def process_login(
        self,
        username: str,
        ip: str,
        timestamp: str | None = None,
        success: bool = True,
    ) -> dict[str, Any]:
        """
        Process a login event and return action if threshold breached.

        Returns:
            {
                "action": "lock" | "challenge" | "monitor" | None,
                "expires_at": ISO timestamp or None,
                "fail_count": int
            }
        """
        if timestamp is None:
            timestamp = datetime.now(timezone.utc).isoformat()

        # Check if already locked
        username_locked = await self.redis_client.exists(self._key_lock_username(username))
        ip_locked = await self.redis_client.exists(self._key_lock_ip(ip))

        if username_locked or ip_locked:
            # Already locked, return lock info
            lock_key = self._key_lock_username(username) if username_locked else self._key_lock_ip(ip)
            lock_data = await self.redis_client.get_json(lock_key)
            if lock_data:
                expires_at = lock_data.get("expires_at")
                return {
                    "action": "lock",
                    "expires_at": expires_at,
                    "fail_count": lock_data.get("fail_count", 0),
                }

        if success:
            # Successful login - reset counters
            fail_key = self._key_fail_count(username, ip)
            await self.redis_client.delete(fail_key)
            # Track successful IP for this user
            await self._track_user_ip(username, ip)
            return {"action": None, "expires_at": None, "fail_count": 0}

        # Failed login - increment counter
        fail_key = self._key_fail_count(username, ip)
        fail_count = await self.redis_client.incr(fail_key)
        if fail_count == 1:
            # Set TTL on first failure
            await self.redis_client.expire(fail_key, settings.login_fails_window)

        # Check threshold
        if fail_count >= settings.login_max_fails:
            # Threshold breached - create lock
            expires_at = (datetime.now(timezone.utc) + timedelta(seconds=self._lock_ttl)).isoformat()
            lock_data = {
                "username": username,
                "ip": ip,
                "fail_count": fail_count,
                "expires_at": expires_at,
                "created_at": timestamp,
            }

            # Lock both username and IP
            await self.redis_client.set_json(
                self._key_lock_username(username), lock_data, ex=self._lock_ttl
            )
            await self.redis_client.set_json(
                self._key_lock_ip(ip), lock_data, ex=self._lock_ttl
            )

            # Create security alert
            from app.core.repository import SecurityAlertsRepository

            alerts_repo = SecurityAlertsRepository(settings.database_path)
            alert_id = str(uuid.uuid4())
            alerts_repo.create_alert(
                alert_id=alert_id,
                agent="auth_guard_agent",
                rule="login_threshold_breach",
                severity="high",
                source_ip=ip,
                path="/login",
                snippet=f"Failed login count: {fail_count}",
                timestamp=timestamp,
            )

            # Determine action based on severity
            if fail_count >= settings.login_max_fails * 2:
                action = "lock"
            elif fail_count >= settings.login_max_fails * 1.5:
                action = "challenge"
            else:
                action = "monitor"

            return {
                "action": action,
                "expires_at": expires_at,
                "fail_count": fail_count,
            }

        # Below threshold - monitor
        return {
            "action": "monitor" if fail_count >= settings.login_max_fails * 0.7 else None,
            "expires_at": None,
            "fail_count": fail_count,
        }

    async def _track_user_ip(self, username: str, ip: str) -> None:
        """Track IP addresses used by a username."""
        ip_key = self._key_user_ips(username)
        ip_data = await self.redis_client.get_json(ip_key) or {"ips": []}
        if ip not in ip_data["ips"]:
            ip_data["ips"].append(ip)
            # Keep only last 10 IPs
            ip_data["ips"] = ip_data["ips"][-10:]
        await self.redis_client.set_json(ip_key, ip_data, ex=settings.login_fails_window * 24)

    async def get_locks(self) -> list[dict[str, Any]]:
        """Get all current locks."""
        locks: list[dict[str, Any]] = []
        username_keys = await self.redis_client.keys("authguard:lock:username:*")
        for key in username_keys:
            lock_data = await self.redis_client.get_json(key)
            if lock_data:
                lock_data["lock_type"] = "username"
                lock_data["lock_key"] = key
                locks.append(lock_data)

        ip_keys = await self.redis_client.keys("authguard:lock:ip:*")
        for key in ip_keys:
            lock_data = await self.redis_client.get_json(key)
            if lock_data:
                lock_data["lock_type"] = "ip"
                lock_data["lock_key"] = key
                # Avoid duplicates (same lock might be in both username and IP)
                if not any(l.get("ip") == lock_data.get("ip") and l.get("username") == lock_data.get("username") for l in locks):
                    locks.append(lock_data)

        return locks

    async def unlock(self, username: str | None = None, ip: str | None = None) -> bool:
        """Unlock a username or IP address."""
        unlocked = False
        if username:
            key = self._key_lock_username(username)
            if await self.redis_client.exists(key):
                await self.redis_client.delete(key)
                unlocked = True
            # Also reset fail counters for this username
            fail_keys = await self.redis_client.keys(f"authguard:fail:{username}:*")
            if fail_keys:
                await self.redis_client.delete(*fail_keys)

        if ip:
            key = self._key_lock_ip(ip)
            if await self.redis_client.exists(key):
                await self.redis_client.delete(key)
                unlocked = True
            # Also reset fail counters for this IP
            fail_keys = await self.redis_client.keys(f"authguard:fail:*:{ip}")
            if fail_keys:
                await self.redis_client.delete(*fail_keys)

        return unlocked

    async def get_risk_score(self, username: str | None = None, ip: str | None = None) -> dict[str, Any]:
        """Calculate risk score for a username and/or IP."""
        fail_count = 0
        recent_ips: list[str] = []

        if username:
            # Get fail counts for this username
            fail_keys = await self.redis_client.keys(f"authguard:fail:{username}:*")
            for key in fail_keys:
                count_str = await self.redis_client.get(key)
                if count_str:
                    fail_count = max(fail_count, int(count_str))

            # Get recent IPs
            ip_data = await self.redis_client.get_json(self._key_user_ips(username))
            if ip_data:
                recent_ips = ip_data.get("ips", [])

            # Check if locked
            if await self.redis_client.exists(self._key_lock_username(username)):
                fail_count = settings.login_max_fails  # Max risk if locked

        if ip:
            # Get fail counts for this IP
            fail_keys = await self.redis_client.keys(f"authguard:fail:*:{ip}")
            for key in fail_keys:
                count_str = await self.redis_client.get(key)
                if count_str:
                    fail_count = max(fail_count, int(count_str))

            # Check if locked
            if await self.redis_client.exists(self._key_lock_ip(ip)):
                fail_count = settings.login_max_fails  # Max risk if locked

        # Calculate risk score (0-100)
        if fail_count >= settings.login_max_fails:
            risk_score = 100
        elif fail_count >= settings.login_max_fails * 0.7:
            risk_score = 70
        elif fail_count >= settings.login_max_fails * 0.5:
            risk_score = 50
        elif fail_count > 0:
            risk_score = min(30, fail_count * 10)
        else:
            risk_score = 0

        # Adjust for multiple IPs (potential account sharing or compromise)
        if len(recent_ips) > 5:
            risk_score = min(100, risk_score + 20)

        return {
            "fail_count": fail_count,
            "recent_ips": recent_ips,
            "risk_score": risk_score,
        }

    async def config(self) -> dict[str, Any]:
        """Get agent configuration."""
        config = await super().config()
        config["lock_ttl"] = self._lock_ttl
        return config

    async def metrics(self) -> dict[str, Any]:
        """Get Auth Guard agent metrics."""
        locks = await self.get_locks()
        return {
            "active_locks": len(locks),
            "login_fails_window": settings.login_fails_window,
            "login_max_fails": settings.login_max_fails,
        }
