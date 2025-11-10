from __future__ import annotations

import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.core.agents.base import Agent
from app.core.config import settings
from app.core.redis_client import RedisClient
from app.core.ratelimit import RateLimitRulesEngine, TokenBucket


class RateLimiterAgent(Agent):
    """Agent that enforces rate limits using token bucket algorithm."""

    def __init__(self, rules_file: Path | None = None, redis_client: RedisClient | None = None) -> None:
        super().__init__(
            name="ratelimit_agent",
            config={
                "description": "Enforces rate limits using token bucket algorithm.",
                "capabilities": ["rate-limiting", "throttling"],
            },
        )
        self.rules_file = rules_file or Path(settings.data_dir) / "ratelimit_rules.yaml"
        self.redis_client = redis_client or RedisClient()
        self.rules_engine: RateLimitRulesEngine | None = None

    async def start(self) -> Any:
        """Start the Rate Limiter agent and load rules."""
        from app.core.agents.base import AgentState

        await self.redis_client.connect()

        # Load rules engine
        try:
            self.rules_engine = RateLimitRulesEngine(self.rules_file)
        except FileNotFoundError:
            # Create default rules file if it doesn't exist
            self._create_default_rules()
            self.rules_engine = RateLimitRulesEngine(self.rules_file)

        self.state = AgentState.RUNNING
        self.last_heartbeat = datetime.now(timezone.utc)
        return self.state

    async def stop(self) -> Any:
        """Stop the agent and disconnect from Redis."""
        await self.redis_client.disconnect()
        return await super().stop()

    def _create_default_rules(self) -> None:
        """Create a default rate limit rules file if it doesn't exist."""
        default_rules = {
            "rules": [
                {
                    "name": "global_rate_limit",
                    "scope": "global",
                    "capacity": 10000,
                    "refill_rate": 100.0,  # 100 requests per second globally
                    "action_on_breach": "throttle",
                    "description": "Global rate limit",
                },
                {
                    "name": "per_ip_limit",
                    "scope": "per_ip",
                    "capacity": 100,
                    "refill_rate": 10.0,  # 10 requests per second per IP
                    "action_on_breach": "throttle",
                    "description": "Per-IP rate limit",
                },
                {
                    "name": "per_account_limit",
                    "scope": "per_account",
                    "capacity": 500,
                    "refill_rate": 50.0,  # 50 requests per second per account
                    "action_on_breach": "throttle",
                    "description": "Per-account rate limit",
                },
                {
                    "name": "per_endpoint_limit",
                    "scope": "per_endpoint",
                    "capacity": 200,
                    "refill_rate": 20.0,  # 20 requests per second per endpoint
                    "action_on_breach": "throttle",
                    "description": "Per-endpoint rate limit",
                },
            ]
        }
        self.rules_file.parent.mkdir(parents=True, exist_ok=True)
        import yaml

        with open(self.rules_file, "w", encoding="utf-8") as f:
            yaml.safe_dump(default_rules, f)

    async def check_rate_limit(
        self,
        ip: str,
        user_id: str | None = None,
        path: str | None = None,
        method: str | None = None,
    ) -> dict[str, Any]:
        """
        Check rate limits for a request.

        Returns:
            {
                "action": "allow" | "throttle" | "block",
                "token_remaining": int,
                "rule": str | None,
                "scope": str | None
            }
        """
        if not self.rules_engine:
            return {"action": "allow", "token_remaining": 0, "rule": None, "scope": None}

        # Check rules in order: global, per_ip, per_account, per_endpoint
        scopes_to_check = ["global", "per_ip", "per_account", "per_endpoint"]
        best_result: dict[str, Any] | None = None
        min_tokens = float("inf")
        
        for scope in scopes_to_check:
            rules = self.rules_engine.get_rules_for_scope(scope)
            
            for rule in rules:
                try:
                    bucket_key = rule.get_key(ip=ip, user_id=user_id, path=path)
                    bucket = TokenBucket(
                        redis_client=self.redis_client,
                        key=bucket_key,
                        capacity=rule.capacity,
                        refill_rate=rule.refill_rate,
                    )
                    
                    allowed, tokens_remaining = await bucket.consume(1)
                    
                    if not allowed:
                        # Rate limit breached - return immediately
                        action = rule.action_on_breach
                        
                        # Create security alert
                        await self._create_alert(
                            action=action,
                            rule_name=rule.name,
                            scope=rule.scope,
                            ip=ip,
                            user_id=user_id,
                            path=path,
                            tokens_remaining=tokens_remaining,
                        )
                        
                        return {
                            "action": action,
                            "token_remaining": tokens_remaining,
                            "rule": rule.name,
                            "scope": rule.scope,
                        }
                    else:
                        # Track the most restrictive result (lowest token count)
                        if tokens_remaining < min_tokens:
                            min_tokens = tokens_remaining
                            best_result = {
                                "action": "allow",
                                "token_remaining": tokens_remaining,
                                "rule": rule.name,
                                "scope": rule.scope,
                            }
                        
                except ValueError:
                    # Skip rule if required identifier is missing
                    continue

        # All rules passed - return the most restrictive result
        if best_result:
            return best_result

        return {"action": "allow", "token_remaining": 0, "rule": None, "scope": None}

    async def _create_alert(
        self,
        action: str,
        rule_name: str,
        scope: str,
        ip: str,
        user_id: str | None,
        path: str | None,
        tokens_remaining: int,
    ) -> None:
        """Create a security alert for rate limit breach."""
        from app.core.repository import SecurityAlertsRepository

        alerts_repo = SecurityAlertsRepository(settings.database_path)
        alert_id = str(uuid.uuid4())
        
        snippet = f"Rate limit breach: {rule_name} ({scope}), tokens remaining: {tokens_remaining}"
        if user_id:
            snippet += f", user_id: {user_id}"
        if path:
            snippet += f", path: {path}"

        severity = "high" if action == "block" else "medium"
        
        alerts_repo.create_alert(
            alert_id=alert_id,
            agent="ratelimit_agent",
            rule=rule_name,
            severity=severity,
            source_ip=ip,
            path=path or "/",
            snippet=snippet,
            timestamp=datetime.now(timezone.utc).isoformat(),
        )

    def get_rules_engine(self) -> RateLimitRulesEngine | None:
        """Get the rules engine instance."""
        return self.rules_engine

    async def config(self) -> dict[str, Any]:
        """Get agent configuration."""
        config = await super().config()
        config["rules_file"] = str(self.rules_file)
        config["rules_loaded"] = self.rules_engine is not None
        if self.rules_engine:
            config["rules_count"] = len(self.rules_engine.get_all_rules())
        return config

    async def metrics(self) -> dict[str, Any]:
        """Get Rate Limiter agent metrics."""
        from app.core.repository import SecurityAlertsRepository

        alerts_repo = SecurityAlertsRepository(settings.database_path)
        recent_alerts = alerts_repo.list_alerts(limit=10, agent=self.name)

        return {
            "rules_loaded": self.rules_engine is not None,
            "rules_count": len(self.rules_engine.get_all_rules()) if self.rules_engine else 0,
            "recent_throttles": len([a for a in recent_alerts if "throttle" in a.get("rule", "").lower()]),
            "recent_blocks": len([a for a in recent_alerts if "block" in a.get("rule", "").lower()]),
        }

