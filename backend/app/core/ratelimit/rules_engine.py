from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml


class RateLimitRule:
    """Represents a single rate limit rule."""

    def __init__(
        self,
        name: str,
        scope: str,
        capacity: int,
        refill_rate: float,
        action_on_breach: str = "throttle",
        description: str | None = None,
    ) -> None:
        """
        Initialize a rate limit rule.

        Args:
            name: Rule name
            scope: Scope (global, per_ip, per_account, per_endpoint)
            capacity: Maximum tokens (requests)
            refill_rate: Tokens per second
            action_on_breach: "throttle" or "block"
            description: Rule description
        """
        self.name = name
        self.scope = scope
        self.capacity = capacity
        self.refill_rate = refill_rate
        self.action_on_breach = action_on_breach
        self.description = description or ""

    def get_key(self, ip: str | None = None, user_id: str | None = None, path: str | None = None) -> str:
        """Generate Redis key for this rule based on scope."""
        if self.scope == "global":
            return f"rate:global"
        elif self.scope == "per_ip":
            if not ip:
                raise ValueError("IP required for per_ip scope")
            return f"rate:ip:{ip}"
        elif self.scope == "per_account":
            if not user_id:
                raise ValueError("user_id required for per_account scope")
            return f"rate:account:{user_id}"
        elif self.scope == "per_endpoint":
            if not path:
                raise ValueError("path required for per_endpoint scope")
            # Normalize path (remove query params, trailing slashes)
            normalized_path = path.split("?")[0].rstrip("/") or "/"
            return f"rate:endpoint:{normalized_path}"
        else:
            raise ValueError(f"Unknown scope: {self.scope}")


class RateLimitRulesEngine:
    """Loads and manages rate limit rules from YAML configuration."""

    def __init__(self, rules_file: Path) -> None:
        self.rules_file = rules_file
        self.rules: list[RateLimitRule] = []
        self._load_rules()

    def _load_rules(self) -> None:
        """Load rules from YAML file."""
        if not self.rules_file.exists():
            raise FileNotFoundError(f"Rate limit rules file not found: {self.rules_file}")

        with open(self.rules_file, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f)

        self.rules = []
        for rule_data in data.get("rules", []):
            rule = RateLimitRule(
                name=rule_data["name"],
                scope=rule_data["scope"],
                capacity=rule_data["capacity"],
                refill_rate=rule_data["refill_rate"],
                action_on_breach=rule_data.get("action_on_breach", "throttle"),
                description=rule_data.get("description", ""),
            )
            self.rules.append(rule)

    def get_rules_for_scope(self, scope: str) -> list[RateLimitRule]:
        """Get all rules for a specific scope."""
        return [rule for rule in self.rules if rule.scope == scope]

    def get_all_rules(self) -> list[RateLimitRule]:
        """Get all rules."""
        return self.rules.copy()

    def add_rule(self, rule: RateLimitRule) -> None:
        """Add a rule at runtime."""
        self.rules.append(rule)

    def remove_rule(self, name: str) -> bool:
        """Remove a rule by name."""
        initial_count = len(self.rules)
        self.rules = [r for r in self.rules if r.name != name]
        return len(self.rules) < initial_count

    def update_rule(self, name: str, **kwargs: Any) -> bool:
        """Update a rule's properties."""
        for rule in self.rules:
            if rule.name == name:
                for key, value in kwargs.items():
                    if hasattr(rule, key):
                        setattr(rule, key, value)
                return True
        return False

    def reload(self) -> None:
        """Reload rules from file."""
        self._load_rules()

