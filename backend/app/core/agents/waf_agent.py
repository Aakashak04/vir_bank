from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.core.agents.base import Agent
from app.core.config import settings
from app.core.waf import WafRulesEngine


class WafAgent(Agent):
    """WAF agent that inspects HTTP requests for malicious patterns."""

    def __init__(self, rules_file: Path | None = None) -> None:
        super().__init__(
            name="waf_agent",
            config={
                "description": "Analyzes HTTP traffic to detect and block malicious patterns.",
                "capabilities": ["request-filtering", "threat-intelligence"],
                "blocking_mode": False,
            },
        )
        self.rules_file = rules_file or Path(settings.data_dir) / "waf_rules.yaml"
        self.rules_engine: WafRulesEngine | None = None
        self._blocking_mode = False

    async def start(self) -> Any:
        """Start the WAF agent and load rules."""
        from app.core.agents.base import AgentState

        # Load rules engine
        try:
            self.rules_engine = WafRulesEngine(self.rules_file)
        except FileNotFoundError:
            # Create default rules file if it doesn't exist
            self._create_default_rules()
            self.rules_engine = WafRulesEngine(self.rules_file)

        self.state = AgentState.RUNNING
        self.last_heartbeat = datetime.now(timezone.utc)
        return self.state

    def _create_default_rules(self) -> None:
        """Create a default WAF rules file if it doesn't exist."""
        default_rules = {
            "rules": [
                {
                    "name": "sql_union_select",
                    "pattern": r"union\s+select",
                    "category": "sqli",
                    "severity": "high",
                    "description": "SQL UNION SELECT injection attempt",
                },
                {
                    "name": "sql_or_1_equals_1",
                    "pattern": r"or\s+1\s*=\s*1",
                    "category": "sqli",
                    "severity": "high",
                    "description": "SQL OR 1=1 injection attempt",
                },
                {
                    "name": "sql_single_quote_or",
                    "pattern": r"'\s*or\s*'1'\s*=\s*'1",
                    "category": "sqli",
                    "severity": "high",
                    "description": "SQL single quote OR injection",
                },
                {
                    "name": "sql_sleep",
                    "pattern": r"sleep\s*\(",
                    "category": "sqli",
                    "severity": "medium",
                    "description": "SQL SLEEP function (time-based injection)",
                },
                {
                    "name": "xss_script_tag",
                    "pattern": r"<script",
                    "category": "xss",
                    "severity": "high",
                    "description": "XSS script tag injection",
                },
                {
                    "name": "xss_javascript_protocol",
                    "pattern": r"javascript:",
                    "category": "xss",
                    "severity": "high",
                    "description": "XSS javascript: protocol",
                },
                {
                    "name": "xss_eval",
                    "pattern": r"eval\s*\(",
                    "category": "xss",
                    "severity": "high",
                    "description": "XSS eval() function",
                },
            ]
        }
        self.rules_file.parent.mkdir(parents=True, exist_ok=True)
        import yaml

        with open(self.rules_file, "w", encoding="utf-8") as f:
            yaml.safe_dump(default_rules, f)

    def set_blocking_mode(self, enabled: bool) -> None:
        """Enable or disable blocking mode."""
        self._blocking_mode = enabled
        self._config["blocking_mode"] = enabled

    def get_blocking_mode(self) -> bool:
        """Get current blocking mode status."""
        return self._blocking_mode

    async def probe(
        self,
        method: str,
        path: str,
        headers: dict[str, str] | None = None,
        body: str | None = None,
        source_ip: str | None = None,
    ) -> dict[str, Any]:
        """
        Inspect a request for malicious patterns.

        Returns:
            {
                "action": "allow" | "block" | "alert",
                "reason": "description of detection or None"
            }
        """
        if not self.rules_engine:
            return {"action": "allow", "reason": None}

        # Combine all request data for scanning
        scan_text = f"{method} {path}\n"
        if headers:
            scan_text += json.dumps(headers, sort_keys=True) + "\n"
        if body:
            scan_text += body

        # Scan for matches
        matches = self.rules_engine.scan(scan_text)

        if not matches:
            return {"action": "allow", "reason": None}

        # Get the first (highest priority) match
        rule, snippet = matches[0]
        reason = f"{rule.category.upper()}: {rule.name} - {rule.description}"

        # Determine action based on blocking mode
        if self._blocking_mode:
            action = "block"
        else:
            action = "alert"

        return {
            "action": action,
            "reason": reason,
            "rule": rule.name,
            "category": rule.category,
            "severity": rule.severity,
            "snippet": snippet,
        }

    async def config(self) -> dict[str, Any]:
        """Get agent configuration including blocking mode."""
        config = await super().config()
        config["blocking_mode"] = self._blocking_mode
        config["rules_file"] = str(self.rules_file)
        config["rules_loaded"] = self.rules_engine is not None
        return config

    async def metrics(self) -> dict[str, Any]:
        """Get WAF agent metrics."""
        from app.core.repository import SecurityAlertsRepository

        alerts_repo = SecurityAlertsRepository(settings.database_path)
        recent_alerts = alerts_repo.list_alerts(limit=10, agent=self.name)

        return {
            "blocking_mode": self._blocking_mode,
            "rules_loaded": self.rules_engine is not None,
            "rules_count": len(self.rules_engine.rules) if self.rules_engine else 0,
            "recent_alerts_count": len(recent_alerts),
        }
