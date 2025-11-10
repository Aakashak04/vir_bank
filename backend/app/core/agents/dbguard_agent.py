from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from app.core.agents.base import Agent
from app.core.config import settings
from app.core.dbguard import QueryAnalyzer
from app.core.repository import SecurityAlertsRepository


class DbGuardAgent(Agent):
    """Agent that monitors database queries for suspicious patterns."""

    def __init__(self) -> None:
        super().__init__(
            name="dbguard_agent",
            config={
                "description": "Monitors database queries for suspicious patterns and SQL injection attempts.",
                "capabilities": ["query-analysis", "sql-injection-detection"],
            },
        )
        self.query_analyzer = QueryAnalyzer()
        self._query_count = 0
        self._suspicious_count = 0

    async def start(self) -> Any:
        """Start the DB Guard agent."""
        from app.core.agents.base import AgentState

        self.state = AgentState.RUNNING
        self.last_heartbeat = datetime.now(timezone.utc)
        return self.state

    async def analyze_query(
        self,
        query: str,
        params: dict[str, Any] | list[Any] | None = None,
        user_id: str | None = None,
        source: str | None = None,
    ) -> dict[str, Any]:
        """
        Analyze a database query for suspicious patterns.

        Returns:
            {
                "action": "alert" | None,
                "suspicious": bool,
                "reasons": list[str],
                "severity": "low" | "medium" | "high",
                "block_db_user": bool  # Advisory flag
            }
        """
        self._query_count += 1

        analysis = self.query_analyzer.analyze(query, params)

        if analysis["suspicious"]:
            self._suspicious_count += 1

            # Create security alert
            await self._create_alert(
                query=query,
                analysis=analysis,
                user_id=user_id,
                source=source,
            )

            # Determine if user should be blocked (advisory)
            block_db_user = analysis["severity"] == "high" and len(analysis["reasons"]) > 1

            return {
                "action": "alert",
                "suspicious": True,
                "reasons": analysis["reasons"],
                "severity": analysis["severity"],
                "block_db_user": block_db_user,
            }

        return {
            "action": None,
            "suspicious": False,
            "reasons": [],
            "severity": "low",
            "block_db_user": False,
        }

    async def _create_alert(
        self,
        query: str,
        analysis: dict[str, Any],
        user_id: str | None,
        source: str | None,
    ) -> None:
        """Create a security alert for suspicious query."""
        alerts_repo = SecurityAlertsRepository(settings.database_path)
        alert_id = str(uuid.uuid4())

        # Create snippet (truncate query if too long)
        query_snippet = query[:200] + "..." if len(query) > 200 else query
        snippet = f"Suspicious query detected: {', '.join(analysis['reasons'])}\nQuery: {query_snippet}"

        if user_id:
            snippet += f"\nUser ID: {user_id}"
        if source:
            snippet += f"\nSource: {source}"

        alerts_repo.create_alert(
            alert_id=alert_id,
            agent="dbguard_agent",
            rule="suspicious_query",
            severity=analysis["severity"],
            source_ip=None,  # DB queries may not have IP
            path=source or "/db",
            snippet=snippet,
            timestamp=datetime.now(timezone.utc).isoformat(),
        )

    async def get_summary(self) -> dict[str, Any]:
        """Get summary statistics and top suspects."""
        from app.core.repository import SecurityAlertsRepository

        alerts_repo = SecurityAlertsRepository(settings.database_path)
        all_alerts = alerts_repo.list_alerts(limit=1000, agent="dbguard_agent")

        # Count by severity
        severity_counts = {"low": 0, "medium": 0, "high": 0}
        user_counts: dict[str, int] = {}
        source_counts: dict[str, int] = {}
        reason_counts: dict[str, int] = {}

        for alert in all_alerts:
            severity = alert.get("severity", "low")
            severity_counts[severity] = severity_counts.get(severity, 0) + 1

            # Extract user_id and source from snippet
            snippet = alert.get("snippet", "")
            if "User ID:" in snippet:
                try:
                    user_line = [line for line in snippet.split("\n") if "User ID:" in line][0]
                    user_id = user_line.split("User ID:")[1].strip()
                    user_counts[user_id] = user_counts.get(user_id, 0) + 1
                except (IndexError, ValueError):
                    pass

            if "Source:" in snippet:
                try:
                    source_line = [line for line in snippet.split("\n") if "Source:" in line][0]
                    source = source_line.split("Source:")[1].strip()
                    source_counts[source] = source_counts.get(source, 0) + 1
                except (IndexError, ValueError):
                    pass

            # Extract reasons
            if "Suspicious query detected:" in snippet:
                try:
                    reason_line = snippet.split("\n")[0]
                    reasons = reason_line.replace("Suspicious query detected: ", "").split(", ")
                    for reason in reasons:
                        reason_counts[reason] = reason_counts.get(reason, 0) + 1
                except (IndexError, ValueError):
                    pass

        # Get top suspects
        top_users = sorted(user_counts.items(), key=lambda x: x[1], reverse=True)[:10]
        top_sources = sorted(source_counts.items(), key=lambda x: x[1], reverse=True)[:10]
        top_reasons = sorted(reason_counts.items(), key=lambda x: x[1], reverse=True)[:10]

        return {
            "total_queries": self._query_count,
            "suspicious_queries": self._suspicious_count,
            "total_alerts": len(all_alerts),
            "severity_breakdown": severity_counts,
            "top_suspect_users": [{"user_id": uid, "count": count} for uid, count in top_users],
            "top_suspect_sources": [{"source": src, "count": count} for src, count in top_sources],
            "top_reasons": [{"reason": reason, "count": count} for reason, count in top_reasons],
        }

    async def config(self) -> dict[str, Any]:
        """Get agent configuration."""
        config = await super().config()
        config["query_count"] = self._query_count
        config["suspicious_count"] = self._suspicious_count
        return config

    async def metrics(self) -> dict[str, Any]:
        """Get DB Guard agent metrics."""
        from app.core.repository import SecurityAlertsRepository

        alerts_repo = SecurityAlertsRepository(settings.database_path)
        recent_alerts = alerts_repo.list_alerts(limit=10, agent=self.name)

        return {
            "total_queries": self._query_count,
            "suspicious_queries": self._suspicious_count,
            "recent_alerts": len(recent_alerts),
        }

