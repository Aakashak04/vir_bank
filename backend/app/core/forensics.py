from __future__ import annotations

from typing import Any

from app.core.repository import SecurityAlertsRepository
from app.core.config import settings


class ForensicsCollector:
    """Collects forensics data for security alerts."""

    def __init__(self) -> None:
        self.alerts_repo = SecurityAlertsRepository(settings.database_path)

    async def get_forensics(self, alert_id: str) -> dict[str, Any]:
        """
        Get full forensics context for an alert.

        Returns:
            {
                "alert": {...},
                "raw_payload": str,
                "headers": dict,
                "linked_transactions": list,
                "related_alerts": list
            }
        """
        # Get the alert
        alert = self.alerts_repo.get_alert(alert_id)
        if not alert:
            return {"error": "Alert not found"}

        # Extract raw payload from snippet
        raw_payload = self._extract_payload(alert.get("snippet", ""))

        # Extract headers (if available in snippet)
        headers = self._extract_headers(alert.get("snippet", ""))

        # Find related alerts (same IP, same agent, within time window)
        related_alerts = self._get_related_alerts(alert)

        # Find linked transactions (placeholder - would integrate with transaction system)
        linked_transactions = self._get_linked_transactions(alert)

        return {
            "alert": alert,
            "raw_payload": raw_payload,
            "headers": headers,
            "linked_transactions": linked_transactions,
            "related_alerts": related_alerts,
        }

    def _extract_payload(self, snippet: str) -> str:
        """Extract raw payload from alert snippet."""
        # Look for "Payload:" or "Query:" markers
        if "Payload:" in snippet:
            payload_start = snippet.find("Payload:") + len("Payload:")
            payload = snippet[payload_start:].strip()
            # Remove newlines and extra whitespace
            return " ".join(payload.split())
        elif "Query:" in snippet:
            query_start = snippet.find("Query:") + len("Query:")
            query = snippet[query_start:].strip()
            return " ".join(query.split())
        return snippet

    def _extract_headers(self, snippet: str) -> dict[str, str]:
        """Extract headers from alert snippet if available."""
        headers: dict[str, str] = {}
        # Look for header patterns in snippet
        if "Headers:" in snippet:
            header_section = snippet.split("Headers:")[1].split("\n")[0]
            # Simple parsing (would be more sophisticated in real implementation)
            for line in header_section.split(","):
                if ":" in line:
                    key, value = line.split(":", 1)
                    headers[key.strip()] = value.strip()
        return headers

    def _get_related_alerts(self, alert: dict[str, Any]) -> list[dict[str, Any]]:
        """Get related alerts (same IP, agent, within 1 hour)."""
        from datetime import datetime, timedelta

        source_ip = alert.get("source_ip")
        agent = alert.get("agent")
        timestamp = alert.get("timestamp")

        if not source_ip or not timestamp:
            return []

        try:
            alert_time = datetime.fromisoformat(timestamp)
            since = (alert_time - timedelta(hours=1)).isoformat()
        except (ValueError, TypeError):
            return []

        related, _ = self.alerts_repo.list_alerts(
            limit=10,
            agent=agent,
            since=since,
        )

        # Filter out the current alert and same IP
        related = [
            a
            for a in related
            if a["id"] != alert["id"] and a.get("source_ip") == source_ip
        ]

        return related[:5]  # Return top 5 related

    def _get_linked_transactions(self, alert: dict[str, Any]) -> list[dict[str, Any]]:
        """Get linked transactions (placeholder - would integrate with transaction system)."""
        # In a real implementation, this would query the transaction database
        # For now, return empty list
        return []

