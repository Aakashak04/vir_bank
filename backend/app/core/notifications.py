from __future__ import annotations

import json
from typing import Any

import httpx

from app.core.config import settings
from app.core.logger import get_logger

logger = get_logger(__name__)


class AlertNotifier:
    """Handles alert notifications via webhooks and email."""

    async def notify_high_severity(self, alert: dict[str, Any]) -> None:
        """Send notifications for high severity alerts."""
        if alert.get("severity") != "high":
            return

        # Send to Slack if configured
        if settings.slack_webhook_url:
            await self._send_slack_notification(alert)

        # Send to SIEM if configured
        if settings.siem_webhook_url:
            await self._send_siem_webhook(alert)

        # Send email if enabled (dev: console for now)
        if settings.email_enabled:
            await self._send_email_notification(alert)

    async def _send_slack_notification(self, alert: dict[str, Any]) -> None:
        """Send alert to Slack webhook."""
        try:
            payload = {
                "text": f"🚨 High Severity Alert",
                "blocks": [
                    {
                        "type": "header",
                        "text": {
                            "type": "plain_text",
                            "text": "🚨 High Severity Security Alert",
                        },
                    },
                    {
                        "type": "section",
                        "fields": [
                            {"type": "mrkdwn", "text": f"*Agent:*\n{alert.get('agent', 'unknown')}"},
                            {"type": "mrkdwn", "text": f"*Rule:*\n{alert.get('rule', 'unknown')}"},
                            {"type": "mrkdwn", "text": f"*Severity:*\n{alert.get('severity', 'unknown')}"},
                            {"type": "mrkdwn", "text": f"*IP:*\n{alert.get('source_ip', 'unknown')}"},
                        ],
                    },
                    {
                        "type": "section",
                        "text": {
                            "type": "mrkdwn",
                            "text": f"*Path:* `{alert.get('path', 'unknown')}`\n*Time:* {alert.get('timestamp', 'unknown')}",
                        },
                    },
                ],
            }

            if alert.get("snippet"):
                payload["blocks"].append({
                    "type": "section",
                    "text": {
                        "type": "mrkdwn",
                        "text": f"*Details:*\n```{alert.get('snippet', '')[:500]}```",
                    },
                })

            async with httpx.AsyncClient() as client:
                response = await client.post(
                    settings.slack_webhook_url,
                    json=payload,
                    timeout=5.0,
                )
                if response.status_code != 200:
                    logger.warning(f"Slack webhook failed: {response.status_code}")
        except Exception as e:
            logger.error(f"Failed to send Slack notification: {e}")

    async def _send_siem_webhook(self, alert: dict[str, Any]) -> None:
        """Forward alert to SIEM webhook."""
        try:
            payload = {
                "alert_id": alert.get("id"),
                "agent": alert.get("agent"),
                "rule": alert.get("rule"),
                "severity": alert.get("severity"),
                "source_ip": alert.get("source_ip"),
                "path": alert.get("path"),
                "timestamp": alert.get("timestamp"),
                "snippet": alert.get("snippet"),
            }

            async with httpx.AsyncClient() as client:
                response = await client.post(
                    settings.siem_webhook_url,
                    json=payload,
                    timeout=5.0,
                )
                if response.status_code not in (200, 201, 202):
                    logger.warning(f"SIEM webhook failed: {response.status_code}")
        except Exception as e:
            logger.error(f"Failed to send SIEM webhook: {e}")

    async def _send_email_notification(self, alert: dict[str, Any]) -> None:
        """Send email notification (dev: console for now)."""
        # In development, just log to console
        logger.warning(
            "HIGH SEVERITY ALERT - Email Notification",
            extra={
                "alert_id": alert.get("id"),
                "agent": alert.get("agent"),
                "rule": alert.get("rule"),
                "severity": alert.get("severity"),
                "source_ip": alert.get("source_ip"),
            },
        )
        # In production, would integrate with email service (SendGrid, SES, etc.)

