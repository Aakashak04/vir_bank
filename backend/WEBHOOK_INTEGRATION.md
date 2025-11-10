# Webhook Integration Configuration

## Overview

The Multi-Agent AI Defender supports webhook integrations for high-severity alerts. When a security alert with severity "high" is created, notifications are automatically sent to configured webhooks.

## Configuration

Set the following environment variables:

### Slack Webhook

```bash
SLACK_WEBHOOK_URL=https://hooks.slack.com/services/YOUR/WEBHOOK/URL
```

### SIEM Webhook

```bash
SIEM_WEBHOOK_URL=https://your-siem.example.com/api/alerts
```

### Email (Development)

```bash
EMAIL_ENABLED=true  # Currently logs to console in dev mode
```

## Slack Integration

### Setup

1. Go to Slack Apps: https://api.slack.com/apps
2. Create a new app or use existing
3. Go to "Incoming Webhooks"
4. Activate Incoming Webhooks
5. Add New Webhook to Workspace
6. Copy webhook URL

### Webhook Format

The defender sends alerts in Slack Block Kit format:

```json
{
  "text": "🚨 High Severity Alert",
  "blocks": [
    {
      "type": "header",
      "text": {
        "type": "plain_text",
        "text": "🚨 High Severity Security Alert"
      }
    },
    {
      "type": "section",
      "fields": [
        {"type": "mrkdwn", "text": "*Agent:*\nwaf_agent"},
        {"type": "mrkdwn", "text": "*Rule:*\nsql_union_select"},
        {"type": "mrkdwn", "text": "*Severity:*\nhigh"},
        {"type": "mrkdwn", "text": "*IP:*\n192.168.1.1"}
      ]
    }
  ]
}
```

### Example Slack Message

```
🚨 High Severity Security Alert

Agent: waf_agent
Rule: sql_union_select
Severity: high
IP: 192.168.1.1

Path: /api/users
Time: 2024-01-15T10:30:00Z

Details:
SQLI: sql_union_select - SQL UNION SELECT injection attempt
Query: SELECT * FROM users WHERE id = 1 UNION SELECT * FROM passwords
```

## SIEM Integration

### Webhook Format

The defender sends alerts in JSON format:

```json
{
  "alert_id": "uuid-here",
  "agent": "waf_agent",
  "rule": "sql_union_select",
  "severity": "high",
  "source_ip": "192.168.1.1",
  "path": "/api/users",
  "timestamp": "2024-01-15T10:30:00Z",
  "snippet": "Alert details..."
}
```

### Example SIEM Endpoints

**Splunk:**
```bash
SIEM_WEBHOOK_URL=https://your-splunk.example.com:8088/services/collector/event
```

**Elasticsearch:**
```bash
SIEM_WEBHOOK_URL=https://your-elastic.example.com:9200/security-alerts/_doc
```

**Custom SIEM:**
```bash
SIEM_WEBHOOK_URL=https://your-siem.example.com/api/v1/alerts
```

### SIEM Requirements

- Accepts POST requests
- Accepts JSON payload
- Returns 200, 201, or 202 for success
- Should handle timeouts gracefully

## Docker Compose Configuration

Add to `docker-compose.defender.yml`:

```yaml
services:
  defender-backend:
    environment:
      SLACK_WEBHOOK_URL: ${SLACK_WEBHOOK_URL:-}
      SIEM_WEBHOOK_URL: ${SIEM_WEBHOOK_URL:-}
      EMAIL_ENABLED: ${EMAIL_ENABLED:-false}
```

## Testing Webhooks

### Test Slack Webhook

```bash
curl -X POST https://hooks.slack.com/services/YOUR/WEBHOOK/URL \
  -H "Content-Type: application/json" \
  -d '{
    "text": "Test alert from Defender"
  }'
```

### Test SIEM Webhook

```bash
curl -X POST https://your-siem.example.com/api/alerts \
  -H "Content-Type: application/json" \
  -d '{
    "alert_id": "test-123",
    "agent": "waf_agent",
    "rule": "test_rule",
    "severity": "high",
    "source_ip": "192.168.1.1",
    "path": "/api/test",
    "timestamp": "2024-01-15T10:30:00Z",
    "snippet": "Test alert"
  }'
```

## Notification Behavior

- **Trigger**: Only high-severity alerts trigger notifications
- **Async**: Notifications are sent asynchronously (non-blocking)
- **Failure Handling**: Notification failures don't prevent alert creation
- **Retry**: Currently no retry logic (can be added)

## Custom Webhook Format

To customize webhook format, modify `app/core/notifications.py`:

```python
async def _send_custom_webhook(self, alert: dict[str, Any]) -> None:
    payload = {
        "custom_field": alert.get("agent"),
        # ... your custom format
    }
    # Send to your webhook
```

## Security Considerations

1. **Webhook URLs**: Store in environment variables, not in code
2. **HTTPS**: Always use HTTPS for webhook URLs
3. **Authentication**: Add authentication headers if required
4. **Rate Limiting**: Be aware of webhook rate limits
5. **Sensitive Data**: Review what data is sent in snippets

## Troubleshooting

### Notifications Not Sending

1. Check environment variables are set correctly
2. Verify webhook URLs are accessible
3. Check logs for notification errors
4. Ensure alerts have severity="high"

### Slack Not Receiving Messages

1. Verify webhook URL is correct
2. Check Slack app permissions
3. Test webhook manually with curl
4. Check Slack channel settings

### SIEM Not Receiving Alerts

1. Verify SIEM endpoint is accessible
2. Check authentication requirements
3. Verify JSON format matches SIEM expectations
4. Check SIEM logs for errors

