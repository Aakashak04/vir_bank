# Alerts UI and Integration Implementation

## Overview

The alerts UI provides a comprehensive interface for viewing, filtering, acknowledging, and exporting security alerts. It includes webhook integrations for high-severity alerts.

## Backend Endpoints

### GET /alerts

Paginated list of security alerts with filtering.

**Query Parameters:**
- `page` (int, default: 1): Page number
- `page_size` (int, default: 50): Items per page
- `agent` (str, optional): Filter by agent name
- `severity` (str, optional): Filter by severity (high/medium/low)
- `acknowledged` (bool, optional): Filter by acknowledgment status
- `since` (str, optional): ISO timestamp - filter alerts after this time

**Response:**
```json
{
  "alerts": [
    {
      "id": "uuid",
      "agent": "waf_agent",
      "rule": "sql_union_select",
      "severity": "high",
      "source_ip": "192.168.1.1",
      "path": "/api/users",
      "snippet": "Alert details...",
      "timestamp": "2024-01-15T10:30:00Z",
      "acknowledged": 0,
      "acknowledged_by": null,
      "acknowledged_at": null
    }
  ],
  "pagination": {
    "page": 1,
    "page_size": 50,
    "total_count": 150,
    "total_pages": 3
  }
}
```

### POST /alerts/{alert_id}/acknowledge

Acknowledge an alert.

**Request Body:**
```json
{
  "admin_user_id": "admin"
}
```

**Response:**
```json
{
  "acknowledged": true,
  "alert_id": "uuid",
  "acknowledged_by": "admin"
}
```

### GET /alerts/{alert_id}/forensics

Get full forensics context for an alert.

**Response:**
```json
{
  "alert": {
    "id": "uuid",
    "agent": "waf_agent",
    "rule": "sql_union_select",
    "severity": "high",
    "source_ip": "192.168.1.1",
    "path": "/api/users",
    "snippet": "Alert details...",
    "timestamp": "2024-01-15T10:30:00Z",
    "acknowledged": 0
  },
  "raw_payload": "SELECT * FROM users WHERE id = 1 UNION SELECT * FROM passwords",
  "headers": {
    "User-Agent": "Mozilla/5.0",
    "Content-Type": "application/json"
  },
  "linked_transactions": [],
  "related_alerts": [
    {
      "id": "uuid-2",
      "rule": "sql_or_1_equals_1",
      "timestamp": "2024-01-15T10:25:00Z"
    }
  ]
}
```

### GET /alerts/export

Export alerts as CSV.

**Query Parameters:**
- `agent` (str, optional): Filter by agent
- `severity` (str, optional): Filter by severity
- `since` (str, optional): Filter by time

**Response:** CSV file download

## UI Components

### Alerts Table

- Displays alerts in a sortable table
- Shows: Time, Agent, Rule, Severity, IP, Path, Status, Actions
- Color-coded severity badges
- Acknowledged alerts shown with reduced opacity

### Filters

- **Agent**: Filter by specific agent (WAF, Auth Guard, Rate Limiter, etc.)
- **Severity**: Filter by severity level (High/Medium/Low)
- **Status**: Filter by acknowledgment status (All/Unacknowledged/Acknowledged)

### Actions

- **View**: Opens forensics modal with full alert details
- **Acknowledge**: Marks alert as acknowledged (only for unacknowledged alerts)
- **Export CSV**: Downloads filtered alerts as CSV

### Forensics Modal

Displays:
- Alert details (ID, Agent, Rule, Severity, IP, Path, Timestamp)
- Raw payload extracted from alert snippet
- Headers (if available)
- Related alerts (same IP, same agent, within 1 hour)
- Linked transactions (placeholder for future integration)

## Webhook Integrations

### Configuration

Set environment variables:

```bash
SLACK_WEBHOOK_URL=https://hooks.slack.com/services/YOUR/WEBHOOK/URL
SIEM_WEBHOOK_URL=https://your-siem.example.com/api/alerts
EMAIL_ENABLED=true  # Currently logs to console
```

### Slack Integration

Sends formatted messages to Slack for high-severity alerts using Slack Block Kit format.

**Message Format:**
- Header: "🚨 High Severity Security Alert"
- Fields: Agent, Rule, Severity, IP
- Section: Path and Time
- Details: Alert snippet (truncated to 500 chars)

### SIEM Integration

Forwards alerts to SIEM webhook in JSON format.

**Payload:**
```json
{
  "alert_id": "uuid",
  "agent": "waf_agent",
  "rule": "sql_union_select",
  "severity": "high",
  "source_ip": "192.168.1.1",
  "path": "/api/users",
  "timestamp": "2024-01-15T10:30:00Z",
  "snippet": "Alert details..."
}
```

### Email Integration

Currently logs to console in development mode. Can be extended to use email services (SendGrid, SES, etc.).

## Database Schema Updates

The `security_alerts` table has been extended with:

```sql
ALTER TABLE security_alerts ADD COLUMN acknowledged INTEGER DEFAULT 0;
ALTER TABLE security_alerts ADD COLUMN acknowledged_by TEXT;
ALTER TABLE security_alerts ADD COLUMN acknowledged_at TEXT;
```

## Testing

### Unit Tests

See `tests/test_alerts_lifecycle.py` for:
- Alert creation and listing
- Pagination
- Filtering by agent, severity, acknowledgment status, time
- Acknowledgment workflow
- CSV export format validation

### Manual Testing

1. **Create Test Alert:**
```bash
curl -X POST http://localhost:9000/probe \
  -H "Content-Type: application/json" \
  -d '{
    "method": "GET",
    "path": "/api/users?id=1 UNION SELECT * FROM passwords",
    "source_ip": "192.168.1.1"
  }'
```

2. **List Alerts:**
```bash
curl http://localhost:9000/alerts?page=1&page_size=10
```

3. **Acknowledge Alert:**
```bash
curl -X POST http://localhost:9000/alerts/{alert_id}/acknowledge \
  -H "Content-Type: application/json" \
  -d '{"admin_user_id": "admin"}'
```

4. **Get Forensics:**
```bash
curl http://localhost:9000/alerts/{alert_id}/forensics
```

5. **Export CSV:**
```bash
curl http://localhost:9000/alerts/export?severity=high -o alerts.csv
```

## UI Navigation

The UI includes a navigation bar with two views:
- **Agents**: Agent status and management
- **Alerts**: Security alerts interface

Switch between views using the navigation buttons at the top.

## Future Enhancements

1. **Real-time Updates**: WebSocket support for live alert updates
2. **Alert Timeline**: Visual timeline of alerts over time
3. **Advanced Filters**: Date range picker, custom filters
4. **Bulk Actions**: Acknowledge multiple alerts at once
5. **Alert Rules**: Custom alert rules and thresholds
6. **Integration with Transaction System**: Link alerts to actual transactions
7. **Email Notifications**: Production email integration
8. **Alert Correlation**: Automatic correlation of related alerts

