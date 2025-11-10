# WAF Agent Integration Guide

This document describes how to integrate the WAF (Web Application Firewall) agent with your bank application to inspect HTTP requests for security threats.

## Overview

The WAF agent provides a `/probe` endpoint that accepts HTTP request details and returns a security assessment. The bank application should mirror incoming requests to this endpoint before processing them.

## Endpoint

**POST** `/probe`

### Request Format

```json
{
  "method": "GET|POST|PUT|DELETE|...",
  "path": "/api/endpoint",
  "headers": {
    "Content-Type": "application/json",
    "User-Agent": "Mozilla/5.0..."
  },
  "body": "request body as string (optional)",
  "source_ip": "192.168.1.1"
}
```

### Response Format

```json
{
  "action": "allow|block|alert",
  "reason": "description of threat detected (null if allowed)"
}
```

## Integration Pattern

The bank application should:

1. **Intercept incoming requests** before processing
2. **Mirror the request** to the WAF `/probe` endpoint
3. **Check the response action**:
   - If `action: "block"` → Reject the request immediately (return 403 Forbidden)
   - If `action: "alert"` → Log the threat but allow the request to proceed
   - If `action: "allow"` → Process the request normally

## Example: cURL

### Test with a clean request:

```bash
curl -X POST http://localhost:9000/probe \
  -H "Content-Type: application/json" \
  -d '{
    "method": "GET",
    "path": "/api/users",
    "headers": {"User-Agent": "Mozilla/5.0"},
    "body": "{\"username\": \"test\"}",
    "source_ip": "192.168.1.1"
  }'
```

**Expected response:**
```json
{
  "action": "allow",
  "reason": null
}
```

### Test with SQL injection:

```bash
curl -X POST http://localhost:9000/probe \
  -H "Content-Type: application/json" \
  -d '{
    "method": "POST",
    "path": "/api/login",
    "headers": {"Content-Type": "application/x-www-form-urlencoded"},
    "body": "username=admin&password=' OR '1'='1",
    "source_ip": "10.0.0.1"
  }'
```

**Expected response:**
```json
{
  "action": "alert",
  "reason": "SQLI: sql_single_quote_or - SQL single quote OR injection"
}
```

### Test with XSS:

```bash
curl -X POST http://localhost:9000/probe \
  -H "Content-Type: application/json" \
  -d '{
    "method": "POST",
    "path": "/api/comment",
    "headers": {},
    "body": "{\"comment\": \"<script>alert(1)</script>\"}",
    "source_ip": "172.16.0.1"
  }'
```

**Expected response:**
```json
{
  "action": "alert",
  "reason": "XSS: xss_script_tag - XSS script tag injection"
}
```

## Blocking Mode

The WAF agent can operate in two modes:

- **Alert Mode (default)**: Returns `action: "alert"` when threats are detected, allowing the request to proceed
- **Blocking Mode**: Returns `action: "block"` when threats are detected, indicating the request should be rejected

To enable blocking mode, use the agent management API:

```bash
# Get WAF agent config
curl http://localhost:9000/agents/waf_agent/metrics

# The blocking_mode flag can be toggled via agent configuration
# (Implementation depends on your agent management interface)
```

## Security Alerts

When a threat is detected, an alert is automatically created in the `security_alerts` table with:

- `id`: Unique alert identifier
- `agent`: "waf_agent"
- `rule`: Name of the matched rule (e.g., "sql_union_select")
- `severity`: "low" | "medium" | "high"
- `source_ip`: Client IP address
- `path`: Request path
- `snippet`: Text snippet showing the matched pattern
- `timestamp`: ISO timestamp of detection

View recent alerts:

```bash
curl http://localhost:9000/agents/status
```

## WAF Rules Configuration

Rules are defined in `waf_rules.yaml`:

```yaml
rules:
  - name: sql_union_select
    pattern: "union\\s+select"
    category: sqli
    severity: high
    description: SQL UNION SELECT injection attempt
```

The WAF agent automatically loads rules on startup. To reload rules, restart the agent:

```bash
curl -X POST http://localhost:9000/agents/waf_agent/stop
curl -X POST http://localhost:9000/agents/waf_agent/start
```

## Performance Considerations

- The `/probe` endpoint is designed for low latency (< 10ms typical)
- For high-traffic applications, consider:
  - Async/non-blocking integration
  - Caching of clean requests
  - Rate limiting on the probe endpoint
  - Running WAF agent on a separate instance

## Error Handling

If the WAF agent is unavailable, the `/probe` endpoint returns:

```json
{
  "detail": "WAF agent not available"
}
```

Status code: `503 Service Unavailable`

The bank application should handle this gracefully:
- Log the error
- Optionally allow requests to proceed (fail-open) or reject (fail-closed)
- Monitor WAF agent health via `/health` endpoint

## Database Schema

The `security_alerts` table schema:

```sql
CREATE TABLE security_alerts (
    id TEXT PRIMARY KEY,
    agent TEXT NOT NULL,
    rule TEXT NOT NULL,
    severity TEXT NOT NULL,
    source_ip TEXT,
    path TEXT,
    snippet TEXT,
    timestamp TEXT NOT NULL
);

CREATE INDEX idx_security_alerts_timestamp ON security_alerts(timestamp DESC);
CREATE INDEX idx_security_alerts_agent ON security_alerts(agent);
```

