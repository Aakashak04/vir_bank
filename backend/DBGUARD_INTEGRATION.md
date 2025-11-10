# DB Guard Agent Integration Guide

This document describes how to integrate the DB Guard agent with your bank application to monitor database queries for suspicious patterns and SQL injection attempts.

## Overview

The DB Guard agent analyzes database queries before or after execution to detect:
- SQL injection patterns
- Dangerous statements (DROP, ALTER, EXEC)
- Missing parameterization
- String concatenation vulnerabilities

## Endpoint

### POST `/probe/db_query`

Accepts database query events for analysis.

**Request:**
```json
{
  "query": "SELECT * FROM users WHERE id = ?",
  "params": [123],
  "user_id": "user123",
  "source": "/api/users",
  "timestamp": "2024-01-15T10:30:00Z"
}
```

**Response (benign):**
```json
{
  "action": null,
  "suspicious": false,
  "reasons": [],
  "severity": "low"
}
```

**Response (suspicious):**
```json
{
  "action": "alert",
  "suspicious": true,
  "reasons": [
    "DROP TABLE statement",
    "xp_cmdshell execution"
  ],
  "severity": "high",
  "block_db_user": true
}
```

## Integration Patterns

### Pattern 1: Pre-Execution Analysis

Analyze queries before execution:

```python
# In your database layer
def execute_query(query, params=None, user_id=None):
    # Send to DB Guard for analysis
    response = requests.post(
        "http://defender-backend:9000/probe/db_query",
        json={
            "query": query,
            "params": params,
            "user_id": user_id,
            "source": request.path
        }
    )
    
    result = response.json()
    
    if result["action"] == "alert":
        # Log the suspicious query
        log_security_event("suspicious_query", query, user_id)
        
        # Optionally block if advisory flag is set
        if result.get("block_db_user"):
            # Advisory: Consider blocking this user's DB access
            # (Implementation depends on your access control)
            log_critical("DB_USER_BLOCK_ADVISORY", user_id)
        
        # Decide: proceed, block, or require approval
        if result["severity"] == "high":
            raise SecurityException("Suspicious query detected")
    
    # Proceed with query execution
    return db.execute(query, params)
```

### Pattern 2: Post-Execution Logging

Log queries after execution (for audit):

```python
# After query execution
def log_query(query, params, user_id, execution_time):
    requests.post(
        "http://defender-backend:9000/probe/db_query",
        json={
            "query": query,
            "params": params,
            "user_id": user_id,
            "source": "query_logger"
        }
    )
    # Non-blocking - just for analysis
```

### Pattern 3: Database Driver Wrapper

Wrap your database driver:

```python
class GuardedDBConnection:
    def __init__(self, db_connection, defender_url):
        self.db = db_connection
        self.defender_url = defender_url
    
    def execute(self, query, params=None, user_id=None):
        # Analyze before execution
        response = requests.post(
            f"{self.defender_url}/probe/db_query",
            json={
                "query": query,
                "params": params,
                "user_id": user_id,
                "source": "db_driver"
            }
        )
        
        result = response.json()
        if result.get("action") == "alert" and result.get("severity") == "high":
            raise SecurityException(f"Suspicious query: {result['reasons']}")
        
        return self.db.execute(query, params)
```

## Detected Patterns

### Dangerous Statements

- `DROP TABLE`, `DROP DATABASE`
- `TRUNCATE TABLE`
- `ALTER TABLE`, `ALTER DATABASE`
- `EXEC xp_cmdshell`
- `EXEC sp_executesql`
- `EXEC(...)` (dynamic SQL)
- `GRANT`, `REVOKE`
- `CREATE USER`, `DROP USER`

### SQL Injection Indicators

- `SLEEP(...)`, `BENCHMARK(...)`, `WAITFOR DELAY`
- `' OR '1'='1'`, `' OR 1=1`
- `UNION SELECT`
- Comment termination: `'; --`, `'; /*`
- String concatenation without parameters

### Parameterization Issues

- Query has placeholders (`?`, `:param`, `@param`) but no parameters provided
- String concatenation with quotes
- Excessive string literals without parameterization

## Example: cURL

### Test benign parameterized query:

```bash
curl -X POST http://localhost:9000/probe/db_query \
  -H "Content-Type: application/json" \
  -d '{
    "query": "SELECT * FROM accounts WHERE account_id = ? AND status = ?",
    "params": [12345, "active"],
    "user_id": "user123",
    "source": "/api/accounts"
  }'
```

**Expected:** `{"action": null, "suspicious": false}`

### Test malicious query:

```bash
curl -X POST http://localhost:9000/probe/db_query \
  -H "Content-Type: application/json" \
  -d '{
    "query": "DROP TABLE users; EXEC xp_cmdshell '\''rm -rf /'\''",
    "user_id": "attacker",
    "source": "/api/admin"
  }'
```

**Expected:** `{"action": "alert", "suspicious": true, "severity": "high", "block_db_user": true}`

### Test SQL injection pattern:

```bash
curl -X POST http://localhost:9000/probe/db_query \
  -H "Content-Type: application/json" \
  -d '{
    "query": "SELECT * FROM users WHERE id = 1 AND SLEEP(5)",
    "user_id": "attacker",
    "source": "/api/users"
  }'
```

**Expected:** `{"action": "alert", "reasons": ["SLEEP function (time-based SQLi)"]}`

## Summary Endpoint

### GET `/dbguard/summary`

Get statistics and top suspects.

**Response:**
```json
{
  "total_queries": 1000,
  "suspicious_queries": 15,
  "total_alerts": 15,
  "severity_breakdown": {
    "low": 2,
    "medium": 5,
    "high": 8
  },
  "top_suspect_users": [
    {"user_id": "attacker1", "count": 5},
    {"user_id": "user123", "count": 2}
  ],
  "top_suspect_sources": [
    {"source": "/api/admin", "count": 8},
    {"source": "/api/users", "count": 4}
  ],
  "top_reasons": [
    {"reason": "DROP TABLE statement", "count": 5},
    {"reason": "xp_cmdshell execution", "count": 3}
  ]
}
```

## Security Alerts

When a suspicious query is detected, an alert is created:

- **Agent**: `dbguard_agent`
- **Rule**: `suspicious_query`
- **Severity**: `low` | `medium` | `high`
- **Snippet**: Contains query snippet and reasons
- **Path**: Source endpoint
- **User ID**: Extracted from request

View alerts via: `GET /agents/status`

## Block DB User Advisory

The `block_db_user` flag is set to `true` when:
- Severity is `high`
- Multiple suspicious patterns detected

This is an **advisory** flag - the bank application should decide whether to actually block the user's database access based on its own security policies.

## Best Practices

1. **Always send queries** - Even benign queries help establish baseline
2. **Include parameters** - Helps distinguish parameterized vs. concatenated queries
3. **Include user_id** - Enables user-level threat tracking
4. **Include source** - Helps identify vulnerable endpoints
5. **Respect block_db_user** - Consider implementing user blocking when flagged
6. **Monitor summary** - Regularly check `/dbguard/summary` for trends
7. **Review alerts** - Investigate high-severity alerts immediately

## Performance Considerations

- **Latency**: Query analysis typically < 5ms
- **Non-blocking**: Consider async logging for post-execution analysis
- **Batching**: For high-volume scenarios, batch multiple queries
- **Fail-open**: Decide behavior when DB Guard is unavailable

## Error Handling

If DB Guard agent is unavailable:

```json
{
  "detail": "DB Guard agent not available"
}
```

Status code: `503 Service Unavailable`

Recommended: Log the error and proceed with query (fail-open) or block query (fail-close) based on your security policy.

