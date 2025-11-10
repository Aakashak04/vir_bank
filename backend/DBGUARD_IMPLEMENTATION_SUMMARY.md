# DB Guard Agent Implementation Summary

## Files Created/Modified

### Core Components

1. **`app/core/dbguard/query_analyzer.py`** (New)
   - `QueryAnalyzer` class for SQL query analysis
   - Pattern matching for dangerous statements
   - SQL injection detection
   - Parameterization validation

2. **`app/core/dbguard/__init__.py`** (New)
   - Module exports

3. **`app/core/agents/dbguard_agent.py`** (New)
   - `DbGuardAgent` implementation
   - Query analysis and alert creation
   - Summary statistics generation

4. **`app/main.py`** (Updated)
   - Added `POST /probe/db_query` endpoint
   - Added `GET /dbguard/summary` endpoint
   - Added `DbGuardAgent` to startup

### Testing

5. **`tests/test_dbguard_agent.py`** (New)
   - Unit tests for benign parameterized queries
   - Tests for malicious query detection
   - Tests for summary statistics

### Documentation

6. **`DBGUARD_INTEGRATION.md`** (New)
   - Complete integration guide
   - Bank app instrumentation examples
   - cURL examples

## Detected Patterns

### Dangerous Statements
- `DROP TABLE`, `DROP DATABASE`
- `TRUNCATE TABLE`
- `ALTER TABLE`, `ALTER DATABASE`
- `EXEC xp_cmdshell`
- `EXEC sp_executesql`
- `EXEC(...)`, `EXECUTE(...)` (dynamic SQL)
- `GRANT`, `REVOKE`
- `CREATE USER`, `DROP USER`

### SQL Injection Indicators
- `SLEEP(...)`, `BENCHMARK(...)`, `WAITFOR DELAY`
- `PG_SLEEP(...)` (PostgreSQL)
- `' OR '1'='1'`, `' OR 1=1`
- `UNION SELECT`
- Comment termination: `'; --`, `'; /*`

### Parameterization Issues
- String concatenation with quotes
- Missing parameters when placeholders present
- Excessive string literals without parameterization

## API Endpoints

### POST `/probe/db_query`
Analyze a database query for suspicious patterns.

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
  "reasons": ["DROP TABLE statement", "xp_cmdshell execution"],
  "severity": "high",
  "block_db_user": true
}
```

### GET `/dbguard/summary`
Get summary statistics and top suspects.

**Response:**
```json
{
  "total_queries": 1000,
  "suspicious_queries": 15,
  "total_alerts": 15,
  "severity_breakdown": {"low": 2, "medium": 5, "high": 8},
  "top_suspect_users": [{"user_id": "attacker1", "count": 5}],
  "top_suspect_sources": [{"source": "/api/admin", "count": 8}],
  "top_reasons": [{"reason": "DROP TABLE statement", "count": 5}]
}
```

## Security Alerts

When a suspicious query is detected:
- **Agent**: `dbguard_agent`
- **Rule**: `suspicious_query`
- **Severity**: `low` | `medium` | `high`
- **Snippet**: Query snippet and detection reasons
- **Path**: Source endpoint
- **User ID**: Extracted from request

## Block DB User Advisory

The `block_db_user` flag is set when:
- Severity is `high`
- Multiple suspicious patterns detected

This is an **advisory** - the bank app decides whether to actually block the user.

## Bank App Instrumentation Examples

### Example 1: Pre-Execution Analysis

```python
def execute_query(query, params=None, user_id=None):
    response = requests.post(
        "http://defender-backend:9000/probe/db_query",
        json={"query": query, "params": params, "user_id": user_id}
    )
    result = response.json()
    
    if result["action"] == "alert" and result["severity"] == "high":
        raise SecurityException("Suspicious query detected")
    
    return db.execute(query, params)
```

### Example 2: Database Driver Wrapper

```python
class GuardedDBConnection:
    def execute(self, query, params=None, user_id=None):
        response = requests.post(
            f"{defender_url}/probe/db_query",
            json={"query": query, "params": params, "user_id": user_id}
        )
        result = response.json()
        if result.get("action") == "alert" and result.get("severity") == "high":
            raise SecurityException(f"Suspicious: {result['reasons']}")
        return self.db.execute(query, params)
```

## Testing

Run unit tests:

```bash
cd defender/backend
pytest tests/test_dbguard_agent.py -v
```

## Features Implemented

✅ POST `/probe/db_query` endpoint  
✅ Query analysis for dangerous statements  
✅ SQL injection pattern detection  
✅ Parameterization validation  
✅ Security alert creation  
✅ `block_db_user` advisory flag  
✅ GET `/dbguard/summary` endpoint  
✅ Unit tests with malicious and benign queries  
✅ Bank app instrumentation examples  

