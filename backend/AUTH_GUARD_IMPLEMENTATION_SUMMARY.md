# Auth Guard Agent Implementation Summary

## Files Created/Modified

### Core Components

1. **`app/core/redis_client.py`** (New)
   - Async Redis client wrapper
   - Methods: `get`, `set`, `incr`, `delete`, `exists`, `keys`, `get_json`, `set_json`, `expire`, `ttl`
   - Handles connection lifecycle

2. **`app/core/agents/auth_guard_agent.py`** (Updated)
   - Complete Auth Guard agent implementation
   - Redis-based login tracking with TTL
   - Lock management (username and IP)
   - Risk scoring
   - Methods:
     - `process_login()` - Process login events
     - `get_locks()` - List all active locks
     - `unlock()` - Unlock username or IP
     - `get_risk_score()` - Calculate risk score

3. **`app/core/config.py`** (Updated)
   - Added `login_fails_window` (default: 600 seconds)
   - Added `login_max_fails` (default: 5)

4. **`app/main.py`** (Updated)
   - Added `POST /probe/login` endpoint
   - Added `GET /authguard/locks` endpoint
   - Added `POST /authguard/unlock` endpoint
   - Added `GET /authguard/risk` endpoint

### Testing

5. **`tests/test_auth_guard_agent.py`** (New)
   - Unit tests for login tracking
   - Tests for threshold breach and lock creation
   - Tests for unlock functionality
   - Tests for risk scoring
   - Tests for counter TTL

### Documentation

6. **`AUTH_GUARD_INTEGRATION.md`** (New)
   - Complete integration guide
   - cURL examples
   - Redis key patterns
   - Best practices

## Redis Key Patterns

- `authguard:fail:{username}:{ip}` - Failed login counter (TTL: LOGIN_FAILS_WINDOW)
- `authguard:lock:username:{username}` - Username lock (TTL: 2 × LOGIN_FAILS_WINDOW)
- `authguard:lock:ip:{ip}` - IP lock (TTL: 2 × LOGIN_FAILS_WINDOW)
- `authguard:ips:{username}` - Recent IPs per username (TTL: 24 × LOGIN_FAILS_WINDOW)

## API Endpoints

### POST `/probe/login`
Process login events from bank application.

**Request:**
```json
{
  "username": "user123",
  "ip": "192.168.1.1",
  "timestamp": "2024-01-15T10:30:00Z",
  "success": false
}
```

**Response:**
```json
{
  "action": "lock",
  "expires_at": "2024-01-15T10:40:00Z",
  "fail_count": 6
}
```

### GET `/authguard/locks`
List all current authentication locks.

**Response:**
```json
{
  "locks": [...],
  "count": 1
}
```

### POST `/authguard/unlock`
Unlock a username or IP address.

**Request:**
```json
{
  "username": "attacker",
  "ip": "10.0.0.1"
}
```

### GET `/authguard/risk`
Get risk score for username and/or IP.

**Query:** `?username=user123&ip=192.168.1.1`

**Response:**
```json
{
  "fail_count": 3,
  "recent_ips": ["192.168.1.1", "192.168.1.2"],
  "risk_score": 50
}
```

## Features Implemented

✅ POST `/probe/login` endpoint with login event tracking  
✅ Redis-based counters with TTL per (username, IP) pair  
✅ Configurable thresholds via `LOGIN_FAILS_WINDOW` and `LOGIN_MAX_FAILS`  
✅ Automatic lock creation on threshold breach  
✅ Security alert creation on lock  
✅ Action response: `lock` | `challenge` | `monitor` | `null`  
✅ Admin endpoints: `/authguard/locks` and `/authguard/unlock`  
✅ Risk scoring API: `/authguard/risk`  
✅ Unit tests for 6 failed logins scenario  
✅ Integration documentation with cURL examples  

## Configuration

Environment variables:

- `LOGIN_FAILS_WINDOW=600` - Time window in seconds (default: 600 = 10 minutes)
- `LOGIN_MAX_FAILS=5` - Maximum failed attempts (default: 5)

## Testing

Run unit tests:

```bash
cd defender/backend
pytest tests/test_auth_guard_agent.py -v
```

**Note**: Tests require Redis to be running. Tests use Redis DB 1 to avoid conflicts.

## Example: Simulate 6 Failed Logins

```bash
# This will trigger a lock after 5-6 attempts
for i in {1..6}; do
  curl -X POST http://localhost:9000/probe/login \
    -H "Content-Type: application/json" \
    -d '{
      "username": "attacker",
      "ip": "10.0.0.1",
      "success": false
    }'
  echo ""
done
```

**Expected:** After 5-6 attempts:
- Lock created for username and IP
- Security alert generated
- Response includes `"action": "lock"` and `"expires_at"`

## Integration Flow

1. Bank app receives login request
2. Bank app authenticates user
3. Bank app calls `POST /probe/login` with result
4. Auth Guard processes event and returns action
5. Bank app respects action:
   - If `"lock"` → Reject login
   - If `"challenge"` → Require additional auth
   - If `"monitor"` → Log and allow
   - If `null` → Normal flow

## Security Alerts

When threshold is breached, an alert is created:

- **Agent**: `auth_guard_agent`
- **Rule**: `login_threshold_breach`
- **Severity**: `high`
- **Source IP**: Client IP address
- **Snippet**: Failed login count

View via: `GET /agents/status`

