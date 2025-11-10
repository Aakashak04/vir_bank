# Auth Guard Agent Integration Guide

This document describes how to integrate the Auth Guard agent with your bank application's login flow to detect and prevent brute-force attacks.

## Overview

The Auth Guard agent monitors login attempts and automatically locks accounts or IP addresses when suspicious patterns are detected. It uses Redis for fast, distributed tracking of failed login attempts.

## Configuration

Environment variables:

- `LOGIN_FAILS_WINDOW=600` - Time window in seconds for counting failures (default: 600 = 10 minutes)
- `LOGIN_MAX_FAILS=5` - Maximum failed attempts before lockout (default: 5)

## Endpoints

### POST `/probe/login`

Accepts login events from the bank application.

**Request:**
```json
{
  "username": "user123",
  "ip": "192.168.1.1",
  "timestamp": "2024-01-15T10:30:00Z",  // Optional, defaults to now
  "success": true  // or false
}
```

**Response (normal):**
```json
{
  "action": null,
  "expires_at": null,
  "fail_count": 0
}
```

**Response (threshold breached):**
```json
{
  "action": "lock",
  "expires_at": "2024-01-15T10:40:00Z",
  "fail_count": 6
}
```

**Actions:**
- `null` - No action needed, request can proceed
- `"monitor"` - Below threshold but elevated risk, monitor closely
- `"challenge"` - Require additional authentication (CAPTCHA, 2FA)
- `"lock"` - Account/IP is locked, reject the login

### GET `/authguard/locks`

List all current authentication locks.

**Response:**
```json
{
  "locks": [
    {
      "username": "attacker",
      "ip": "10.0.0.1",
      "fail_count": 6,
      "expires_at": "2024-01-15T10:40:00Z",
      "created_at": "2024-01-15T10:30:00Z",
      "lock_type": "username",
      "lock_key": "authguard:lock:username:attacker"
    }
  ],
  "count": 1
}
```

### POST `/authguard/unlock`

Unlock a username or IP address.

**Request:**
```json
{
  "username": "attacker",  // Optional
  "ip": "10.0.0.1"  // Optional (at least one required)
}
```

**Response:**
```json
{
  "unlocked": true,
  "username": "attacker",
  "ip": null
}
```

### GET `/authguard/risk`

Get risk score for a username and/or IP address.

**Query Parameters:**
- `username` (optional) - Username to check
- `ip` (optional) - IP address to check
- At least one must be provided

**Response:**
```json
{
  "fail_count": 3,
  "recent_ips": ["192.168.1.1", "192.168.1.2"],
  "risk_score": 50
}
```

**Risk Score:**
- `0-30`: Low risk (some failures, but below threshold)
- `30-70`: Medium risk (approaching threshold)
- `70-100`: High risk (at or above threshold, may be locked)

## Integration Pattern

### 1. Login Flow Integration

In your bank application's login handler:

```python
# After authentication attempt
login_result = authenticate(username, password)
client_ip = get_client_ip(request)

# Send event to Auth Guard
response = requests.post(
    "http://defender-backend:9000/probe/login",
    json={
        "username": username,
        "ip": client_ip,
        "success": login_result.success
    }
)

auth_guard_result = response.json()

# Check Auth Guard action
if auth_guard_result["action"] == "lock":
    # Account/IP is locked - reject login
    return {"error": "Account temporarily locked due to suspicious activity"}
    
elif auth_guard_result["action"] == "challenge":
    # Require additional authentication
    return {"challenge_required": True, "type": "captcha"}
    
elif auth_guard_result["action"] == "monitor":
    # Log for monitoring but allow login
    log_security_event("elevated_risk", username, client_ip)
    
# Proceed with normal login flow
if login_result.success:
    return {"token": generate_token(username)}
else:
    return {"error": "Invalid credentials"}
```

### 2. Pre-Login Risk Check (Optional)

Before processing login, check risk score:

```python
# Check risk before authentication
risk_response = requests.get(
    "http://defender-backend:9000/authguard/risk",
    params={"username": username, "ip": client_ip}
)
risk = risk_response.json()

if risk["risk_score"] >= 70:
    # High risk - require additional verification
    return {"challenge_required": True}
```

## Example: cURL

### Report a failed login:

```bash
curl -X POST http://localhost:9000/probe/login \
  -H "Content-Type: application/json" \
  -d '{
    "username": "testuser",
    "ip": "192.168.1.1",
    "success": false
  }'
```

### Report a successful login:

```bash
curl -X POST http://localhost:9000/probe/login \
  -H "Content-Type: application/json" \
  -d '{
    "username": "testuser",
    "ip": "192.168.1.1",
    "success": true
  }'
```

### Simulate 6 failed logins (triggers lock):

```bash
for i in {1..6}; do
  curl -X POST http://localhost:9000/probe/login \
    -H "Content-Type: application/json" \
    -d "{
      \"username\": \"attacker\",
      \"ip\": \"10.0.0.1\",
      \"success\": false
    }"
  echo ""
done
```

**Expected:** After 5-6 attempts, response will include `"action": "lock"`

### List current locks:

```bash
curl http://localhost:9000/authguard/locks
```

### Unlock a username:

```bash
curl -X POST http://localhost:9000/authguard/unlock \
  -H "Content-Type: application/json" \
  -d '{
    "username": "attacker"
  }'
```

### Get risk score:

```bash
curl "http://localhost:9000/authguard/risk?username=testuser&ip=192.168.1.1"
```

## Redis Usage

The Auth Guard agent uses Redis with the following key patterns:

- `authguard:fail:{username}:{ip}` - Failed login counter (TTL: LOGIN_FAILS_WINDOW)
- `authguard:lock:username:{username}` - Username lock (TTL: 2 × LOGIN_FAILS_WINDOW)
- `authguard:lock:ip:{ip}` - IP lock (TTL: 2 × LOGIN_FAILS_WINDOW)
- `authguard:ips:{username}` - Recent IPs per username (TTL: 24 × LOGIN_FAILS_WINDOW)

## Lock Behavior

1. **Lock Creation**: When `LOGIN_MAX_FAILS` is exceeded, both the username and IP are locked
2. **Lock Duration**: Locks expire after `2 × LOGIN_FAILS_WINDOW` seconds (default: 20 minutes)
3. **Lock Scope**: Locks apply to both the specific username and the IP address
4. **Successful Login**: Resets the failure counter for that (username, IP) pair

## Security Alerts

When a lock is created, a security alert is automatically generated:

- **Agent**: `auth_guard_agent`
- **Rule**: `login_threshold_breach`
- **Severity**: `high`
- **Snippet**: Contains the failed login count

View alerts via:
```bash
curl http://localhost:9000/agents/status
```

## Performance Considerations

- **Latency**: Login probe typically responds in < 5ms
- **Redis Dependency**: Ensure Redis is highly available
- **Fail-Open vs Fail-Close**: Consider behavior when Auth Guard is unavailable
  - Fail-open: Allow logins if Auth Guard is down (less secure)
  - Fail-close: Reject logins if Auth Guard is down (more secure, may impact availability)

## Error Handling

If the Auth Guard agent is unavailable, the endpoint returns:

```json
{
  "detail": "Auth Guard agent not available"
}
```

Status code: `503 Service Unavailable`

Recommended handling:
1. Log the error
2. Decide on fail-open vs fail-close policy
3. Monitor agent health via `/health` endpoint

## Testing

Run unit tests:

```bash
cd defender/backend
pytest tests/test_auth_guard_agent.py -v
```

**Note**: Tests require Redis to be running. Use a test Redis instance (DB 1) to avoid conflicts.

## Best Practices

1. **Always call `/probe/login`** after every authentication attempt (success or failure)
2. **Respect the `action` field** - if `"lock"`, reject the login immediately
3. **Monitor risk scores** for proactive threat detection
4. **Regularly review locks** via `/authguard/locks` endpoint
5. **Set appropriate thresholds** based on your security requirements
6. **Use Redis persistence** in production to survive restarts

