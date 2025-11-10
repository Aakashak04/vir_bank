# Rate Limiter Agent Implementation Summary

## Files Created/Modified

### Core Components

1. **`app/core/ratelimit/token_bucket.py`** (New)
   - `TokenBucket` class implementing token bucket algorithm
   - Redis-backed token storage with automatic refill
   - Methods: `consume()`, `get_tokens()`

2. **`app/core/ratelimit/rules_engine.py`** (New)
   - `RateLimitRule` class representing a rate limit rule
   - `RateLimitRulesEngine` class for loading and managing rules
   - Runtime rule management (add, update, remove)

3. **`app/core/ratelimit/__init__.py`** (New)
   - Module exports

4. **`app/core/agents/ratelimit_agent.py`** (New)
   - `RateLimiterAgent` implementation
   - Multi-scope rate limiting (global, per_ip, per_account, per_endpoint)
   - Automatic alert creation on breach

5. **`app/main.py`** (Updated)
   - Added `POST /probe/req` endpoint
   - Added `GET /ratelimit/rules` endpoint
   - Added `POST /ratelimit/rules` endpoint (add/update)
   - Added `DELETE /ratelimit/rules/{name}` endpoint

### Configuration

6. **`ratelimit_rules.yaml`** (New)
   - Default rate limit rules configuration
   - Scopes: global, per_ip, per_account, per_endpoint
   - Configurable capacity, refill_rate, and action_on_breach

### Testing

7. **`load_test_ratelimit.py`** (New)
   - Load test script simulating 500 req/s
   - Async HTTP client for concurrent requests
   - Statistics and reporting

## Redis Key Scheme

Token buckets are stored in Redis with the following key format:

- `rate:global` - Global rate limit bucket
- `rate:ip:{ip_address}` - Per-IP rate limit bucket
- `rate:account:{user_id}` - Per-account rate limit bucket
- `rate:endpoint:{normalized_path}` - Per-endpoint rate limit bucket

Each bucket stores JSON:
```json
{
  "tokens": 95,
  "last_refill": 1705312800.123
}
```

TTL is calculated as: `capacity / refill_rate + 60` seconds

## API Endpoints

### POST `/probe/req`
Check rate limits for a request.

**Request:**
```json
{
  "ip": "192.168.1.1",
  "user_id": "user123",
  "path": "/api/endpoint",
  "method": "GET",
  "timestamp": "2024-01-15T10:30:00Z"
}
```

**Response (allowed):**
```json
{
  "action": "allow",
  "token_remaining": 95,
  "rule": "per_ip_limit",
  "scope": "per_ip"
}
```

**Response (throttled):**
```json
{
  "action": "throttle",
  "token_remaining": 0,
  "rule": "per_ip_limit",
  "scope": "per_ip"
}
```

**Response (blocked):**
```json
{
  "action": "block",
  "token_remaining": 0,
  "rule": "strict_ip_limit",
  "scope": "per_ip"
}
```

### GET `/ratelimit/rules`
List all rate limit rules.

**Response:**
```json
{
  "rules": [
    {
      "name": "per_ip_limit",
      "scope": "per_ip",
      "capacity": 100,
      "refill_rate": 10.0,
      "action_on_breach": "throttle",
      "description": "Per-IP rate limit"
    }
  ],
  "count": 1
}
```

### POST `/ratelimit/rules`
Add or update a rate limit rule.

**Request:**
```json
{
  "name": "custom_limit",
  "scope": "per_ip",
  "capacity": 50,
  "refill_rate": 5.0,
  "action_on_breach": "block",
  "description": "Custom rate limit"
}
```

### DELETE `/ratelimit/rules/{name}`
Delete a rate limit rule.

## Rate Limit Rules YAML Format

```yaml
rules:
  - name: per_ip_limit
    scope: per_ip
    capacity: 100          # Maximum tokens (burst capacity)
    refill_rate: 10.0     # Tokens per second
    action_on_breach: throttle  # or "block"
    description: "Per-IP rate limit"
```

**Scopes:**
- `global` - Applies to all requests
- `per_ip` - Per IP address (requires `ip` in request)
- `per_account` - Per user account (requires `user_id` in request)
- `per_endpoint` - Per API endpoint (requires `path` in request)

## Token Bucket Algorithm

1. **Initialization**: Bucket starts with `capacity` tokens
2. **Consumption**: Each request consumes 1 token
3. **Refill**: Tokens refill at `refill_rate` tokens per second
4. **Decision**:
   - If tokens available → `action: "allow"`
   - If no tokens → `action: "throttle"` or `"block"` (based on rule)

## Load Test Script

Run the load test:

```bash
cd defender/backend
python load_test_ratelimit.py [rps] [duration] [ip] [user_id]
```

**Example: Simulate 500 req/s for 10 seconds:**
```bash
python load_test_ratelimit.py 500 10 192.168.1.100
```

**Expected output:**
- Shows requests sent, allowed, throttled, blocked
- Demonstrates throttling occurs when rate limit exceeded
- Sample responses showing token counts

## Features Implemented

✅ POST `/probe/req` endpoint with request tracking  
✅ Token-bucket algorithm in Redis  
✅ Configurable rules from `ratelimit_rules.yaml`  
✅ Multiple scopes: global, per_ip, per_account, per_endpoint  
✅ Action response: `allow` | `throttle` | `block`  
✅ Token remaining count in response  
✅ Security alert creation on throttle/block  
✅ Admin endpoints: GET/POST/DELETE `/ratelimit/rules`  
✅ Runtime rule management  
✅ Load test script for 500 req/s simulation  

## Integration Example

```python
# In your bank application
response = requests.post(
    "http://defender-backend:9000/probe/req",
    json={
        "ip": client_ip,
        "user_id": user_id,
        "path": request.path,
        "method": request.method
    }
)

result = response.json()
if result["action"] == "block":
    return {"error": "Rate limit exceeded - blocked"}
elif result["action"] == "throttle":
    return {"error": "Rate limit exceeded - throttled"}, 429
# Proceed with request
```

## Security Alerts

When rate limit is breached, an alert is created:

- **Agent**: `ratelimit_agent`
- **Rule**: Rule name that was breached
- **Severity**: `high` for block, `medium` for throttle
- **Snippet**: Contains rule name, scope, tokens remaining

View via: `GET /agents/status`

