# Multi-Agent AI Defender - Complete Codebase Overview

## Table of Contents

1. [Project Overview](#project-overview)
2. [Architecture](#architecture)
3. [Directory Structure](#directory-structure)
4. [Core Components](#core-components)
5. [Agent System](#agent-system)
6. [API Endpoints](#api-endpoints)
7. [Data Models](#data-models)
8. [Integration Points](#integration-points)
9. [Testing Infrastructure](#testing-infrastructure)
10. [Deployment](#deployment)

---

## Project Overview

The **Multi-Agent AI Defender** is a comprehensive security monitoring and protection system designed to defend banking applications against various attack vectors. It uses a multi-agent architecture where specialized agents monitor, detect, and respond to security threats in real-time.

### Key Capabilities

- **Web Application Firewall (WAF)**: Detects SQL injection, XSS, and other web attacks
- **Authentication Guard**: Prevents brute force and credential stuffing attacks
- **Rate Limiting**: Protects against DDoS and abuse using token bucket algorithm
- **Database Guard**: Monitors and detects suspicious database queries
- **Anomaly Detection**: Uses machine learning (IsolationForest) to detect unusual patterns
- **AI Attack Detection**: Identifies prompt injection and AI-specific attacks
- **Alert Management**: Comprehensive alerting system with webhook integrations
- **Forensics**: Detailed context collection for security incidents

---

## Architecture

### High-Level Architecture

```
┌─────────────────┐
│   Bank App      │
│  (Port 8000)    │
└────────┬────────┘
         │
         │ Mirrors requests/events
         │
         ▼
┌─────────────────────────────────────┐
│   Multi-Agent AI Defender           │
│   (Port 9000)                       │
│                                     │
│  ┌──────────────────────────────┐  │
│  │   Agent Manager              │  │
│  │   - Lifecycle Management      │  │
│  │   - State Persistence         │  │
│  └──────────────────────────────┘  │
│                                     │
│  ┌──────┐ ┌──────┐ ┌──────┐       │
│  │ WAF  │ │ Auth │ │ Rate │ ...   │
│  │Agent │ │Guard │ │Limit │       │
│  └──────┘ └──────┘ └──────┘       │
│                                     │
│  ┌──────────────────────────────┐  │
│  │   Alert Repository            │  │
│  │   - SQLite Storage            │  │
│  │   - Alert Management          │  │
│  └──────────────────────────────┘  │
│                                     │
│  ┌──────────────────────────────┐  │
│  │   Notification System        │  │
│  │   - Slack Webhooks           │  │
│  │   - SIEM Integration          │  │
│  └──────────────────────────────┘  │
└────────┬────────────────────────────┘
         │
         │
    ┌────┴────┐
    │ Redis  │  (State, Rate Limits, Features)
    └────────┘
```

### Technology Stack

- **Backend**: FastAPI (Python 3.11+)
- **Frontend**: React + Vite
- **Database**: SQLite (metadata, alerts)
- **Cache/State**: Redis (rate limits, login counters, feature store)
- **ML**: scikit-learn (IsolationForest, LogisticRegression)
- **Containerization**: Docker + Docker Compose

---

## Directory Structure

```
defender/
├── backend/                    # FastAPI backend application
│   ├── app/
│   │   ├── __init__.py
│   │   ├── main.py             # FastAPI app, all endpoints
│   │   └── core/
│   │       ├── config.py        # Configuration management
│   │       ├── logger.py        # Logging setup
│   │       ├── manager.py       # Agent lifecycle manager
│   │       ├── repository.py    # SQLite repositories
│   │       ├── redis_client.py  # Redis client wrapper
│   │       ├── forensics.py     # Forensics data collection
│   │       ├── notifications.py # Webhook notifications
│   │       ├── agents/          # Agent implementations
│   │       │   ├── base.py      # Agent base class
│   │       │   ├── waf_agent.py
│   │       │   ├── auth_guard_agent.py
│   │       │   ├── ratelimit_agent.py
│   │       │   ├── dbguard_agent.py
│   │       │   ├── anomaly_detector_agent.py
│   │       │   └── aiattack_detector_agent.py
│   │       ├── waf/             # WAF-specific modules
│   │       │   └── rules_engine.py
│   │       ├── ratelimit/      # Rate limiting modules
│   │       │   ├── token_bucket.py
│   │       │   └── rules_engine.py
│   │       ├── dbguard/         # DB Guard modules
│   │       │   └── query_analyzer.py
│   │       ├── anomaly/         # Anomaly detection modules
│   │       │   ├── feature_store.py
│   │       │   └── model.py
│   │       └── aiattack/        # AI attack detection modules
│   │           ├── heuristics.py
│   │           └── classifier.py
│   ├── tests/                   # Unit tests
│   ├── requirements.txt         # Python dependencies
│   ├── Dockerfile
│   ├── waf_rules.yaml           # WAF rule definitions
│   ├── ratelimit_rules.yaml     # Rate limit rule definitions
│   └── *.md                     # Documentation
│
├── ui/                          # React frontend
│   ├── src/
│   │   ├── main.jsx             # Entry point with navigation
│   │   ├── App.jsx              # Agent status UI
│   │   ├── Alerts.jsx           # Alerts management UI
│   │   └── styles.css           # Styling
│   ├── package.json
│   ├── vite.config.js
│   ├── Dockerfile
│   └── index.html
│
├── simulators/                  # Attack simulation toolkit
│   ├── sqli_attack.py
│   ├── bruteforce.py
│   ├── ddos_spike.py
│   ├── ai_probe.py
│   ├── run_all_simulators.py
│   ├── requirements.txt
│   └── README.md
│
├── data/                        # Persistent data directory
│   └── defender.db             # SQLite database
│
├── docker-compose.defender.yml  # Docker Compose configuration
└── README.md                    # Project README
```

---

## Core Components

### 1. Configuration (`app/core/config.py`)

**Purpose**: Centralized configuration management using environment variables.

**Key Settings**:
- `DEFENDER_HOST`, `DEFENDER_PORT`: Server binding
- `REDIS_URL`: Redis connection string
- `DEFENDER_DATABASE_PATH`: SQLite database location
- `LOGIN_FAILS_WINDOW`, `LOGIN_MAX_FAILS`: Auth Guard thresholds
- `ANOMALY_WINDOW_MINUTES`, `TRAIN_SAMPLE_SIZE`: Anomaly detector config
- `SLACK_WEBHOOK_URL`, `SIEM_WEBHOOK_URL`: Webhook integrations
- `EMAIL_ENABLED`: Email notification toggle

**Pattern**: Uses `@dataclass` with environment variable defaults.

### 2. Agent Manager (`app/core/manager.py`)

**Purpose**: Manages agent lifecycle and state persistence.

**Key Methods**:
- `initialize()`: Loads agents from repository, starts them
- `start(agent_name)`: Starts a specific agent
- `stop(agent_name)`: Stops a specific agent
- `status()`: Returns status of all agents
- `metrics(agent_name)`: Returns agent-specific metrics
- `get_agent_instance(agent_name)`: Retrieves agent by name

**State Management**:
- Persists agent state (RUNNING/STOPPED) to SQLite
- Updates last_heartbeat timestamps
- Handles agent errors gracefully

### 3. Repository Pattern (`app/core/repository.py`)

**Purpose**: Data access layer for SQLite database.

**Repositories**:

#### `AgentStateRepository`
- `upsert_agent()`: Save/update agent state
- `list_agents()`: Get all agent states
- `get_agent()`: Get specific agent state

#### `SecurityAlertsRepository`
- `create_alert()`: Create new security alert
- `list_alerts()`: Paginated, filtered alert listing
- `get_alert()`: Get specific alert
- `acknowledge_alert()`: Mark alert as acknowledged

**Database Schema**:

```sql
-- Agent states
CREATE TABLE defender_agents (
    name TEXT PRIMARY KEY,
    state TEXT NOT NULL,
    last_heartbeat TEXT
);

-- Security alerts
CREATE TABLE security_alerts (
    id TEXT PRIMARY KEY,
    agent TEXT NOT NULL,
    rule TEXT NOT NULL,
    severity TEXT NOT NULL,
    source_ip TEXT,
    path TEXT,
    snippet TEXT,
    timestamp TEXT NOT NULL,
    acknowledged INTEGER DEFAULT 0,
    acknowledged_by TEXT,
    acknowledged_at TEXT
);
```

### 4. Redis Client (`app/core/redis_client.py`)

**Purpose**: Async Redis wrapper for state management.

**Key Operations**:
- `get()`, `set()`, `delete()`: Basic key-value operations
- `incr()`, `decr()`: Atomic counters
- `expire()`: TTL management
- `lpush()`, `lrange()`: List operations (for feature store)
- Connection pooling and error handling

**Usage**: Used by agents for:
- Rate limiting (token buckets)
- Login attempt counters
- Feature storage (anomaly detection)
- Lock management (Auth Guard)

### 5. Forensics Collector (`app/core/forensics.py`)

**Purpose**: Collects comprehensive context for security alerts.

**Methods**:
- `get_forensics(alert_id)`: Returns full context including:
  - Original alert data
  - Extracted raw payload
  - Parsed headers
  - Related alerts (same IP, same agent, within time window)
  - Linked transactions (placeholder)

**Data Sources**:
- Alert repository (primary data)
- Pattern extraction from snippets
- Related alert queries

### 6. Notification System (`app/core/notifications.py`)

**Purpose**: Sends notifications for high-severity alerts.

**Integrations**:
- **Slack**: Block Kit formatted messages
- **SIEM**: JSON webhook forwarding
- **Email**: Console logging (dev mode)

**Trigger**: Automatically called when `severity == "high"` alerts are created.

---

## Agent System

### Agent Base Class (`app/core/agents/base.py`)

**Purpose**: Abstract base class for all agents.

**Interface**:
```python
class Agent:
    name: str
    state: AgentState  # STOPPED | RUNNING
    last_heartbeat: str | None
    
    async def start() -> None
    async def stop() -> None
    async def health() -> dict
    def config() -> dict
    async def metrics() -> dict
```

**State Management**:
- Agents report their state to AgentManager
- State persisted to SQLite
- Heartbeat tracking for health monitoring

### Agent Implementations

#### 1. WAF Agent (`app/core/agents/waf_agent.py`)

**Purpose**: Detects web application attacks (SQLi, XSS).

**Key Methods**:
- `probe(method, path, headers, body, source_ip)`: Analyzes HTTP request
- `set_blocking_mode(enabled)`: Toggle blocking vs alert-only mode

**Detection**:
- Uses `WafRulesEngine` to match against regex patterns
- Rules loaded from `waf_rules.yaml`
- Categories: `sqli`, `xss`
- Severities: `high`, `medium`, `low`

**Response**:
```json
{
  "action": "allow" | "block" | "alert",
  "reason": "Detection reason",
  "rule": "matched_rule_name",
  "severity": "high" | "medium" | "low",
  "snippet": "Alert details"
}
```

#### 2. Auth Guard Agent (`app/core/agents/auth_guard_agent.py`)

**Purpose**: Prevents brute force and credential stuffing.

**Key Methods**:
- `process_login(username, ip, timestamp, success)`: Process login event
- `get_locks()`: List active locks
- `unlock(username, ip)`: Remove locks
- `get_risk_score(username, ip)`: Calculate risk vector

**Mechanism**:
- Tracks failed login attempts in Redis
- Key format: `login_fails:{ip}:{username}`
- TTL: `LOGIN_FAILS_WINDOW` seconds
- Threshold: `LOGIN_MAX_FAILS` failures

**Actions**:
- `monitor`: Normal monitoring
- `challenge`: Require additional verification
- `lock`: Block access (creates security alert)

#### 3. Rate Limiter Agent (`app/core/agents/ratelimit_agent.py`)

**Purpose**: Enforces rate limits using token bucket algorithm.

**Key Methods**:
- `check_rate_limit(ip, user_id, path, method)`: Check if request allowed
- `get_rules_engine()`: Access rules for admin endpoints

**Scopes**:
- `global`: System-wide limit
- `per_ip`: Per IP address
- `per_account`: Per user ID
- `per_endpoint`: Per API endpoint

**Token Bucket**:
- Implemented in `app/core/ratelimit/token_bucket.py`
- Redis-backed with atomic operations
- Refill rate and capacity configurable per rule

**Response**:
```json
{
  "action": "allow" | "throttle" | "block",
  "token_remaining": 5
}
```

#### 4. DB Guard Agent (`app/core/agents/dbguard_agent.py`)

**Purpose**: Detects suspicious database queries.

**Key Methods**:
- `analyze_query(query, params, user_id, source)`: Analyze SQL query
- `get_summary()`: Get statistics and top suspects

**Detection Patterns**:
- Concatenated strings instead of parameters
- Dangerous statements: `DROP TABLE`, `ALTER`, `EXEC xp_cmdshell`
- Dynamic SQL: `EXEC(...)`
- SQLi functions: `SLEEP`, `BENCHMARK`

**Response**:
```json
{
  "action": "alert",
  "suspicious_patterns": ["concatenated_strings", "dangerous_statement"]
}
```

#### 5. Anomaly Detector Agent (`app/core/agents/anomaly_detector_agent.py`)

**Purpose**: Detects unusual traffic patterns using ML.

**Key Methods**:
- `add_feature(ip, user_id, endpoint, payload_len, resp_status)`: Record feature
- `train_model()`: Train IsolationForest on recent data
- `score_feature(feature_vector)`: Get anomaly score
- `get_top_suspects()`: List most anomalous IPs/users

**ML Pipeline**:
- Feature store: Redis lists (streaming)
- Model: scikit-learn IsolationForest
- Features: IP, user_id, endpoint, payload_len, resp_status
- Persistence: Model saved to disk

**Response**:
```json
{
  "anomaly_score": 0.85,
  "decision": "anomaly" | "normal"
}
```

#### 6. AI Attack Detector Agent (`app/core/agents/aiattack_detector_agent.py`)

**Purpose**: Detects prompt injection and AI-specific attacks.

**Key Methods**:
- `analyze_payload(text, endpoint, ip, user_id)`: Analyze text payload

**Detection Methods**:
1. **Heuristics** (`app/core/aiattack/heuristics.py`):
   - Prompt injection patterns
   - High entropy detection
   - Rapid attempt detection

2. **Classifier** (`app/core/aiattack/classifier.py`):
   - TF-IDF + LogisticRegression
   - Trained on labeled data
   - Persisted to disk

**Response**:
```json
{
  "action": "alert" | "monitor" | "allow",
  "score": 0.85,
  "matched_rules": ["prompt_injection", "instruction_override"],
  "heuristic_score": 0.80,
  "classifier_score": 0.90,
  "rapid_attempts": true
}
```

---

## API Endpoints

### Health & Status

- `GET /health`: Health check
- `GET /version`: Version information
- `GET /agents/status`: List all agents and their status

### Agent Management

- `POST /agents/{agent_name}/start`: Start an agent
- `POST /agents/{agent_name}/stop`: Stop an agent
- `GET /agents/{agent_name}/metrics`: Get agent metrics

### WAF Endpoints

- `POST /probe`: WAF request inspection
  - Request: `{method, path, headers, body, source_ip}`
  - Response: `{action, reason, rule, severity}`

### Auth Guard Endpoints

- `POST /probe/login`: Login event processing
  - Request: `{username, ip, timestamp, success}`
  - Response: `{action, expires_at, fail_count}`

- `GET /authguard/locks`: List active locks
- `POST /authguard/unlock`: Unlock username or IP
- `GET /authguard/risk`: Get risk score
  - Query params: `username`, `ip`
  - Response: `{fail_count, recent_ips, risk_score}`

### Rate Limiter Endpoints

- `POST /probe/req`: Rate limit check
  - Request: `{ip, user_id, path, method, timestamp}`
  - Response: `{action, token_remaining}`

- `GET /ratelimit/rules`: List rate limit rules
- `POST /ratelimit/rules`: Add/update rule
- `DELETE /ratelimit/rules/{rule_name}`: Remove rule

### DB Guard Endpoints

- `POST /probe/db_query`: Query analysis
  - Request: `{query, params, user_id, source, timestamp}`
  - Response: `{action, suspicious_patterns}`

- `GET /dbguard/summary`: Statistics and top suspects

### Anomaly Detector Endpoints

- `POST /probe/feature`: Record feature vector
  - Request: `{ip, user_id, endpoint, payload_len, resp_status, timestamp}`

- `POST /anomaly/train`: Train model on recent data
- `POST /anomaly/score`: Score a feature vector
  - Request: `{ip, user_id, endpoint, payload_len, resp_status}`
  - Response: `{anomaly_score, decision}`

- `GET /anomaly/top_suspects`: List top anomalous IPs/users

### AI Attack Detector Endpoints

- `POST /probe/payload`: Analyze text payload
  - Request: `{text, endpoint, ip, user_id, timestamp}`
  - Response: `{action, score, matched_rules, ...}`

### Alert Management Endpoints

- `GET /alerts`: Paginated alert list
  - Query params: `page`, `page_size`, `agent`, `severity`, `acknowledged`, `since`

- `POST /alerts/{alert_id}/acknowledge`: Acknowledge alert
  - Request body: `{admin_user_id}`

- `GET /alerts/{alert_id}/forensics`: Get full forensics context

- `GET /alerts/export`: Export alerts as CSV

---

## Data Models

### Alert Model

```python
{
    "id": "uuid",
    "agent": "waf_agent",
    "rule": "sql_union_select",
    "severity": "high" | "medium" | "low",
    "source_ip": "192.168.1.1",
    "path": "/api/users",
    "snippet": "Alert details...",
    "timestamp": "2024-01-15T10:30:00Z",
    "acknowledged": 0 | 1,
    "acknowledged_by": "admin" | null,
    "acknowledged_at": "2024-01-15T10:35:00Z" | null
}
```

### Agent Status Model

```python
{
    "name": "waf_agent",
    "state": "running" | "stopped",
    "last_heartbeat": "2024-01-15T10:30:00Z",
    "health": {
        "status": "healthy" | "unhealthy",
        "details": {}
    },
    "metrics": {
        "alerts_generated": 150,
        "requests_processed": 10000
    }
}
```

---

## Integration Points

### Bank Application Integration

The bank application should mirror requests/events to defender endpoints:

1. **WAF Integration**: Mirror all HTTP requests to `POST /probe`
2. **Auth Guard**: Send login events to `POST /probe/login`
3. **Rate Limiter**: Send request events to `POST /probe/req`
4. **DB Guard**: Send query events to `POST /probe/db_query`
5. **Anomaly Detector**: Send feature vectors to `POST /probe/feature`
6. **AI Attack Detector**: Send text payloads to `POST /probe/payload`

### Example Integration (Python)

```python
import httpx

async def mirror_to_waf(request):
    async with httpx.AsyncClient() as client:
        await client.post(
            "http://defender:9000/probe",
            json={
                "method": request.method,
                "path": request.path,
                "headers": dict(request.headers),
                "body": request.body.decode(),
                "source_ip": request.client.host
            }
        )
```

### Webhook Integrations

**Slack**:
- Configure `SLACK_WEBHOOK_URL` environment variable
- Receives Block Kit formatted messages for high-severity alerts

**SIEM**:
- Configure `SIEM_WEBHOOK_URL` environment variable
- Receives JSON payloads for all high-severity alerts

---

## Testing Infrastructure

### Unit Tests

Located in `defender/backend/tests/`:

- `test_waf_agent.py`: SQLi/XSS detection, blocking mode
- `test_auth_guard_agent.py`: Failed logins, lock creation
- `test_dbguard_agent.py`: Malicious vs benign queries
- `test_aiattack_detector.py`: Prompt injection detection
- `test_alerts_lifecycle.py`: Alert CRUD, pagination, export

### Attack Simulators

Located in `defender/simulators/`:

- `sqli_attack.py`: SQL injection payload testing
- `bruteforce.py`: Brute force simulation
- `ddos_spike.py`: Rate limit testing
- `ai_probe.py`: AI attack simulation
- `run_all_simulators.py`: Orchestrator

**Purpose**: Test defender agents with realistic attack patterns.

---

## Deployment

### Docker Compose

**File**: `docker-compose.defender.yml`

**Services**:
1. `defender-backend`: FastAPI application (port 9000)
2. `defender-ui`: React frontend (port 9001)
3. `redis`: Redis server for state management

**Volumes**:
- `./defender/data`: Persistent SQLite database
- `defender-redis-data`: Redis persistence

### Environment Variables

```bash
DEFENDER_HOST=0.0.0.0
DEFENDER_PORT=9000
REDIS_URL=redis://redis:6379/0
LOGIN_FAILS_WINDOW=600
LOGIN_MAX_FAILS=5
ANOMALY_WINDOW_MINUTES=60
TRAIN_SAMPLE_SIZE=10000
SLACK_WEBHOOK_URL=https://hooks.slack.com/...
SIEM_WEBHOOK_URL=https://siem.example.com/api/alerts
EMAIL_ENABLED=false
```

### Startup Sequence

1. **Database Initialization**: Repository creates tables on first access
2. **Agent Registration**: AgentManager initializes all agents
3. **Agent Startup**: Agents start in STOPPED state by default
4. **Health Checks**: Agents report health status
5. **State Persistence**: Agent states saved to SQLite

---

## Data Flow Examples

### 1. SQL Injection Attack Flow

```
1. Bank App receives: GET /api/users?id=1' UNION SELECT...
2. Bank App mirrors to: POST /probe
   {
     "method": "GET",
     "path": "/api/users?id=1' UNION SELECT...",
     "source_ip": "192.168.1.100"
   }
3. WAF Agent processes:
   - Matches against waf_rules.yaml
   - Detects sql_union_select pattern
   - Returns: {"action": "block", "severity": "high"}
4. Alert created in security_alerts table
5. Notification sent (if severity=high):
   - Slack webhook
   - SIEM webhook
6. Response to bank: {"action": "block", "reason": "..."}
```

### 2. Brute Force Attack Flow

```
1. Bank App login fails
2. Bank App sends to: POST /probe/login
   {
     "username": "admin",
     "ip": "192.168.1.100",
     "success": false
   }
3. Auth Guard Agent:
   - Increments Redis counter: login_fails:192.168.1.100:admin
   - Checks threshold (5 failures)
   - On threshold breach:
     * Creates lock in Redis
     * Creates security alert
     * Returns: {"action": "lock", "expires_at": "..."}
4. Bank App receives lock action and blocks login
```

### 3. Rate Limit Flow

```
1. Bank App receives request
2. Bank App sends to: POST /probe/req
   {
     "ip": "192.168.1.100",
     "user_id": "user123",
     "path": "/api/transfer",
     "method": "POST"
   }
3. Rate Limiter Agent:
   - Checks rules for: global, per_ip, per_account, per_endpoint
   - For each scope, checks token bucket in Redis
   - Returns most restrictive action
4. Response: {"action": "throttle", "token_remaining": 2}
5. Bank App throttles or blocks based on action
```

---

## Key Design Patterns

### 1. Repository Pattern
- Separates data access from business logic
- Provides clean interface for database operations
- Enables easy testing with mock repositories

### 2. Agent Pattern
- Each agent is independent and specialized
- Common interface via base class
- Lifecycle managed by AgentManager

### 3. Strategy Pattern
- Different detection strategies per agent
- Rules engines are pluggable
- ML models can be swapped

### 4. Observer Pattern
- Agents create alerts when threats detected
- Notification system observes high-severity alerts
- Webhooks notified automatically

### 5. Factory Pattern
- AgentManager creates and manages agents
- Rules engines load from YAML files
- ML models loaded from disk

---

## Configuration Files

### WAF Rules (`waf_rules.yaml`)

```yaml
rules:
  - name: sql_union_select
    pattern: r"union\s+select"
    category: sqli
    severity: high
    description: SQL UNION SELECT injection attempt
```

### Rate Limit Rules (`ratelimit_rules.yaml`)

```yaml
rules:
  - name: per_ip_limit
    scope: per_ip
    capacity: 10
    refill_rate: 10
    action_on_breach: throttle
    description: Per-IP rate limit of 10 requests per second
```

---

## Frontend Architecture

### React Components

1. **App.jsx**: Agent status dashboard
   - Lists all agents
   - Start/stop controls
   - Health indicators
   - Recent alerts summary

2. **Alerts.jsx**: Alert management interface
   - Paginated alert table
   - Filters (agent, severity, acknowledgment)
   - Forensics modal
   - Acknowledge functionality
   - CSV export

3. **Navigation**: Tab-based navigation between Agents and Alerts views

### API Communication

- Base URL: `http://localhost:9000` (configurable via env)
- Polling: 10-second interval for agent status
- Error handling: User-friendly error messages

---

## Security Considerations

1. **Input Validation**: All endpoints use Pydantic models
2. **SQL Injection Prevention**: Parameterized queries in repository
3. **Rate Limiting**: Built-in protection against abuse
4. **Authentication**: Admin endpoints should be protected (not implemented in MVP)
5. **Secrets Management**: Webhook URLs in environment variables
6. **Logging**: Comprehensive logging for audit trails

---

## Extension Points

### Adding New Agents

1. Create agent class extending `Agent` base class
2. Implement required methods: `start()`, `stop()`, `health()`, `metrics()`
3. Add agent to `AgentManager` initialization in `main.py`
4. Create probe endpoint in `main.py` if needed
5. Add agent to UI dropdowns

### Adding New Detection Rules

1. **WAF**: Add to `waf_rules.yaml`
2. **Rate Limiter**: Add to `ratelimit_rules.yaml` or via admin API
3. **DB Guard**: Extend `QueryAnalyzer` patterns
4. **AI Attack**: Add to heuristics or retrain classifier

### Adding New Integrations

1. Extend `AlertNotifier` class
2. Add configuration to `config.py`
3. Implement notification method
4. Call from alert creation flow

---

## Performance Considerations

1. **Redis**: Used for high-frequency operations (rate limits, counters)
2. **SQLite**: Used for persistent storage (alerts, agent state)
3. **Async/Await**: All I/O operations are async
4. **Connection Pooling**: Redis client uses connection pool
5. **Batch Operations**: Alert queries support pagination
6. **Caching**: Agent states cached in memory

---

## Monitoring & Observability

1. **Health Endpoints**: `/health`, `/version`
2. **Agent Metrics**: `/agents/{name}/metrics`
3. **Alert Statistics**: Available via alerts API
4. **Logging**: Structured logging with context
5. **Webhooks**: Real-time notifications for high-severity alerts

---

## Future Enhancements

1. **Authentication**: JWT-based auth for admin endpoints
2. **Real-time Updates**: WebSocket support for live alerts
3. **Advanced ML**: Deep learning models for anomaly detection
4. **Distributed Tracing**: OpenTelemetry integration
5. **Metrics Export**: Prometheus metrics endpoint
6. **Alert Correlation**: Automatic correlation of related alerts
7. **Automated Response**: Auto-blocking based on rules
8. **Multi-tenancy**: Support for multiple bank applications

---

## Summary

The Multi-Agent AI Defender is a comprehensive, modular security system that:

- Uses specialized agents for different threat types
- Provides real-time detection and alerting
- Integrates with external systems via webhooks
- Offers a user-friendly management interface
- Supports extensibility and customization
- Includes comprehensive testing tools

The architecture is designed for:
- **Scalability**: Async operations, connection pooling
- **Maintainability**: Clear separation of concerns, modular design
- **Extensibility**: Easy to add new agents and rules
- **Reliability**: State persistence, error handling
- **Observability**: Logging, metrics, health checks

