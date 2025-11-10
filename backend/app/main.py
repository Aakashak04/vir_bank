from typing import Any

from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from app.core.config import settings
from app.core.logger import configure_logging, get_logger
from app.core.manager import AgentManager, AgentNotFoundError
from app.core.repository import AgentStateRepository, SecurityAlertsRepository
from app.core.agents import AIAttackDetectorAgent, AnomalyDetectorAgent, AuthGuardAgent, DbGuardAgent, RateLimiterAgent, WafAgent

configure_logging()
logger = get_logger(__name__)

app = FastAPI(title="Multi-Agent AI Defender", version=settings.version)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.on_event("startup")
async def on_startup() -> None:
    repository = AgentStateRepository(settings.database_path)
    alerts_repo = SecurityAlertsRepository(settings.database_path)
    manager = AgentManager(
        agents=[WafAgent(), AuthGuardAgent(), RateLimiterAgent(), DbGuardAgent(), AnomalyDetectorAgent(), AIAttackDetectorAgent()],
        repository=repository,
    )
    await manager.initialize()
    app.state.agent_manager = manager
    app.state.alerts_repository = alerts_repo
    logger.info(
        "Starting Multi-Agent AI Defender backend",
        extra={"host": settings.host, "port": settings.port, "redis": settings.redis_url},
    )


def get_agent_manager() -> AgentManager:
    manager: AgentManager | None = getattr(app.state, "agent_manager", None)
    if manager is None:
        raise RuntimeError("Agent manager has not been initialized")
    return manager


def get_alerts_repository() -> SecurityAlertsRepository:
    repo: SecurityAlertsRepository | None = getattr(app.state, "alerts_repository", None)
    if repo is None:
        raise RuntimeError("Alerts repository has not been initialized")
    return repo


@app.get("/health")
async def health_check(manager: AgentManager = Depends(get_agent_manager)) -> dict[str, object]:
    summary = await manager.health_summary()
    return {"status": "ok", "agents": summary}


@app.get("/version")
async def version() -> dict[str, str]:
    return {"version": settings.version}


@app.get("/agents/status")
async def agents_status(
    manager: AgentManager = Depends(get_agent_manager),
    alerts_repo: SecurityAlertsRepository = Depends(get_alerts_repository),
) -> dict[str, object]:
    agents = await manager.list_agents()
    recent_alerts = alerts_repo.list_alerts(limit=10)
    return {
        "agents": agents,
        "recent_alerts": recent_alerts,
    }


@app.post("/agents/{agent_name}/start", status_code=status.HTTP_202_ACCEPTED)
async def start_agent(
    agent_name: str,
    manager: AgentManager = Depends(get_agent_manager),
) -> dict[str, object]:
    try:
        agent = await manager.start_agent(agent_name)
    except AgentNotFoundError:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found")
    return {"agent": agent}


@app.post("/agents/{agent_name}/stop", status_code=status.HTTP_202_ACCEPTED)
async def stop_agent(
    agent_name: str,
    manager: AgentManager = Depends(get_agent_manager),
) -> dict[str, object]:
    try:
        agent = await manager.stop_agent(agent_name)
    except AgentNotFoundError:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found")
    return {"agent": agent}


@app.get("/agents/{agent_name}/metrics")
async def agent_metrics(
    agent_name: str,
    manager: AgentManager = Depends(get_agent_manager),
) -> dict[str, object]:
    try:
        metrics = await manager.metrics(agent_name)
    except AgentNotFoundError:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found")
    return metrics


class ProbeRequest(BaseModel):
    """Request model for WAF probe endpoint."""

    method: str
    path: str
    headers: dict[str, str] | None = None
    body: str | None = None
    source_ip: str | None = None


@app.post("/probe")
async def waf_probe(
    request: ProbeRequest,
    manager: AgentManager = Depends(get_agent_manager),
    alerts_repo: SecurityAlertsRepository = Depends(get_alerts_repository),
) -> dict[str, object]:
    """
    WAF probe endpoint for inspecting HTTP requests.

    This endpoint is used by the bank application to mirror requests
    for security inspection. Returns an action (allow/block/alert) and reason.
    """
    import uuid
    from datetime import datetime, timezone

    try:
        waf_agent = manager.get_agent_instance("waf_agent")
    except AgentNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="WAF agent not available",
        )

    if not isinstance(waf_agent, WafAgent):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="WAF agent type mismatch",
        )

    # Probe the request
    result = await waf_agent.probe(
        method=request.method,
        path=request.path,
        headers=request.headers,
        body=request.body,
        source_ip=request.source_ip,
    )

    # If a threat was detected, create an alert
    if result["action"] in ("block", "alert") and result.get("reason"):
        alert_id = str(uuid.uuid4())
        timestamp = datetime.now(timezone.utc).isoformat()
        severity = result.get("severity", "medium")
        alerts_repo.create_alert(
            alert_id=alert_id,
            agent="waf_agent",
            rule=result.get("rule", "unknown"),
            severity=severity,
            source_ip=request.source_ip,
            path=request.path,
            snippet=result.get("snippet"),
            timestamp=timestamp,
        )
        
        # Trigger notification for high severity alerts
        if severity == "high":
            from app.core.notifications import AlertNotifier
            notifier = AlertNotifier()
            alert_data = {
                "id": alert_id,
                "agent": "waf_agent",
                "rule": result.get("rule", "unknown"),
                "severity": severity,
                "source_ip": request.source_ip,
                "path": request.path,
                "snippet": result.get("snippet"),
                "timestamp": timestamp,
            }
            await notifier.notify_high_severity(alert_data)
        
        logger.warning(
            "WAF threat detected",
            extra={
                "alert_id": alert_id,
                "action": result["action"],
                "rule": result.get("rule"),
                "path": request.path,
                "source_ip": request.source_ip,
            },
        )

    return {
        "action": result["action"],
        "reason": result.get("reason"),
    }


class LoginProbeRequest(BaseModel):
    """Request model for Auth Guard login probe endpoint."""

    username: str
    ip: str
    timestamp: str | None = None
    success: bool = True


@app.post("/probe/login")
async def auth_guard_login_probe(
    request: LoginProbeRequest,
    manager: AgentManager = Depends(get_agent_manager),
) -> dict[str, object]:
    """
    Auth Guard login probe endpoint.

    Accepts login events from the bank application and returns
    action (lock/challenge/monitor) if threshold breached.
    """
    try:
        auth_agent = manager.get_agent_instance("auth_guard_agent")
    except AgentNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Auth Guard agent not available",
        )

    if not isinstance(auth_agent, AuthGuardAgent):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Auth Guard agent type mismatch",
        )

    result = await auth_agent.process_login(
        username=request.username,
        ip=request.ip,
        timestamp=request.timestamp,
        success=request.success,
    )

    return {
        "action": result.get("action"),
        "expires_at": result.get("expires_at"),
        "fail_count": result.get("fail_count", 0),
    }


@app.get("/authguard/locks")
async def get_authguard_locks(
    manager: AgentManager = Depends(get_agent_manager),
) -> dict[str, object]:
    """Get all current authentication locks."""
    try:
        auth_agent = manager.get_agent_instance("auth_guard_agent")
    except AgentNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Auth Guard agent not available",
        )

    if not isinstance(auth_agent, AuthGuardAgent):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Auth Guard agent type mismatch",
        )

    locks = await auth_agent.get_locks()
    return {"locks": locks, "count": len(locks)}


class UnlockRequest(BaseModel):
    """Request model for unlock endpoint."""

    username: str | None = None
    ip: str | None = None


@app.post("/authguard/unlock")
async def unlock_authguard(
    request: UnlockRequest,
    manager: AgentManager = Depends(get_agent_manager),
) -> dict[str, object]:
    """Unlock a username or IP address."""
    if not request.username and not request.ip:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Either username or ip must be provided",
        )

    try:
        auth_agent = manager.get_agent_instance("auth_guard_agent")
    except AgentNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Auth Guard agent not available",
        )

    if not isinstance(auth_agent, AuthGuardAgent):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Auth Guard agent type mismatch",
        )

    unlocked = await auth_agent.unlock(username=request.username, ip=request.ip)
    return {
        "unlocked": unlocked,
        "username": request.username,
        "ip": request.ip,
    }


@app.get("/authguard/risk")
async def get_authguard_risk(
    username: str | None = None,
    ip: str | None = None,
    manager: AgentManager = Depends(get_agent_manager),
) -> dict[str, object]:
    """Get risk score for a username and/or IP address."""
    if not username and not ip:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Either username or ip must be provided",
        )

    try:
        auth_agent = manager.get_agent_instance("auth_guard_agent")
    except AgentNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Auth Guard agent not available",
        )

    if not isinstance(auth_agent, AuthGuardAgent):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Auth Guard agent type mismatch",
        )

    risk = await auth_agent.get_risk_score(username=username, ip=ip)
    return risk


class RateLimitProbeRequest(BaseModel):
    """Request model for Rate Limiter probe endpoint."""

    ip: str
    user_id: str | None = None
    path: str
    method: str
    timestamp: str | None = None


@app.post("/probe/req")
async def ratelimit_probe(
    request: RateLimitProbeRequest,
    manager: AgentManager = Depends(get_agent_manager),
) -> dict[str, object]:
    """
    Rate Limiter probe endpoint.

    Accepts request events and returns rate limit decision.
    """
    try:
        rate_agent = manager.get_agent_instance("ratelimit_agent")
    except AgentNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Rate Limiter agent not available",
        )

    if not isinstance(rate_agent, RateLimiterAgent):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Rate Limiter agent type mismatch",
        )

    result = await rate_agent.check_rate_limit(
        ip=request.ip,
        user_id=request.user_id,
        path=request.path,
        method=request.method,
    )

    return {
        "action": result["action"],
        "token_remaining": result["token_remaining"],
        "rule": result.get("rule"),
        "scope": result.get("scope"),
    }


@app.get("/ratelimit/rules")
async def get_ratelimit_rules(
    manager: AgentManager = Depends(get_agent_manager),
) -> dict[str, object]:
    """Get all rate limit rules."""
    try:
        rate_agent = manager.get_agent_instance("ratelimit_agent")
    except AgentNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Rate Limiter agent not available",
        )

    if not isinstance(rate_agent, RateLimiterAgent):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Rate Limiter agent type mismatch",
        )

    rules_engine = rate_agent.get_rules_engine()
    if not rules_engine:
        return {"rules": [], "count": 0}

    rules = rules_engine.get_all_rules()
    rules_data = [
        {
            "name": rule.name,
            "scope": rule.scope,
            "capacity": rule.capacity,
            "refill_rate": rule.refill_rate,
            "action_on_breach": rule.action_on_breach,
            "description": rule.description,
        }
        for rule in rules
    ]

    return {"rules": rules_data, "count": len(rules_data)}


class RateLimitRuleRequest(BaseModel):
    """Request model for adding/updating rate limit rules."""

    name: str
    scope: str
    capacity: int
    refill_rate: float
    action_on_breach: str = "throttle"
    description: str | None = None


@app.post("/ratelimit/rules")
async def add_ratelimit_rule(
    request: RateLimitRuleRequest,
    manager: AgentManager = Depends(get_agent_manager),
) -> dict[str, object]:
    """Add or update a rate limit rule at runtime."""
    try:
        rate_agent = manager.get_agent_instance("ratelimit_agent")
    except AgentNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Rate Limiter agent not available",
        )

    if not isinstance(rate_agent, RateLimiterAgent):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Rate Limiter agent type mismatch",
        )

    rules_engine = rate_agent.get_rules_engine()
    if not rules_engine:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Rules engine not initialized",
        )

    from app.core.ratelimit import RateLimitRule

    # Check if rule exists
    existing_rules = rules_engine.get_all_rules()
    rule_exists = any(r.name == request.name for r in existing_rules)

    if rule_exists:
        # Update existing rule
        updated = rules_engine.update_rule(
            request.name,
            scope=request.scope,
            capacity=request.capacity,
            refill_rate=request.refill_rate,
            action_on_breach=request.action_on_breach,
            description=request.description,
        )
        if not updated:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Failed to update rule",
            )
        return {"message": "Rule updated", "rule": request.name}
    else:
        # Add new rule
        new_rule = RateLimitRule(
            name=request.name,
            scope=request.scope,
            capacity=request.capacity,
            refill_rate=request.refill_rate,
            action_on_breach=request.action_on_breach,
            description=request.description,
        )
        rules_engine.add_rule(new_rule)
        return {"message": "Rule added", "rule": request.name}


@app.delete("/ratelimit/rules/{rule_name}")
async def delete_ratelimit_rule(
    rule_name: str,
    manager: AgentManager = Depends(get_agent_manager),
) -> dict[str, object]:
    """Delete a rate limit rule by name."""
    try:
        rate_agent = manager.get_agent_instance("ratelimit_agent")
    except AgentNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Rate Limiter agent not available",
        )

    if not isinstance(rate_agent, RateLimiterAgent):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Rate Limiter agent type mismatch",
        )

    rules_engine = rate_agent.get_rules_engine()
    if not rules_engine:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Rules engine not initialized",
        )

    removed = rules_engine.remove_rule(rule_name)
    if not removed:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Rule '{rule_name}' not found",
        )

    return {"message": "Rule deleted", "rule": rule_name}


class DbQueryProbeRequest(BaseModel):
    """Request model for DB Guard query probe endpoint."""

    query: str
    params: dict[str, Any] | list[Any] | None = None
    user_id: str | None = None
    source: str | None = None
    timestamp: str | None = None


@app.post("/probe/db_query")
async def dbguard_probe(
    request: DbQueryProbeRequest,
    manager: AgentManager = Depends(get_agent_manager),
) -> dict[str, object]:
    """
    DB Guard probe endpoint.

    Accepts database query events and analyzes them for suspicious patterns.
    """
    try:
        db_agent = manager.get_agent_instance("dbguard_agent")
    except AgentNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="DB Guard agent not available",
        )

    if not isinstance(db_agent, DbGuardAgent):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="DB Guard agent type mismatch",
        )

    result = await db_agent.analyze_query(
        query=request.query,
        params=request.params,
        user_id=request.user_id,
        source=request.source,
    )

    response: dict[str, object] = {
        "action": result.get("action"),
        "suspicious": result.get("suspicious", False),
        "reasons": result.get("reasons", []),
        "severity": result.get("severity", "low"),
    }

    # Include block_db_user advisory if flagged
    if result.get("block_db_user"):
        response["block_db_user"] = True

    return response


@app.get("/dbguard/summary")
async def get_dbguard_summary(
    manager: AgentManager = Depends(get_agent_manager),
) -> dict[str, object]:
    """Get DB Guard summary statistics and top suspects."""
    try:
        db_agent = manager.get_agent_instance("dbguard_agent")
    except AgentNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="DB Guard agent not available",
        )

    if not isinstance(db_agent, DbGuardAgent):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="DB Guard agent type mismatch",
        )

    summary = await db_agent.get_summary()
    return summary


class FeatureProbeRequest(BaseModel):
    """Request model for Anomaly Detector feature probe endpoint."""

    ip: str
    user_id: str | None = None
    endpoint: str
    payload_len: int
    resp_status: int
    timestamp: str | None = None


@app.post("/probe/feature")
async def anomaly_feature_probe(
    request: FeatureProbeRequest,
    manager: AgentManager = Depends(get_agent_manager),
) -> dict[str, object]:
    """
    Anomaly Detector feature probe endpoint.

    Accepts feature vectors from the bank application.
    """
    try:
        anomaly_agent = manager.get_agent_instance("anomaly_detector_agent")
    except AgentNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Anomaly Detector agent not available",
        )

    if not isinstance(anomaly_agent, AnomalyDetectorAgent):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Anomaly Detector agent type mismatch",
        )

    # Add feature to store
    await anomaly_agent.add_feature(
        ip=request.ip,
        user_id=request.user_id,
        endpoint=request.endpoint,
        payload_len=request.payload_len,
        resp_status=request.resp_status,
        timestamp=request.timestamp,
    )

    # Score the feature if model is trained
    score_result = await anomaly_agent.score_feature(
        ip=request.ip,
        user_id=request.user_id,
        endpoint=request.endpoint,
        payload_len=request.payload_len,
        resp_status=request.resp_status,
    )

    return {
        "feature_stored": True,
        "anomaly_score": score_result.get("anomaly_score"),
        "decision": score_result.get("decision"),
    }


@app.post("/anomaly/train")
async def train_anomaly_model(
    sample_size: int | None = None,
    manager: AgentManager = Depends(get_agent_manager),
) -> dict[str, object]:
    """Train the anomaly detection model on recent features."""
    try:
        anomaly_agent = manager.get_agent_instance("anomaly_detector_agent")
    except AgentNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Anomaly Detector agent not available",
        )

    if not isinstance(anomaly_agent, AnomalyDetectorAgent):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Anomaly Detector agent type mismatch",
        )

    try:
        result = await anomaly_agent.train_model(sample_size=sample_size)
        return {
            "status": "success",
            **result,
        }
    except ValueError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e),
        )


class ScoreRequest(BaseModel):
    """Request model for anomaly scoring."""

    ip: str
    user_id: str | None = None
    endpoint: str
    payload_len: int
    resp_status: int


@app.post("/anomaly/score")
async def score_anomaly(
    request: ScoreRequest,
    manager: AgentManager = Depends(get_agent_manager),
) -> dict[str, object]:
    """Score a feature vector for anomalies."""
    try:
        anomaly_agent = manager.get_agent_instance("anomaly_detector_agent")
    except AgentNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Anomaly Detector agent not available",
        )

    if not isinstance(anomaly_agent, AnomalyDetectorAgent):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Anomaly Detector agent type mismatch",
        )

    result = await anomaly_agent.score_feature(
        ip=request.ip,
        user_id=request.user_id,
        endpoint=request.endpoint,
        payload_len=request.payload_len,
        resp_status=request.resp_status,
    )

    return result


@app.get("/anomaly/top_suspects")
async def get_anomaly_top_suspects(
    limit: int = 20,
    manager: AgentManager = Depends(get_agent_manager),
) -> dict[str, object]:
    """Get top anomalous IPs and users."""
    try:
        anomaly_agent = manager.get_agent_instance("anomaly_detector_agent")
    except AgentNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Anomaly Detector agent not available",
        )

    if not isinstance(anomaly_agent, AnomalyDetectorAgent):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Anomaly Detector agent type mismatch",
        )

    result = await anomaly_agent.get_top_suspects(limit=limit)
    return result


class PayloadProbeRequest(BaseModel):
    """Request model for AI Attack Detector payload probe endpoint."""

    text: str
    endpoint: str
    ip: str
    user_id: str | None = None
    timestamp: str | None = None


@app.post("/probe/payload")
async def aiattack_payload_probe(
    request: PayloadProbeRequest,
    manager: AgentManager = Depends(get_agent_manager),
) -> dict[str, object]:
    """
    AI Attack Detector payload probe endpoint.

    Accepts text payloads and analyzes them for prompt injection and AI attack patterns.
    """
    try:
        aiattack_agent = manager.get_agent_instance("aiattack_detector_agent")
    except AgentNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="AI Attack Detector agent not available",
        )

    if not isinstance(aiattack_agent, AIAttackDetectorAgent):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="AI Attack Detector agent type mismatch",
        )

    result = await aiattack_agent.analyze_payload(
        text=request.text,
        endpoint=request.endpoint,
        ip=request.ip,
        user_id=request.user_id,
    )

    return {
        "action": result["action"],
        "score": result["score"],
        "matched_rules": result["matched_rules"],
        "heuristic_score": result.get("heuristic_score"),
        "classifier_score": result.get("classifier_score"),
        "rapid_attempts": result.get("rapid_attempts", False),
    }


@app.get("/alerts")
async def get_alerts(
    page: int = 1,
    page_size: int = 50,
    agent: str | None = None,
    severity: str | None = None,
    acknowledged: bool | None = None,
    since: str | None = None,
    alerts_repo: SecurityAlertsRepository = Depends(get_alerts_repository),
) -> dict[str, object]:
    """Get paginated list of security alerts."""
    offset = (page - 1) * page_size
    alerts, total_count = alerts_repo.list_alerts(
        limit=page_size,
        offset=offset,
        agent=agent,
        severity=severity,
        acknowledged=acknowledged,
        since=since,
    )

    return {
        "alerts": alerts,
        "pagination": {
            "page": page,
            "page_size": page_size,
            "total_count": total_count,
            "total_pages": (total_count + page_size - 1) // page_size,
        },
    }


class AcknowledgeRequest(BaseModel):
    """Request model for acknowledging an alert."""

    admin_user_id: str = "admin"


@app.post("/alerts/{alert_id}/acknowledge")
async def acknowledge_alert(
    alert_id: str,
    request: AcknowledgeRequest,
    alerts_repo: SecurityAlertsRepository = Depends(get_alerts_repository),
) -> dict[str, object]:
    """Acknowledge an alert."""
    success = alerts_repo.acknowledge_alert(alert_id, request.admin_user_id)
    if not success:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Alert not found",
        )
    return {"acknowledged": True, "alert_id": alert_id, "acknowledged_by": request.admin_user_id}


@app.get("/alerts/{alert_id}/forensics")
async def get_alert_forensics(
    alert_id: str,
    manager: AgentManager = Depends(get_agent_manager),
) -> dict[str, object]:
    """Get full forensics context for an alert."""
    from app.core.forensics import ForensicsCollector

    collector = ForensicsCollector()
    forensics = await collector.get_forensics(alert_id)

    if "error" in forensics:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=forensics["error"],
        )

    return forensics


@app.get("/alerts/export")
async def export_alerts_csv(
    agent: str | None = None,
    severity: str | None = None,
    since: str | None = None,
    alerts_repo: SecurityAlertsRepository = Depends(get_alerts_repository),
) -> Any:
    """Export alerts as CSV."""
    from fastapi.responses import Response
    import csv
    from io import StringIO

    alerts, _ = alerts_repo.list_alerts(
        limit=10000,  # Large limit for export
        offset=0,
        agent=agent,
        severity=severity,
        since=since,
    )

    output = StringIO()
    writer = csv.writer(output)

    # Write header
    writer.writerow([
        "ID", "Agent", "Rule", "Severity", "Source IP", "Path",
        "Timestamp", "Acknowledged", "Acknowledged By", "Snippet"
    ])

    # Write rows
    for alert in alerts:
        writer.writerow([
            alert.get("id"),
            alert.get("agent"),
            alert.get("rule"),
            alert.get("severity"),
            alert.get("source_ip"),
            alert.get("path"),
            alert.get("timestamp"),
            "Yes" if alert.get("acknowledged") else "No",
            alert.get("acknowledged_by", ""),
            alert.get("snippet", "").replace("\n", " ")[:200],  # Truncate snippet
        ])

    csv_content = output.getvalue()
    output.close()

    return Response(
        content=csv_content,
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=security_alerts.csv"},
    )


