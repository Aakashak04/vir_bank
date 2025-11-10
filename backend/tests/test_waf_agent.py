"""Unit tests for WAF agent probe functionality."""

import pytest
from pathlib import Path
from datetime import datetime, timezone
import tempfile
import yaml

from app.core.agents.waf_agent import WafAgent
from app.core.repository import SecurityAlertsRepository
from app.core.config import settings


@pytest.fixture
def temp_rules_file(tmp_path):
    """Create a temporary WAF rules file for testing."""
    rules_file = tmp_path / "waf_rules.yaml"
    rules = {
        "rules": [
            {
                "name": "sql_union_select",
                "pattern": r"union\s+select",
                "category": "sqli",
                "severity": "high",
                "description": "SQL UNION SELECT injection attempt",
            },
            {
                "name": "sql_or_1_equals_1",
                "pattern": r"or\s+1\s*=\s*1",
                "category": "sqli",
                "severity": "high",
                "description": "SQL OR 1=1 injection attempt",
            },
            {
                "name": "xss_script_tag",
                "pattern": r"<script",
                "category": "xss",
                "severity": "high",
                "description": "XSS script tag injection",
            },
        ]
    }
    with open(rules_file, "w", encoding="utf-8") as f:
        yaml.safe_dump(rules, f)
    return rules_file


@pytest.fixture
def temp_db(tmp_path):
    """Create a temporary database for testing."""
    db_path = tmp_path / "test_defender.db"
    return db_path


@pytest.fixture
async def waf_agent(temp_rules_file):
    """Create a WAF agent instance for testing."""
    agent = WafAgent(rules_file=temp_rules_file)
    await agent.start()
    return agent


@pytest.mark.asyncio
async def test_waf_probe_clean_request(waf_agent):
    """Test that a clean request is allowed."""
    result = await waf_agent.probe(
        method="GET",
        path="/api/users",
        headers={"User-Agent": "Mozilla/5.0"},
        body='{"username": "test"}',
        source_ip="192.168.1.1",
    )
    assert result["action"] == "allow"
    assert result["reason"] is None


@pytest.mark.asyncio
async def test_waf_probe_sqli_union_select(waf_agent):
    """Test detection of SQL UNION SELECT injection."""
    result = await waf_agent.probe(
        method="GET",
        path="/api/users?id=1",
        headers={},
        body="id=1 UNION SELECT * FROM users",
        source_ip="192.168.1.100",
    )
    assert result["action"] == "alert"  # Not in blocking mode
    assert result["reason"] is not None
    assert "SQLI" in result["reason"] or "sqli" in result["reason"].lower()
    assert result["rule"] == "sql_union_select"
    assert result["severity"] == "high"


@pytest.mark.asyncio
async def test_waf_probe_sqli_or_1_equals_1(waf_agent):
    """Test detection of SQL OR 1=1 injection."""
    result = await waf_agent.probe(
        method="POST",
        path="/api/login",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        body="username=admin&password=' OR 1=1 --",
        source_ip="10.0.0.1",
    )
    assert result["action"] == "alert"
    assert result["reason"] is not None
    assert "SQLI" in result["reason"] or "sqli" in result["reason"].lower()
    assert result["rule"] == "sql_or_1_equals_1"
    assert "snippet" in result


@pytest.mark.asyncio
async def test_waf_probe_xss_script_tag(waf_agent):
    """Test detection of XSS script tag."""
    result = await waf_agent.probe(
        method="POST",
        path="/api/comment",
        headers={},
        body='{"comment": "<script>alert(1)</script>"}',
        source_ip="172.16.0.1",
    )
    assert result["action"] == "alert"
    assert result["reason"] is not None
    assert "XSS" in result["reason"] or "xss" in result["reason"].lower()
    assert result["rule"] == "xss_script_tag"


@pytest.mark.asyncio
async def test_waf_blocking_mode(waf_agent):
    """Test that blocking mode returns 'block' action."""
    waf_agent.set_blocking_mode(True)
    
    result = await waf_agent.probe(
        method="GET",
        path="/api/users",
        body="id=1 UNION SELECT * FROM users",
        source_ip="192.168.1.100",
    )
    assert result["action"] == "block"
    assert result["reason"] is not None
    
    # Reset blocking mode
    waf_agent.set_blocking_mode(False)


@pytest.mark.asyncio
async def test_waf_alert_creation(temp_db, temp_rules_file):
    """Test that alerts are created in the database when threats are detected."""
    alerts_repo = SecurityAlertsRepository(temp_db)
    agent = WafAgent(rules_file=temp_rules_file)
    await agent.start()
    
    # Probe with SQL injection
    result = await agent.probe(
        method="POST",
        path="/api/login",
        body="username=admin&password=' OR '1'='1",
        source_ip="192.168.1.50",
    )
    
    assert result["action"] in ("alert", "block")
    
    # Manually create alert (normally done by the API endpoint)
    import uuid
    alerts_repo.create_alert(
        alert_id=str(uuid.uuid4()),
        agent="waf_agent",
        rule=result["rule"],
        severity=result["severity"],
        source_ip="192.168.1.50",
        path="/api/login",
        snippet=result.get("snippet"),
    )
    
    # Verify alert was created
    alerts = alerts_repo.list_alerts(limit=10)
    assert len(alerts) == 1
    assert alerts[0]["agent"] == "waf_agent"
    assert alerts[0]["rule"] == result["rule"]
    assert alerts[0]["severity"] == result["severity"]
    assert alerts[0]["source_ip"] == "192.168.1.50"
    assert alerts[0]["path"] == "/api/login"


@pytest.mark.asyncio
async def test_waf_multiple_detections(waf_agent):
    """Test that the first match is returned when multiple patterns match."""
    # This request contains both SQLi and XSS
    result = await waf_agent.probe(
        method="POST",
        path="/api/comment",
        body='{"comment": "<script>alert(1)</script> UNION SELECT * FROM users"}',
        source_ip="192.168.1.1",
    )
    # Should detect one of them (first match)
    assert result["action"] in ("alert", "block")
    assert result["reason"] is not None
    assert result["rule"] in ("xss_script_tag", "sql_union_select")


@pytest.mark.asyncio
async def test_waf_config_includes_blocking_mode(waf_agent):
    """Test that agent config includes blocking mode status."""
    config = await waf_agent.config()
    assert "blocking_mode" in config
    assert isinstance(config["blocking_mode"], bool)
    assert "rules_file" in config
    assert "rules_loaded" in config

