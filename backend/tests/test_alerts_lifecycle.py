"""Tests for alerts lifecycle and export functionality."""

import pytest
from pathlib import Path
from datetime import datetime, timezone
import tempfile
import csv
from io import StringIO

from app.core.repository import SecurityAlertsRepository
from app.core.config import settings


@pytest.fixture
def temp_db(tmp_path):
    """Create a temporary database for testing."""
    db_path = tmp_path / "test_defender.db"
    return db_path


@pytest.fixture
def alerts_repo(temp_db):
    """Create an alerts repository for testing."""
    import app.core.repository
    original_path = settings.database_path
    settings.database_path = temp_db
    
    repo = SecurityAlertsRepository(temp_db)
    yield repo
    settings.database_path = original_path


def test_create_and_list_alerts(alerts_repo):
    """Test creating and listing alerts."""
    # Create some alerts
    for i in range(5):
        alerts_repo.create_alert(
            alert_id=f"alert-{i}",
            agent="waf_agent",
            rule="test_rule",
            severity="high" if i % 2 == 0 else "medium",
            source_ip=f"192.168.1.{i}",
            path="/api/test",
            snippet=f"Test alert {i}",
        )

    # List all alerts
    alerts, total = alerts_repo.list_alerts(limit=10)
    assert len(alerts) == 5
    assert total == 5


def test_pagination(alerts_repo):
    """Test pagination of alerts."""
    # Create 15 alerts
    for i in range(15):
        alerts_repo.create_alert(
            alert_id=f"alert-{i}",
            agent="waf_agent",
            rule="test_rule",
            severity="high",
            source_ip=f"192.168.1.{i}",
            path="/api/test",
            snippet=f"Test alert {i}",
        )

    # Get first page
    alerts_page1, total = alerts_repo.list_alerts(limit=10, offset=0)
    assert len(alerts_page1) == 10
    assert total == 15

    # Get second page
    alerts_page2, total = alerts_repo.list_alerts(limit=10, offset=10)
    assert len(alerts_page2) == 5
    assert total == 15


def test_filter_by_agent(alerts_repo):
    """Test filtering alerts by agent."""
    # Create alerts from different agents
    agents = ["waf_agent", "auth_guard_agent", "waf_agent"]
    for i, agent in enumerate(agents):
        alerts_repo.create_alert(
            alert_id=f"alert-{i}",
            agent=agent,
            rule="test_rule",
            severity="high",
            source_ip=f"192.168.1.{i}",
            path="/api/test",
            snippet=f"Test alert {i}",
        )

    # Filter by agent
    alerts, total = alerts_repo.list_alerts(limit=10, agent="waf_agent")
    assert len(alerts) == 2
    assert total == 2
    assert all(alert["agent"] == "waf_agent" for alert in alerts)


def test_filter_by_severity(alerts_repo):
    """Test filtering alerts by severity."""
    severities = ["high", "medium", "low", "high", "medium"]
    for i, severity in enumerate(severities):
        alerts_repo.create_alert(
            alert_id=f"alert-{i}",
            agent="waf_agent",
            rule="test_rule",
            severity=severity,
            source_ip=f"192.168.1.{i}",
            path="/api/test",
            snippet=f"Test alert {i}",
        )

    # Filter by severity
    alerts, total = alerts_repo.list_alerts(limit=10, severity="high")
    assert len(alerts) == 2
    assert total == 2
    assert all(alert["severity"] == "high" for alert in alerts)


def test_filter_by_acknowledged(alerts_repo):
    """Test filtering alerts by acknowledged status."""
    # Create alerts
    for i in range(5):
        alerts_repo.create_alert(
            alert_id=f"alert-{i}",
            agent="waf_agent",
            rule="test_rule",
            severity="high",
            source_ip=f"192.168.1.{i}",
            path="/api/test",
            snippet=f"Test alert {i}",
        )

    # Acknowledge some
    alerts_repo.acknowledge_alert("alert-0", "admin1")
    alerts_repo.acknowledge_alert("alert-1", "admin2")

    # Filter unacknowledged
    alerts, total = alerts_repo.list_alerts(limit=10, acknowledged=False)
    assert len(alerts) == 3
    assert total == 3
    assert all(not alert.get("acknowledged") for alert in alerts)

    # Filter acknowledged
    alerts, total = alerts_repo.list_alerts(limit=10, acknowledged=True)
    assert len(alerts) == 2
    assert total == 2
    assert all(alert.get("acknowledged") for alert in alerts)


def test_acknowledge_alert(alerts_repo):
    """Test acknowledging an alert."""
    # Create alert
    alerts_repo.create_alert(
        alert_id="alert-1",
        agent="waf_agent",
        rule="test_rule",
        severity="high",
        source_ip="192.168.1.1",
        path="/api/test",
        snippet="Test alert",
    )

    # Acknowledge
    success = alerts_repo.acknowledge_alert("alert-1", "admin_user")
    assert success is True

    # Verify
    alert = alerts_repo.get_alert("alert-1")
    assert alert is not None
    assert alert.get("acknowledged") == 1
    assert alert.get("acknowledged_by") == "admin_user"
    assert alert.get("acknowledged_at") is not None


def test_get_alert(alerts_repo):
    """Test getting a specific alert."""
    alerts_repo.create_alert(
        alert_id="alert-1",
        agent="waf_agent",
        rule="test_rule",
        severity="high",
        source_ip="192.168.1.1",
        path="/api/test",
        snippet="Test alert",
    )

    alert = alerts_repo.get_alert("alert-1")
    assert alert is not None
    assert alert["id"] == "alert-1"
    assert alert["agent"] == "waf_agent"
    assert alert["rule"] == "test_rule"
    assert alert["severity"] == "high"


def test_export_alerts_csv_format(alerts_repo):
    """Test that exported CSV has correct format."""
    # Create test alerts
    for i in range(3):
        alerts_repo.create_alert(
            alert_id=f"alert-{i}",
            agent="waf_agent",
            rule=f"rule_{i}",
            severity="high",
            source_ip=f"192.168.1.{i}",
            path=f"/api/test{i}",
            snippet=f"Test alert {i}",
        )

    # Acknowledge one
    alerts_repo.acknowledge_alert("alert-0", "admin1")

    # Get alerts for export
    alerts, _ = alerts_repo.list_alerts(limit=100)

    # Simulate CSV export
    output = StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "ID", "Agent", "Rule", "Severity", "Source IP", "Path",
        "Timestamp", "Acknowledged", "Acknowledged By", "Snippet"
    ])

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
            alert.get("snippet", "").replace("\n", " ")[:200],
        ])

    csv_content = output.getvalue()
    output.close()

    # Verify CSV format
    lines = csv_content.strip().split("\n")
    assert len(lines) == 4  # Header + 3 alerts

    # Verify header
    header = lines[0]
    assert "ID" in header
    assert "Agent" in header
    assert "Severity" in header

    # Verify data rows
    for i, line in enumerate(lines[1:], 1):
        row = line.split(",")
        assert len(row) >= 10  # At least 10 columns


def test_filter_by_time(alerts_repo):
    """Test filtering alerts by time."""
    from datetime import timedelta

    now = datetime.now(timezone.utc)

    # Create old alert
    old_time = (now - timedelta(hours=2)).isoformat()
    alerts_repo.create_alert(
        alert_id="alert-old",
        agent="waf_agent",
        rule="test_rule",
        severity="high",
        source_ip="192.168.1.1",
        path="/api/test",
        snippet="Old alert",
        timestamp=old_time,
    )

    # Create recent alert
    recent_time = (now - timedelta(minutes=30)).isoformat()
    alerts_repo.create_alert(
        alert_id="alert-recent",
        agent="waf_agent",
        rule="test_rule",
        severity="high",
        source_ip="192.168.1.2",
        path="/api/test",
        snippet="Recent alert",
        timestamp=recent_time,
    )

    # Filter by time (last hour)
    since = (now - timedelta(hours=1)).isoformat()
    alerts, total = alerts_repo.list_alerts(limit=10, since=since)
    assert total == 1
    assert alerts[0]["id"] == "alert-recent"

