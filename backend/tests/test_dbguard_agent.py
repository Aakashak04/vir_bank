"""Unit tests for DB Guard agent query analysis."""

import pytest
from pathlib import Path
from datetime import datetime, timezone
import tempfile

from app.core.agents.dbguard_agent import DbGuardAgent
from app.core.repository import SecurityAlertsRepository
from app.core.config import settings


@pytest.fixture
def temp_db(tmp_path):
    """Create a temporary database for testing."""
    db_path = tmp_path / "test_defender.db"
    return db_path


@pytest.fixture
async def db_agent(temp_db):
    """Create a DB Guard agent instance for testing."""
    # Override database path for testing
    import app.core.repository
    original_path = settings.database_path
    settings.database_path = temp_db
    
    agent = DbGuardAgent()
    await agent.start()
    yield agent
    await agent.stop()
    settings.database_path = original_path


@pytest.mark.asyncio
async def test_benign_parameterized_query(db_agent):
    """Test that parameterized queries are allowed."""
    query = "SELECT * FROM users WHERE id = ? AND email = ?"
    params = [123, "user@example.com"]
    
    result = await db_agent.analyze_query(
        query=query,
        params=params,
        user_id="user123",
        source="/api/users",
    )
    
    assert result["action"] is None
    assert result["suspicious"] is False
    assert len(result["reasons"]) == 0


@pytest.mark.asyncio
async def test_benign_named_parameters(db_agent):
    """Test that queries with named parameters are allowed."""
    query = "SELECT * FROM accounts WHERE account_id = :account_id AND status = :status"
    params = {"account_id": 456, "status": "active"}
    
    result = await db_agent.analyze_query(
        query=query,
        params=params,
        user_id="user456",
        source="/api/accounts",
    )
    
    assert result["action"] is None
    assert result["suspicious"] is False


@pytest.mark.asyncio
async def test_drop_table_detection(db_agent, temp_db):
    """Test detection of DROP TABLE statement."""
    query = "DROP TABLE users"
    
    result = await db_agent.analyze_query(
        query=query,
        user_id="attacker",
        source="/api/admin",
    )
    
    assert result["action"] == "alert"
    assert result["suspicious"] is True
    assert "DROP TABLE statement" in result["reasons"]
    assert result["severity"] == "high"
    
    # Verify alert was created
    alerts_repo = SecurityAlertsRepository(temp_db)
    alerts = alerts_repo.list_alerts(limit=10, agent="dbguard_agent")
    assert len(alerts) > 0
    assert any("DROP TABLE" in alert.get("snippet", "") for alert in alerts)


@pytest.mark.asyncio
async def test_alter_table_detection(db_agent):
    """Test detection of ALTER TABLE statement."""
    query = "ALTER TABLE accounts ADD COLUMN balance DECIMAL(10,2)"
    
    result = await db_agent.analyze_query(
        query=query,
        user_id="admin",
        source="/api/admin",
    )
    
    assert result["action"] == "alert"
    assert result["suspicious"] is True
    assert "ALTER TABLE statement" in result["reasons"]


@pytest.mark.asyncio
async def test_xp_cmdshell_detection(db_agent):
    """Test detection of xp_cmdshell execution."""
    query = "EXEC xp_cmdshell 'dir C:\\'"
    
    result = await db_agent.analyze_query(
        query=query,
        user_id="attacker",
        source="/api/admin",
    )
    
    assert result["action"] == "alert"
    assert result["suspicious"] is True
    assert "xp_cmdshell execution" in result["reasons"]
    assert result["severity"] == "high"


@pytest.mark.asyncio
async def test_dynamic_sql_detection(db_agent):
    """Test detection of dynamic SQL execution."""
    query = "EXEC('SELECT * FROM users WHERE id = ' + @id)"
    
    result = await db_agent.analyze_query(
        query=query,
        user_id="user123",
        source="/api/users",
    )
    
    assert result["action"] == "alert"
    assert result["suspicious"] is True
    assert "Dynamic SQL execution" in result["reasons"]


@pytest.mark.asyncio
async def test_sqli_sleep_detection(db_agent):
    """Test detection of SLEEP function (SQL injection indicator)."""
    query = "SELECT * FROM users WHERE id = 1 AND SLEEP(5)"
    
    result = await db_agent.analyze_query(
        query=query,
        user_id="attacker",
        source="/api/users",
    )
    
    assert result["action"] == "alert"
    assert result["suspicious"] is True
    assert "SLEEP function" in result["reasons"]
    assert result["severity"] == "high"


@pytest.mark.asyncio
async def test_sqli_union_select_detection(db_agent):
    """Test detection of UNION SELECT (SQL injection indicator)."""
    query = "SELECT * FROM users WHERE id = 1 UNION SELECT * FROM passwords"
    
    result = await db_agent.analyze_query(
        query=query,
        user_id="attacker",
        source="/api/users",
    )
    
    assert result["action"] == "alert"
    assert result["suspicious"] is True
    assert "UNION SELECT" in result["reasons"]


@pytest.mark.asyncio
async def test_string_concatenation_detection(db_agent):
    """Test detection of string concatenation without parameters."""
    query = "SELECT * FROM users WHERE email = '" + user_email + "'"
    
    result = await db_agent.analyze_query(
        query=query,
        user_id="user123",
        source="/api/users",
    )
    
    assert result["action"] == "alert"
    assert result["suspicious"] is True
    # Should detect string concatenation
    assert any("concatenation" in reason.lower() for reason in result["reasons"])


@pytest.mark.asyncio
async def test_missing_parameters_detection(db_agent):
    """Test detection of queries with placeholders but no parameters."""
    query = "SELECT * FROM users WHERE id = ? AND status = ?"
    # No params provided
    
    result = await db_agent.analyze_query(
        query=query,
        params=None,
        user_id="user123",
        source="/api/users",
    )
    
    assert result["action"] == "alert"
    assert result["suspicious"] is True
    assert any("placeholders" in reason.lower() or "parameters" in reason.lower() for reason in result["reasons"])


@pytest.mark.asyncio
async def test_block_db_user_advisory(db_agent):
    """Test that block_db_user advisory is set for high-severity multiple reasons."""
    query = "DROP TABLE users; EXEC xp_cmdshell 'rm -rf /'"
    
    result = await db_agent.analyze_query(
        query=query,
        user_id="attacker",
        source="/api/admin",
    )
    
    assert result["action"] == "alert"
    assert result["suspicious"] is True
    assert result["severity"] == "high"
    assert len(result["reasons"]) > 1
    assert result.get("block_db_user") is True


@pytest.mark.asyncio
async def test_get_summary(db_agent, temp_db):
    """Test summary endpoint returns correct statistics."""
    # Create some suspicious queries
    malicious_queries = [
        "DROP TABLE users",
        "EXEC xp_cmdshell 'dir'",
        "SELECT * FROM users WHERE id = 1 OR 1=1",
    ]
    
    for query in malicious_queries:
        await db_agent.analyze_query(
            query=query,
            user_id="attacker1",
            source="/api/admin",
        )
    
    # Get summary
    summary = await db_agent.get_summary()
    
    assert summary["total_queries"] >= 3
    assert summary["suspicious_queries"] >= 3
    assert summary["total_alerts"] >= 3
    assert "severity_breakdown" in summary
    assert "top_suspect_users" in summary
    assert "top_suspect_sources" in summary
    assert "top_reasons" in summary
    
    # Check that attacker1 appears in top suspects
    top_users = summary["top_suspect_users"]
    assert any(user["user_id"] == "attacker1" for user in top_users)


@pytest.mark.asyncio
async def test_benign_complex_query(db_agent):
    """Test that complex but benign queries are allowed."""
    query = """
        SELECT u.id, u.name, a.balance, t.amount
        FROM users u
        JOIN accounts a ON u.id = a.user_id
        LEFT JOIN transactions t ON a.id = t.account_id
        WHERE u.status = ? AND a.balance > ?
        ORDER BY t.created_at DESC
        LIMIT ?
    """
    params = ["active", 1000, 10]
    
    result = await db_agent.analyze_query(
        query=query,
        params=params,
        user_id="user123",
        source="/api/reports",
    )
    
    assert result["action"] is None
    assert result["suspicious"] is False

