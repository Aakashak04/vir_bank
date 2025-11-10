from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any


class AgentState(str, Enum):
    """Runtime state for defender agents."""

    STOPPED = "stopped"
    RUNNING = "running"


class Agent:
    """Base agent implementation with lifecycle hooks."""

    def __init__(self, name: str, config: dict[str, Any] | None = None) -> None:
        self.name = name
        self._config = config or {}
        self.state: AgentState = AgentState.STOPPED
        self.last_heartbeat: datetime | None = None

    @property
    def last_heartbeat_iso(self) -> str | None:
        return self.last_heartbeat.isoformat() if self.last_heartbeat else None

    def apply_state(self, state: str, last_heartbeat: str | None) -> None:
        self.state = AgentState(state)
        if last_heartbeat:
            self.last_heartbeat = datetime.fromisoformat(last_heartbeat)

    async def start(self) -> AgentState:
        self.state = AgentState.RUNNING
        self.last_heartbeat = datetime.now(timezone.utc)
        return self.state

    async def stop(self) -> AgentState:
        self.state = AgentState.STOPPED
        self.last_heartbeat = datetime.now(timezone.utc)
        return self.state

    async def health(self) -> dict[str, Any]:
        return {
            "status": self.state.value,
            "last_heartbeat": self.last_heartbeat_iso,
        }

    async def config(self) -> dict[str, Any]:
        return self._config

    async def metrics(self) -> dict[str, Any]:
        return {}


