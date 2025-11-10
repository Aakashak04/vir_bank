from __future__ import annotations

import asyncio
from typing import Any, Iterable

from app.core.agents import Agent, AgentState
from app.core.repository import AgentStateRepository


class AgentNotFoundError(KeyError):
    """Raised when an agent is not registered with the manager."""


class AgentManager:
    """Coordinates agent lifecycle and persistence."""

    def __init__(self, agents: Iterable[Agent], repository: AgentStateRepository) -> None:
        self._agents: dict[str, Agent] = {agent.name: agent for agent in agents}
        self.repository = repository

    async def initialize(self) -> None:
        stored_agents = {
            row["name"]: row for row in await asyncio.to_thread(self.repository.list_agents)
        }
        for agent in self._agents.values():
            if agent_record := stored_agents.get(agent.name):
                agent.apply_state(agent_record["state"], agent_record["last_heartbeat"])
            else:
                await asyncio.to_thread(
                    self.repository.upsert_agent,
                    agent.name,
                    agent.state.value,
                    agent.last_heartbeat_iso,
                )

    async def list_agents(self) -> list[dict[str, Any]]:
        response: list[dict[str, Any]] = []
        for agent in self._agents.values():
            health = await agent.health()
            config = await agent.config()
            response.append(
                {
                    "name": agent.name,
                    "state": agent.state.value,
                    "health": health,
                    "config": config,
                    "last_heartbeat": agent.last_heartbeat_iso,
                }
            )
        return response

    async def start_agent(self, name: str) -> dict[str, Any]:
        agent = self._get_agent(name)
        if agent.state != AgentState.RUNNING:
            await agent.start()
            await asyncio.to_thread(
                self.repository.upsert_agent,
                agent.name,
                agent.state.value,
                agent.last_heartbeat_iso,
            )
        return await self._serialize_agent(agent)

    async def stop_agent(self, name: str) -> dict[str, Any]:
        agent = self._get_agent(name)
        if agent.state != AgentState.STOPPED:
            await agent.stop()
            await asyncio.to_thread(
                self.repository.upsert_agent,
                agent.name,
                agent.state.value,
                agent.last_heartbeat_iso,
            )
        return await self._serialize_agent(agent)

    async def metrics(self, name: str) -> dict[str, Any]:
        agent = self._get_agent(name)
        metrics = await agent.metrics()
        return {"name": agent.name, "state": agent.state.value, "metrics": metrics}

    async def health_summary(self) -> dict[str, Any]:
        agents = await self.list_agents()
        running = sum(1 for agent in agents if agent["state"] == AgentState.RUNNING.value)
        return {"total_agents": len(agents), "running_agents": running}

    def get_agent_instance(self, name: str) -> Agent:
        """Get an agent instance by name. Raises AgentNotFoundError if not found."""
        return self._get_agent(name)

    def _get_agent(self, name: str) -> Agent:
        try:
            return self._agents[name]
        except KeyError as exc:
            raise AgentNotFoundError(name) from exc

    async def _serialize_agent(self, agent: Agent) -> dict[str, Any]:
        health = await agent.health()
        config = await agent.config()
        return {
            "name": agent.name,
            "state": agent.state.value,
            "health": health,
            "config": config,
            "last_heartbeat": agent.last_heartbeat_iso,
        }


