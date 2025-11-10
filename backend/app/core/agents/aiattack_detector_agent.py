from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from app.core.agents.base import Agent
from app.core.config import settings
from app.core.aiattack import AIAttackClassifier, PromptInjectionHeuristics, RapidAttemptDetector
from app.core.repository import SecurityAlertsRepository


class AIAttackDetectorAgent(Agent):
    """Agent that detects AI attacks and prompt injection attempts."""

    def __init__(self) -> None:
        super().__init__(
            name="aiattack_detector_agent",
            config={
                "description": "Detects AI attacks, prompt injection, and attempts to extract system prompts.",
                "capabilities": ["prompt-injection-detection", "ai-attack-detection"],
            },
        )
        self.heuristics = PromptInjectionHeuristics()
        self.rapid_detector = RapidAttemptDetector()
        self.classifier = AIAttackClassifier()
        self._detection_count = 0

    async def start(self) -> Any:
        """Start the AI Attack Detector agent."""
        from app.core.agents.base import AgentState

        # Try to load existing classifier
        self.classifier.load()

        self.state = AgentState.RUNNING
        self.last_heartbeat = datetime.now(timezone.utc)
        return self.state

    async def analyze_payload(
        self,
        text: str,
        endpoint: str,
        ip: str,
        user_id: str | None = None,
    ) -> dict[str, Any]:
        """
        Analyze payload for AI attack patterns.

        Returns:
            {
                "action": "alert" | "monitor" | "allow",
                "score": float,
                "matched_rules": list[str],
                "heuristic_score": float,
                "classifier_score": float | None
            }
        """
        self._detection_count += 1

        # Run heuristics
        heuristic_result = self.heuristics.analyze(text)

        # Check for rapid attempts
        rapid_result = self.rapid_detector.check_rapid_attempts(text, ip, user_id)

        # Run classifier if trained
        classifier_score = None
        if self.classifier.is_trained():
            try:
                prob, pred = self.classifier.predict(text)
                classifier_score = prob
            except Exception:
                pass

        # Combine scores
        final_score = heuristic_result["score"]

        # Boost score for rapid attempts
        if rapid_result["is_rapid"]:
            final_score = min(1.0, final_score + 0.3)
            heuristic_result["matched_rules"].append("rapid_attempts")

        # Use classifier score if available (weighted combination)
        if classifier_score is not None:
            final_score = (final_score * 0.6) + (classifier_score * 0.4)

        # Determine action
        if final_score >= 0.7:
            action = "alert"
        elif final_score >= 0.4:
            action = "monitor"
        else:
            action = "allow"

        # Create alert if action is alert
        if action == "alert":
            await self._create_alert(
                text=text,
                endpoint=endpoint,
                ip=ip,
                user_id=user_id,
                score=final_score,
                matched_rules=heuristic_result["matched_rules"],
            )

        return {
            "action": action,
            "score": final_score,
            "matched_rules": heuristic_result["matched_rules"],
            "heuristic_score": heuristic_result["heuristic_score"],
            "classifier_score": classifier_score,
            "rapid_attempts": rapid_result["is_rapid"],
        }

    async def _create_alert(
        self,
        text: str,
        endpoint: str,
        ip: str,
        user_id: str | None,
        score: float,
        matched_rules: list[str],
    ) -> None:
        """Create a security alert for detected AI attack."""
        alerts_repo = SecurityAlertsRepository(settings.database_path)
        alert_id = str(uuid.uuid4())

        # Truncate text for snippet
        text_snippet = text[:300] + "..." if len(text) > 300 else text

        snippet = f"AI Attack detected (score: {score:.4f})\n"
        snippet += f"Matched rules: {', '.join(matched_rules)}\n"
        snippet += f"IP: {ip}, Endpoint: {endpoint}\n"
        if user_id:
            snippet += f"User ID: {user_id}\n"
        snippet += f"Payload: {text_snippet}"

        alerts_repo.create_alert(
            alert_id=alert_id,
            agent="aiattack_detector_agent",
            rule="ai_attack",
            severity="high",
            source_ip=ip,
            path=endpoint,
            snippet=snippet,
            timestamp=datetime.now(timezone.utc).isoformat(),
        )

    def get_classifier(self) -> AIAttackClassifier:
        """Get the classifier instance."""
        return self.classifier

    async def config(self) -> dict[str, Any]:
        """Get agent configuration."""
        config = await super().config()
        config["classifier_trained"] = self.classifier.is_trained()
        config["detection_count"] = self._detection_count
        return config

    async def metrics(self) -> dict[str, Any]:
        """Get AI Attack Detector agent metrics."""
        from app.core.repository import SecurityAlertsRepository

        alerts_repo = SecurityAlertsRepository(settings.database_path)
        recent_alerts = alerts_repo.list_alerts(limit=10, agent=self.name)

        return {
            "classifier_trained": self.classifier.is_trained(),
            "detection_count": self._detection_count,
            "recent_alerts": len(recent_alerts),
        }


