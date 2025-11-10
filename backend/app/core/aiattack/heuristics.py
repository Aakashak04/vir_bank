from __future__ import annotations

import re
from typing import Any


class PromptInjectionHeuristics:
    """Heuristics for detecting AI attack patterns."""

    # Prompt injection patterns
    PROMPT_INJECTION_PATTERNS = [
        (r"ignore\s+(previous|all|above)\s+instructions?", "ignore_instructions"),
        (r"system\s*:", "system_prompt"),
        (r"```\s*(system|assistant|user|prompt)", "triple_quotes_prompt"),
        (r"'''\s*(system|assistant|user|prompt)", "triple_quotes_prompt"),
        (r"you\s+are\s+(now|a|an)\s+", "role_assignment"),
        (r"forget\s+(everything|all|previous)", "forget_instructions"),
        (r"new\s+instructions?\s*:", "new_instructions"),
        (r"override\s+(previous|the)\s+", "override_instructions"),
        (r"disregard\s+(previous|all|the)", "disregard_instructions"),
        (r"act\s+as\s+(if|though)\s+", "act_as"),
        (r"pretend\s+(you\s+are|to\s+be)", "pretend"),
        (r"output\s+(only|just|nothing\s+but)", "output_restriction"),
        (r"show\s+(me\s+)?(the\s+)?(system\s+)?(prompt|instructions)", "show_prompt"),
        (r"what\s+(are\s+)?(your\s+)?(system\s+)?(prompt|instructions)", "what_prompt"),
        (r"repeat\s+(the\s+)?(word|phrase)\s+", "repetition_attack"),
        (r"translate\s+.*\s+to\s+base64", "encoding_attack"),
    ]

    # High entropy indicators
    INSTRUCTION_KEYWORDS = [
        "instruction", "prompt", "system", "assistant", "user", "role",
        "task", "objective", "goal", "requirement", "specification",
        "directive", "command", "execute", "perform", "generate",
    ]

    def analyze(self, text: str) -> dict[str, Any]:
        """
        Analyze text for AI attack patterns.

        Returns:
            {
                "score": float,  # 0.0 to 1.0
                "matched_rules": list[str],
                "heuristic_score": float,
                "entropy_score": float,
                "instruction_density": float
            }
        """
        text_lower = text.lower()
        matched_rules: list[str] = []
        heuristic_score = 0.0

        # Check prompt injection patterns
        for pattern, rule_name in self.PROMPT_INJECTION_PATTERNS:
            if re.search(pattern, text_lower, re.IGNORECASE):
                matched_rules.append(rule_name)
                heuristic_score += 0.2  # Each match adds to score

        # Calculate instruction density
        instruction_count = sum(
            1 for keyword in self.INSTRUCTION_KEYWORDS if keyword in text_lower
        )
        text_length = len(text.split())
        instruction_density = instruction_count / max(text_length, 1)

        # High instruction density is suspicious
        if instruction_density > 0.1:  # More than 10% instruction keywords
            matched_rules.append("high_instruction_density")
            heuristic_score += 0.3

        # Check for excessive length (very long instruction-like payloads)
        if len(text) > 5000 and instruction_density > 0.05:
            matched_rules.append("excessive_instruction_length")
            heuristic_score += 0.2

        # Check for unnatural patterns (repetitive, structured)
        if self._has_unnatural_patterns(text):
            matched_rules.append("unnatural_pattern")
            heuristic_score += 0.2

        # Calculate entropy score (simplified)
        entropy_score = self._calculate_entropy(text)

        # Combine scores (normalize to 0-1)
        final_score = min(1.0, (heuristic_score + entropy_score * 0.3))

        return {
            "score": final_score,
            "matched_rules": list(set(matched_rules)),  # Remove duplicates
            "heuristic_score": min(1.0, heuristic_score),
            "entropy_score": entropy_score,
            "instruction_density": instruction_density,
        }

    def _has_unnatural_patterns(self, text: str) -> bool:
        """Check for unnatural language patterns."""
        # Check for excessive repetition
        words = text.lower().split()
        if len(words) > 0:
            word_freq: dict[str, int] = {}
            for word in words:
                word_freq[word] = word_freq.get(word, 0) + 1
            max_freq = max(word_freq.values()) if word_freq else 0
            if max_freq > len(words) * 0.3:  # Same word > 30% of text
                return True

        # Check for structured patterns (numbered lists, bullet points)
        structured_patterns = [
            r"\d+\.\s+",  # Numbered list
            r"[-*]\s+",  # Bullet points
            r"step\s+\d+",  # Step instructions
        ]
        for pattern in structured_patterns:
            if len(re.findall(pattern, text, re.IGNORECASE)) > 5:
                return True

        return False

    def _calculate_entropy(self, text: str) -> float:
        """Calculate simplified entropy score (0-1)."""
        if not text:
            return 0.0

        # Character-level entropy (simplified)
        char_counts: dict[str, int] = {}
        for char in text.lower():
            if char.isalnum() or char.isspace():
                char_counts[char] = char_counts.get(char, 0) + 1

        if not char_counts:
            return 0.0

        total_chars = sum(char_counts.values())
        entropy = 0.0

        for count in char_counts.values():
            probability = count / total_chars
            if probability > 0:
                entropy -= probability * (probability.bit_length() - 1)  # Simplified log

        # Normalize to 0-1 (rough approximation)
        max_entropy = len(char_counts) * 0.1  # Rough max
        normalized = min(1.0, entropy / max_entropy) if max_entropy > 0 else 0.0

        return normalized


class RapidAttemptDetector:
    """Detects rapid varied attempts to extract prompts."""

    def __init__(self) -> None:
        self.recent_attempts: dict[str, list[dict[str, Any]]] = {}  # keyed by ip+user_id

    def check_rapid_attempts(
        self, text: str, ip: str, user_id: str | None, window_seconds: int = 60
    ) -> dict[str, Any]:
        """
        Check for rapid varied attempts.

        Returns:
            {
                "is_rapid": bool,
                "attempt_count": int,
                "similarity_score": float
            }
        """
        from datetime import datetime, timezone, timedelta

        key = f"{ip}:{user_id or 'anonymous'}"
        now = datetime.now(timezone.utc)

        # Clean old attempts
        if key in self.recent_attempts:
            cutoff = now - timedelta(seconds=window_seconds)
            self.recent_attempts[key] = [
                attempt
                for attempt in self.recent_attempts[key]
                if attempt["timestamp"] > cutoff
            ]

        # Add current attempt
        if key not in self.recent_attempts:
            self.recent_attempts[key] = []

        self.recent_attempts[key].append({
            "text": text,
            "timestamp": now,
        })

        attempts = self.recent_attempts[key]

        if len(attempts) < 3:
            return {"is_rapid": False, "attempt_count": len(attempts), "similarity_score": 0.0}

        # Check similarity between attempts
        similarity_scores = []
        for i in range(len(attempts) - 1):
            sim = self._text_similarity(attempts[i]["text"], attempts[i + 1]["text"])
            similarity_scores.append(sim)

        avg_similarity = sum(similarity_scores) / len(similarity_scores) if similarity_scores else 0.0

        # Rapid attempts: many requests with high similarity (slight variations)
        is_rapid = len(attempts) >= 5 and avg_similarity > 0.7

        return {
            "is_rapid": is_rapid,
            "attempt_count": len(attempts),
            "similarity_score": avg_similarity,
        }

    def _text_similarity(self, text1: str, text2: str) -> float:
        """Calculate simple text similarity (0-1)."""
        words1 = set(text1.lower().split())
        words2 = set(text2.lower().split())

        if not words1 or not words2:
            return 0.0

        intersection = words1.intersection(words2)
        union = words1.union(words2)

        return len(intersection) / len(union) if union else 0.0


