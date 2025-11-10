from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml


class WafRule:
    """Represents a single WAF detection rule."""

    def __init__(
        self,
        name: str,
        pattern: str,
        category: str,
        severity: str,
        description: str | None = None,
    ) -> None:
        self.name = name
        self.pattern = re.compile(pattern, re.IGNORECASE)
        self.category = category
        self.severity = severity
        self.description = description or ""

    def matches(self, text: str) -> tuple[bool, str | None]:
        """Check if the rule pattern matches the text. Returns (matched, matched_text)."""
        match = self.pattern.search(text)
        if match:
            # Extract a snippet around the match (up to 50 chars)
            start = max(0, match.start() - 25)
            end = min(len(text), match.end() + 25)
            snippet = text[start:end].strip()
            return True, snippet
        return False, None


class WafRulesEngine:
    """Loads and applies WAF detection rules from YAML configuration."""

    def __init__(self, rules_file: Path) -> None:
        self.rules_file = rules_file
        self.rules: list[WafRule] = []
        self._load_rules()

    def _load_rules(self) -> None:
        """Load rules from YAML file."""
        if not self.rules_file.exists():
            raise FileNotFoundError(f"WAF rules file not found: {self.rules_file}")

        with open(self.rules_file, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f)

        self.rules = []
        for rule_data in data.get("rules", []):
            rule = WafRule(
                name=rule_data["name"],
                pattern=rule_data["pattern"],
                category=rule_data.get("category", "unknown"),
                severity=rule_data.get("severity", "medium"),
                description=rule_data.get("description", ""),
            )
            self.rules.append(rule)

    def scan(self, text: str) -> list[tuple[WafRule, str]]:
        """
        Scan text against all rules. Returns list of (rule, snippet) tuples for matches.
        """
        matches: list[tuple[WafRule, str]] = []
        for rule in self.rules:
            matched, snippet = rule.matches(text)
            if matched and snippet:
                matches.append((rule, snippet))
        return matches

    def reload(self) -> None:
        """Reload rules from file."""
        self._load_rules()

