from __future__ import annotations

import re
from typing import Any


class QueryAnalyzer:
    """Analyzes SQL queries for suspicious patterns."""

    # Patterns for dangerous statements
    DANGEROUS_PATTERNS = [
        (r"\bDROP\s+TABLE\b", "DROP TABLE statement"),
        (r"\bDROP\s+DATABASE\b", "DROP DATABASE statement"),
        (r"\bTRUNCATE\s+TABLE\b", "TRUNCATE TABLE statement"),
        (r"\bALTER\s+TABLE\b", "ALTER TABLE statement"),
        (r"\bALTER\s+DATABASE\b", "ALTER DATABASE statement"),
        (r"\bEXEC\s+xp_cmdshell\b", "xp_cmdshell execution"),
        (r"\bEXEC\s+sp_executesql\b", "sp_executesql execution"),
        (r"\bEXEC\s*\([^)]*\)", "Dynamic SQL execution"),
        (r"\bEXECUTE\s*\([^)]*\)", "Dynamic SQL execution"),
        (r"\bGRANT\s+.*\s+TO\b", "GRANT statement"),
        (r"\bREVOKE\s+.*\s+FROM\b", "REVOKE statement"),
        (r"\bCREATE\s+USER\b", "CREATE USER statement"),
        (r"\bDROP\s+USER\b", "DROP USER statement"),
    ]

    # Patterns for SQL injection indicators
    SQLI_PATTERNS = [
        (r"\bSLEEP\s*\(", "SLEEP function (time-based SQLi)"),
        (r"\bBENCHMARK\s*\(", "BENCHMARK function (time-based SQLi)"),
        (r"\bWAITFOR\s+DELAY\b", "WAITFOR DELAY (time-based SQLi)"),
        (r"\bPG_SLEEP\s*\(", "PostgreSQL SLEEP function"),
        (r"'\s*OR\s*'1'\s*=\s*'1", "SQL injection: OR 1=1"),
        (r"'\s*OR\s*1\s*=\s*1", "SQL injection: OR 1=1"),
        (r"UNION\s+SELECT", "SQL injection: UNION SELECT"),
        (r"';?\s*--", "SQL injection: comment termination"),
        (r"';?\s*/\*", "SQL injection: block comment"),
    ]

    # Patterns for string concatenation (potential SQLi)
    CONCATENATION_PATTERNS = [
        (r"\+.*['\"]", "String concatenation with quotes"),
        (r"CONCAT\s*\([^)]*['\"]", "CONCAT with string literals"),
        (r"'\s*\+\s*", "String concatenation operator"),
    ]

    # Patterns for parameterized query detection
    PARAMETERIZED_INDICATORS = [
        r"\?",
        r":\w+",
        r"@\w+",
        r"\$\d+",
    ]

    def analyze(self, query: str, params: dict[str, Any] | list[Any] | None = None) -> dict[str, Any]:
        """
        Analyze a SQL query for suspicious patterns.

        Returns:
            {
                "suspicious": bool,
                "reasons": list[str],
                "severity": "low" | "medium" | "high",
                "has_params": bool,
                "is_parameterized": bool
            }
        """
        query_upper = query.upper()
        query_normalized = " ".join(query.split())  # Normalize whitespace

        reasons: list[str] = []
        severity = "low"
        has_params = params is not None and len(params) > 0 if params else False

        # Check if query appears parameterized
        is_parameterized = self._is_parameterized(query)

        # Check for dangerous statements
        for pattern, description in self.DANGEROUS_PATTERNS:
            if re.search(pattern, query_upper, re.IGNORECASE):
                reasons.append(description)
                severity = "high"

        # Check for SQL injection patterns
        for pattern, description in self.SQLI_PATTERNS:
            if re.search(pattern, query_upper, re.IGNORECASE):
                reasons.append(description)
                if severity != "high":
                    severity = "high"

        # Check for string concatenation (especially if not parameterized)
        if not is_parameterized:
            for pattern, description in self.CONCATENATION_PATTERNS:
                if re.search(pattern, query_normalized, re.IGNORECASE):
                    reasons.append(f"{description} (not parameterized)")
                    if severity == "low":
                        severity = "medium"

        # Check for missing parameters when query has placeholders
        if not has_params and self._has_placeholders(query):
            reasons.append("Query has placeholders but no parameters provided")
            if severity == "low":
                severity = "medium"

        # Check for excessive string literals (potential injection)
        string_literal_count = len(re.findall(r"['\"][^'\"]*['\"]", query))
        if string_literal_count > 5 and not is_parameterized:
            reasons.append("Excessive string literals without parameterization")
            if severity == "low":
                severity = "medium"

        suspicious = len(reasons) > 0

        return {
            "suspicious": suspicious,
            "reasons": reasons,
            "severity": severity,
            "has_params": has_params,
            "is_parameterized": is_parameterized,
        }

    def _is_parameterized(self, query: str) -> bool:
        """Check if query appears to use parameterized queries."""
        for pattern in self.PARAMETERIZED_INDICATORS:
            if re.search(pattern, query):
                return True
        return False

    def _has_placeholders(self, query: str) -> bool:
        """Check if query has parameter placeholders."""
        # Common placeholder patterns
        placeholder_patterns = [
            r"\?",
            r":\w+",
            r"@\w+",
            r"\$\d+",
            r"%s",
            r"%d",
        ]
        for pattern in placeholder_patterns:
            if re.search(pattern, query):
                return True
        return False


