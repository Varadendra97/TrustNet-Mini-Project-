"""Request-monitoring policy for excluding routine dashboard polling noise."""

from __future__ import annotations

import re

# These read-only endpoints are refreshed on short intervals by dashboard pages.
# Counting them as user traffic can make the dashboard's own polling look like
# a high request rate. Mutating requests and unlisted GET endpoints are still
# monitored normally.
_DASHBOARD_POLL_PATHS = frozenset({
    "/api/health",
    "/api/live-threat",
    "/api/dashboard/summary",
    "/api/network/topology",
    "/api/network/events",
    "/api/network/volume",
    "/api/network/anomalies",
    "/api/incidents",
    "/api/devices",
    "/api/agents/activity",
    "/api/agents/learning",
    "/api/notifications/unread-count",
    "/api/notifications",
    "/api/auth/me",
    "/api/auth/events",
    "/api/demo/account",
    "/api/agents/autonomy",
    "/api/risk-policy",
    "/api/assets",
    "/api/account-restrictions",
    "/api/audit/verify",
    "/api/attack-chain/status",
    "/api/baselines",
})
_DASHBOARD_POLL_PATTERNS = (
    re.compile(r"/api/devices/[^/]+"),
    re.compile(r"/api/risk/[^/]+"),
    re.compile(r"/api/incidents/[^/]+/(?:events|agent)"),
)


def should_record_request(method: str, path: str) -> bool:
    """Exclude preflights and known GET dashboard polls; monitor other requests."""
    normalized_method = method.upper()
    normalized_path = path.rstrip("/") or "/"
    if normalized_method == "OPTIONS":
        return False
    if normalized_method == "GET" and (
        normalized_path in _DASHBOARD_POLL_PATHS
        or any(pattern.fullmatch(normalized_path) for pattern in _DASHBOARD_POLL_PATTERNS)
    ):
        return False
    return True
