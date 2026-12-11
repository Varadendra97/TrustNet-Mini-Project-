"""Specialized Threat Intelligence Agent (read-only, local IOCs only).

Analyzes ``known_bad_indicators`` and available incident/event threat
evidence to provide IOC matching and local threat-context enrichment.
External threat-intelligence feeds are intentionally out of scope.
"""

from __future__ import annotations

import ipaddress
import re
import sqlite3
from typing import Any

from agents import investigator
from agents.hybrid_rag import retrieve_context
from agents.learning import _normalize_indicator_value
from models.database import get_readonly_connection

_IP_TOKEN_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _safe_load_indicators() -> list[dict[str, Any]]:
    connection = get_readonly_connection()
    try:
        rows = connection.execute(
            "SELECT indicator_type, indicator_value, incident_id, created_at FROM known_bad_indicators"
        ).fetchall()
        return [dict(r) for r in rows]
    except sqlite3.OperationalError:
        return []
    finally:
        connection.close()


def _extract_ips_from_evidence(evidence: list[Any]) -> set[str]:
    found: set[str] = set()
    for item in evidence:
        for match in _IP_TOKEN_RE.findall(str(item or "")):
            try:
                ipaddress.ip_address(match)
                found.add(_normalize_indicator_value("ip", match))
            except ValueError:
                continue
    return found


def analyze_threat_intel(incident: dict[str, Any], *, window_minutes: int = 60) -> dict[str, Any]:
    """Match incident/event observables against ``known_bad_indicators`` and enrich local threat context."""
    user_id = str(incident.get("user_id") or "").strip()
    device_id = str(incident.get("device_id") or "").strip()
    tools = investigator.EvidenceTools(incident)

    attempts = tools.login_attempts(window_minutes) if user_id else []
    events = tools.user_events(window_minutes, limit=100) if user_id else []
    evidence = incident.get("evidence") or []

    observed_ips: set[str] = _extract_ips_from_evidence(evidence)
    for attempt in attempts:
        if attempt.get("ip"):
            observed_ips.add(_normalize_indicator_value("ip", attempt["ip"]))
    for event in events:
        if event.get("ip_address"):
            observed_ips.add(_normalize_indicator_value("ip", event["ip_address"]))
    observed_ips.discard("")

    observed_indicators: dict[str, set[str]] = {
        "ip": observed_ips,
        "device": {device_id} if device_id else set(),
        "user": {user_id} if user_id else set(),
    }

    stored_iocs = _safe_load_indicators()
    matched_iocs: list[dict[str, Any]] = []
    for row in stored_iocs:
        itype = str(row.get("indicator_type") or "").strip().lower()
        ival = _normalize_indicator_value(itype, row.get("indicator_value"))
        if itype in observed_indicators and ival in observed_indicators[itype]:
            matched_iocs.append({
                "indicator_type": itype,
                "indicator_value": ival,
                "source_incident_id": row.get("incident_id"),
                "created_at": row.get("created_at"),
            })

    risk_indicators = sorted({
        str(ind)
        for ev in events
        for ind in (ev.get("risk_indicators") or [])
        if ind
    })

    # Local threat context enrichment
    categories: set[str] = set()
    evidence_blob = " ".join(str(x).lower() for x in evidence)
    if any(m["indicator_type"] == "ip" for m in matched_iocs):
        categories.add("known_bad_ip_reuse")
    if any(m["indicator_type"] == "device" for m in matched_iocs):
        categories.add("known_bad_device_reuse")
    if "brute" in evidence_blob or "failed login" in evidence_blob:
        categories.add("credential_access")
    if any(k in evidence_blob for k in ("export", "download", "exfil", "hr", "finance-db", "admin-db")):
        categories.add("potential_exfiltration")
    for ind in risk_indicators:
        categories.add(f"indicator:{ind}")

    try:
        rag_result = retrieve_context(
            incident,
            limit=5,
            source_types={"known_bad_indicator", "playbook", "incident"},
        )
    except Exception:
        rag_result = {"results": [], "provenance": [], "retrieval_method": "fallback_empty"}

    provenance = [
        "sql:known_bad_indicators",
        "sql:security_events",
        "sql:login_attempts",
        "incident:evidence",
        *(rag_result.get("provenance") or []),
    ]

    return {
        "agent": "threat_intel",
        "read_only": True,
        "external_feeds_enabled": False,
        "observed_ips": sorted(observed_ips),
        "matched_iocs": matched_iocs,
        "matched_ioc_count": len(matched_iocs),
        "total_known_bad_indicators": len(stored_iocs),
        "event_risk_indicators": risk_indicators,
        "threat_categories": sorted(categories),
        "rag_context": rag_result.get("results", []),
        "rag_method": rag_result.get("retrieval_method"),
        "provenance": list(dict.fromkeys(provenance)),
        "summary": (
            f"Threat Intel checked {len(stored_iocs)} local IOC(s) against "
            f"{len(observed_ips)} IP(s): {len(matched_iocs)} match(es), "
            f"{len(risk_indicators)} event risk indicator(s)"
        ),
    }
