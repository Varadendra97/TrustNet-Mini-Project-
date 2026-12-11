"""Specialized Identity Agent (read-only) for TrustNet AI 2.0.

Reuses existing CSF (login baselines, behavioral/fingerprint signals), DIS
(device registry), authentication history, MFA state, geographic signals, and
account restrictions without modifying authoritative security state.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import sqlite3
from typing import Any

from agents import investigator
from models.database import get_readonly_connection
from models.device_registry import get_device


def _safe_query(sql: str, params: tuple[Any, ...]) -> list[dict[str, Any]]:
    connection = get_readonly_connection()
    try:
        return [dict(row) for row in connection.execute(sql, params).fetchall()]
    except sqlite3.OperationalError:
        return []
    finally:
        connection.close()


def analyze_identity(incident: dict[str, Any], *, window_minutes: int = 60) -> dict[str, Any]:
    """Perform read-only identity, CSF baseline, DIS, MFA, geo, and restriction analysis."""
    user_id = str(incident.get("user_id") or "").strip()
    device_id = str(incident.get("device_id") or "").strip() or None
    tools = investigator.EvidenceTools(incident)

    attempts = tools.login_attempts(window_minutes) if user_id else []
    failed_attempts = [a for a in attempts if not a.get("success")]
    successful_attempts = [a for a in attempts if a.get("success")]
    login_ips = sorted({str(a["ip"]) for a in attempts if a.get("ip")})

    # DIS (Device Identity & Trust Registry)
    device = get_device(device_id) if device_id else None
    user_devices = (
        _safe_query(
            "SELECT device_id, trust_status, quarantined, last_seen FROM devices WHERE user_id = ? ORDER BY last_seen DESC LIMIT 10",
            (user_id,),
        )
        if user_id
        else []
    )
    device_posture = {
        "device_id": device_id,
        "registered": device is not None,
        "trust_status": (device or {}).get("trust_status")
        or (incident.get("risk_breakdown") or {}).get("device_trust", {}).get("status")
        or "unknown",
        "quarantined": bool((device or {}).get("quarantined")),
        "known_device_count": len(user_devices),
    }

    # CSF / Login baseline
    baseline_rows = (
        _safe_query(
            "SELECT username, fingerprint_hash, geo, normal_login_hour, created_at FROM login_baselines WHERE username = ?",
            (user_id,),
        )
        if user_id
        else []
    )
    baseline = None
    if baseline_rows:
        row = baseline_rows[0]
        try:
            geo = json.loads(row.get("geo") or "{}")
        except (TypeError, ValueError):
            geo = {}
        baseline = {
            "present": True,
            "fingerprint_hash": row.get("fingerprint_hash"),
            "usual_geo": geo,
            "normal_login_hour": row.get("normal_login_hour"),
        }
    else:
        baseline = {"present": False, "usual_geo": {}, "normal_login_hour": None}

    # MFA state (read-only)
    now_iso = datetime.now(timezone.utc).isoformat()
    mfa_rows = (
        _safe_query(
            "SELECT device_id, required_until, verified_at, attempts, locked_until, updated_at "
            "FROM mfa_state WHERE user_id = ? ORDER BY updated_at DESC",
            (user_id,),
        )
        if user_id
        else []
    )
    mfa_active_required = any(
        bool(r.get("required_until")) and str(r["required_until"]) > now_iso and not r.get("verified_at")
        for r in mfa_rows
    )
    mfa_locked = any(bool(r.get("locked_until")) and str(r["locked_until"]) > now_iso for r in mfa_rows)

    # Account restrictions (read-only)
    restriction_rows = (
        _safe_query(
            "SELECT id, kind, status, mode, expires_at, reason FROM account_restrictions "
            "WHERE user_id = ? ORDER BY created_at DESC LIMIT 5",
            (user_id,),
        )
        if user_id
        else []
    )
    active_restrictions = [
        r for r in restriction_rows
        if r.get("status") == "active" and (not r.get("expires_at") or str(r["expires_at"]) > now_iso)
    ]

    # CSF & Geographic anomaly signals from incident risk_breakdown
    breakdown = incident.get("risk_breakdown") or {}
    csf_signal = breakdown.get("csf") or breakdown.get("behavioral") or {}
    geo_signal = breakdown.get("geo") or {}
    geo_anomalous = bool(geo_signal.get("anomalous") or geo_signal.get("flag") or (float(geo_signal.get("score") or 0) >= 0.5))

    signals: list[str] = []
    if len(failed_attempts) >= 3:
        signals.append("repeated_failed_logins")
    if device_posture["trust_status"] in {"unknown", "flagged"}:
        signals.append(f"device_trust:{device_posture['trust_status']}")
    if device_posture["quarantined"]:
        signals.append("device_quarantined")
    if mfa_active_required:
        signals.append("mfa_step_up_pending")
    if mfa_locked:
        signals.append("mfa_locked")
    if active_restrictions:
        signals.append("account_restricted")
    if geo_anomalous:
        signals.append("geo_anomaly")
    if not baseline["present"] and user_id:
        signals.append("no_csf_baseline")

    return {
        "agent": "identity",
        "read_only": True,
        "user_id": user_id or None,
        "auth_history": {
            "total_attempts": len(attempts),
            "failed_attempts": len(failed_attempts),
            "successful_attempts": len(successful_attempts),
            "distinct_ips": login_ips,
        },
        "device_posture": device_posture,
        "csf_baseline": baseline,
        "csf_signal": csf_signal,
        "geo_anomaly": {"anomalous": geo_anomalous, "detail": geo_signal},
        "mfa": {
            "step_up_required": mfa_active_required,
            "locked": mfa_locked,
            "records": len(mfa_rows),
        },
        "account_restrictions": {
            "active_count": len(active_restrictions),
            "active": active_restrictions,
        },
        "signals": signals,
        "provenance": [
            "sql:login_attempts",
            "dis:devices",
            "csf:login_baselines",
            "sql:mfa_state",
            "sql:account_restrictions",
        ],
        "summary": (
            f"Identity posture for {user_id or 'unknown'}: "
            f"{len(failed_attempts)} failed / {len(successful_attempts)} successful logins, "
            f"device={device_posture['trust_status']}, mfa_required={mfa_active_required}, "
            f"active_restrictions={len(active_restrictions)}"
        ),
    }
