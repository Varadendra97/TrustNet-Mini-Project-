"""SQLite-backed incident lifecycle store for the single-process demo."""

from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from typing import Any
from uuid import uuid4

from models.database import get_db_connection
from models.security_events import append_security_event


class IncidentTransitionError(Exception):
    def __init__(self, status_code: int, detail: dict[str, Any] | str):
        super().__init__(detail if isinstance(detail, str) else detail.get("message", "Incident transition failed."))
        self.status_code = status_code
        self.detail = detail


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _decode_incident(row: Any) -> dict[str, Any]:
    incident = dict(row)
    incident["evidence"] = json.loads(incident.pop("evidence") or "[]")
    incident["risk_breakdown"] = json.loads(incident.pop("risk_breakdown") or "{}")
    incident["event_ids"] = json.loads(incident.pop("event_ids") or "[]")
    findings = incident.get("investigator_findings")
    incident["investigator_findings"] = json.loads(findings) if findings else None
    number = incident.get("incident_number")
    incident["incident_label"] = f"TN-{int(number):05d}" if number else None
    incident["version"] = int(incident.get("version") or 1)
    incident["learning_excluded"] = bool(incident.get("learning_excluded", 0))
    return incident


def _simulated_incident(incident: dict[str, Any]) -> bool:
    return bool(
        incident.get("replay_id")
        or str(incident.get("user_id") or "").startswith("demo-")
        or any(str(item).lower().startswith("synthetic scenario:") for item in incident.get("evidence", []))
    )


def list_incident_lifecycle(incident_id: str) -> list[dict[str, Any]]:
    connection = get_db_connection()
    try:
        rows = connection.execute(
            """SELECT id, incident_id, version, action, from_status, to_status, actor,
                      reason, target, disposition, learning_verdict, learning_excluded, created_at
               FROM incident_lifecycle WHERE incident_id = ? ORDER BY version""",
            (incident_id,),
        ).fetchall()
        return [{**dict(row), "learning_excluded": bool(row["learning_excluded"])} for row in rows]
    finally:
        connection.close()


def _allowed_actions(status: str) -> list[str]:
    return {
        "open": ["escalate", "resolve", "dismiss"],
        "investigating": ["escalate", "resolve", "dismiss"],
        "escalated": ["resolve", "dismiss"],
        "resolved": ["reopen"],
        "dismissed": ["reopen"],
    }.get(status, [])


def transition_incident_atomic(
    incident_id: str,
    action: str,
    *,
    payload: dict[str, Any],
    actor: str,
    expected_version: int,
    idempotency_key: str,
) -> dict[str, Any]:
    """Apply one analyst lifecycle transition with its hash-chained audit entry."""
    if action not in {"escalate", "resolve", "dismiss", "reopen"}:
        raise IncidentTransitionError(422, {"message": "Unsupported incident transition."})
    if expected_version < 1:
        raise IncidentTransitionError(422, {"message": "expected_version must be a positive integer."})
    if not idempotency_key or len(idempotency_key) > 128:
        raise IncidentTransitionError(422, {"message": "A valid Idempotency-Key is required."})

    fields = {
        "escalate": {"reason": "required", "target": "security_admin_or_tier2"},
        "resolve": {"resolution_note": "required", "disposition": {"true_positive", "benign_activity"}},
        "dismiss": {"reason": "required", "disposition": {"false_positive", "duplicate", "simulated_or_test", "not_actionable"}},
        "reopen": {"reason": "required"},
    }[action]
    allowed_fields = {
        "escalate": {"reason", "target"},
        "resolve": {"resolution_note", "disposition"},
        "dismiss": {"reason", "disposition"},
        "reopen": {"reason"},
    }[action]
    unexpected = sorted(set(payload) - allowed_fields)
    if unexpected:
        raise IncidentTransitionError(422, {
            "message": "Unexpected transition fields were supplied.",
            "fields": unexpected,
        })
    missing = []
    for field, requirement in fields.items():
        value = payload.get(field)
        if requirement == "required" and (not isinstance(value, str) or not value.strip()):
            missing.append(field)
        elif isinstance(requirement, set) and (not isinstance(value, str) or value not in requirement):
            missing.append(field)
    if missing:
        raise IncidentTransitionError(422, {
            "message": "Required or valid transition fields are missing.",
            "fields": missing,
        })

    normalized_payload = {
        key: value.strip() if isinstance(value, str) else value
        for key, value in payload.items()
        if key in {"reason", "target", "resolution_note", "disposition"}
    }
    invalid_text = [
        key for key in ("reason", "resolution_note", "target", "disposition")
        if key in normalized_payload and not isinstance(normalized_payload[key], str)
    ]
    if invalid_text:
        raise IncidentTransitionError(422, {
            "message": "Transition fields must be strings.",
            "fields": invalid_text,
        })
    if any(
        isinstance(normalized_payload.get(field), str) and len(normalized_payload[field]) > limit
        for field, limit in (("reason", 2000), ("resolution_note", 4000))
    ):
        raise IncidentTransitionError(422, {"message": "Transition text exceeds the allowed length."})
    target = normalized_payload.get("target")
    if target is not None and target not in {"security_admin", "tier2"}:
        raise IncidentTransitionError(422, {
            "message": "target must be security_admin or tier2.",
            "fields": ["target"],
        })

    request_hash = hashlib.sha256(json.dumps(
        {"action": action, "payload": normalized_payload, "expected_version": expected_version},
        sort_keys=True, separators=(",", ":"), ensure_ascii=True,
    ).encode("utf-8")).hexdigest()
    connection = get_db_connection()
    try:
        connection.execute("BEGIN IMMEDIATE")
        replay = connection.execute(
            """SELECT request_hash, response_json FROM incident_lifecycle
               WHERE incident_id = ? AND idempotency_key = ?""",
            (incident_id, idempotency_key),
        ).fetchone()
        if replay:
            if replay["request_hash"] != request_hash:
                raise IncidentTransitionError(409, {
                    "message": "Idempotency-Key was already used for a different request.",
                })
            connection.commit()
            return json.loads(replay["response_json"])

        row = connection.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        if row is None:
            raise IncidentTransitionError(404, {"message": "Incident not found."})
        current = _decode_incident(row)
        if current["version"] != expected_version:
            raise IncidentTransitionError(409, {
                "message": "Incident version conflict.",
                "code": "version_conflict",
                "expected_version": expected_version,
                "latest": {"id": incident_id, "status": current["status"], "version": current["version"]},
            })
        allowed = _allowed_actions(current["status"])
        if action not in allowed:
            raise IncidentTransitionError(409, {
                "message": f"Cannot {action} an incident in {current['status']} status.",
                "code": "invalid_transition",
                "current_status": current["status"],
                "allowed_transitions": allowed,
            })
        if action in {"resolve", "dismiss"}:
            pending = connection.execute(
                """SELECT 1 FROM response_actions
                   WHERE incident_id = ? AND status = 'pending_approval'
                     AND (expires_at IS NULL OR expires_at > ?)
                   LIMIT 1""",
                (incident_id, _now()),
            ).fetchone()
            if pending:
                raise IncidentTransitionError(409, {
                    "message": "Resolve or dismiss is blocked while a response approval is pending.",
                    "code": "pending_response_approval",
                })

        from_status = current["status"]
        to_status = "escalated" if action == "escalate" else "resolved" if action == "resolve" else "dismissed" if action == "dismiss" else "investigating"
        disposition = normalized_payload.get("disposition")
        simulated = _simulated_incident(current)
        learning_verdict = None
        if disposition == "true_positive":
            learning_verdict = "true_positive"
        elif disposition in {"false_positive", "benign_activity"}:
            learning_verdict = "false_positive"
        learning_excluded = disposition is not None and (simulated or learning_verdict is None)
        created_at = _now()
        version = current["version"] + 1
        response_action = (
            f"escalated_to_{normalized_payload['target']}"
            if action == "escalate"
            else {
                "resolve": "resolved_by_analyst",
                "dismiss": "dismissed_by_analyst",
                "reopen": "reopened_by_admin",
            }[action]
        )
        connection.execute(
            """UPDATE incidents
               SET status = ?, updated_at = ?, response_action = ?, version = ?,
                   disposition = ?, learning_excluded = ?, resolution_note = ?
               WHERE id = ? AND version = ?""",
            (
                to_status, created_at, response_action, version, disposition,
                int(learning_excluded), normalized_payload.get("resolution_note"),
                incident_id, expected_version,
            ),
        )
        updated_row = connection.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        updated_incident = _decode_incident(updated_row)
        transition = {
            "id": f"LCT-{uuid4().hex[:12].upper()}",
            "incident_id": incident_id,
            "version": version,
            "action": action,
            "from_status": from_status,
            "to_status": to_status,
            "actor": actor,
            "reason": normalized_payload.get("reason") or normalized_payload.get("resolution_note"),
            "target": normalized_payload.get("target"),
            "disposition": disposition,
            "learning_verdict": learning_verdict if not learning_excluded else None,
            "learning_excluded": learning_excluded,
            "created_at": created_at,
        }
        response = {"incident": updated_incident, "transition": transition}
        connection.execute(
            """INSERT INTO incident_lifecycle
               (id, incident_id, version, action, from_status, to_status, actor, reason, target,
                disposition, learning_verdict, learning_excluded, created_at, idempotency_key,
                request_hash, response_json)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                transition["id"], incident_id, version, action, from_status, to_status, actor,
                transition["reason"], transition["target"], disposition, transition["learning_verdict"],
                int(learning_excluded), created_at, idempotency_key, request_hash,
                json.dumps(response, separators=(",", ":")),
            ),
        )
        if learning_verdict and not learning_excluded:
            findings = json.loads(row["investigator_findings"] or "{}")
            rules_fired = findings.get("fired_rules", findings.get("rules_fired", []))
            confidence = findings.get("confidence", 0.0)
            connection.execute(
                """INSERT INTO analyst_feedback
                   (id, incident_id, verdict, notes, analyst_id, rules_fired, investigator_confidence, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    f"FDB-{uuid4().hex[:12].upper()}", incident_id, learning_verdict,
                    transition["reason"], actor, json.dumps(rules_fired if isinstance(rules_fired, list) else []),
                    float(confidence) if isinstance(confidence, (int, float)) else 0.0, created_at,
                ),
            )
        append_security_event(connection, {
            "user_id": actor.removeprefix("user:"),
            "request_path": f"/api/incidents/{incident_id}/transition",
            "http_method": "POST",
            "status_code": 200,
            "event_category": "incident_lifecycle",
            "risk_indicators": ["incident_lifecycle"],
            "event_payload": {
                "actor": actor,
                "incident_id": incident_id,
                "action": action,
                "from_status": from_status,
                "to_status": to_status,
                "reason": transition["reason"],
                "target": transition["target"],
                "disposition": disposition,
                "learning_excluded": learning_excluded,
                "version": version,
            },
        })
        connection.execute(
            "UPDATE incident_lifecycle SET response_json = ? WHERE id = ?",
            (json.dumps(response, separators=(",", ":")), transition["id"]),
        )
        connection.commit()
        return response
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def _link_event_ids(connection: Any, incident_id: str, event_ids: list[str]) -> list[str]:
    normalized_ids = list(dict.fromkeys(event_id for event_id in event_ids if event_id))
    connection.executemany(
        "INSERT OR IGNORE INTO incident_events (incident_id, event_id) VALUES (?, ?)",
        [(incident_id, event_id) for event_id in normalized_ids],
    )
    rows = connection.execute(
        "SELECT event_id FROM incident_events WHERE incident_id = ? ORDER BY rowid", (incident_id,)
    ).fetchall()
    return [row["event_id"] for row in rows]


def _correlation_window_minutes() -> int:
    """Return the configured open-incident correlation window (default: 15 minutes)."""
    raw = os.getenv("TRUSTNET_INCIDENT_CORRELATION_MINUTES", "15")
    try:
        value = int(raw)
    except (TypeError, ValueError):
        value = 15
    # Keep correlation bounded and avoid accidentally disabling it with bad config.
    return max(1, min(value, 24 * 60))


def _compose_risk_breakdown(risk: dict[str, Any]) -> dict[str, Any]:
    breakdown = {**risk["breakdown"]}
    if risk.get("reasons"):
        breakdown["reasons"] = risk["reasons"]
    if risk.get("event_breakdown"):
        breakdown["event_breakdown"] = risk["event_breakdown"]
    if risk.get("formula"):
        breakdown["formula"] = risk["formula"]
    if risk.get("ml_anomaly"):
        breakdown["ml_anomaly"] = risk["ml_anomaly"]
    return breakdown


def maybe_create_risk_incident(
    risk: dict[str, Any], *, evidence: list[str] | None = None, event_ids: list[str] | None = None,
    replay_id: str | None = None, force: bool = False, title: str | None = None,
) -> dict[str, Any] | None:
    """Create/update one open high-risk incident per user/device within the correlation window.

    A later burst after the window creates a new incident even if an older incident remains open.
    """
    restrict_threshold = float(risk.get("thresholds", {}).get("restrict", 61.0))
    if not force and risk["score"] < restrict_threshold:
        return None
    user_id = risk["user_id"]
    device_id = risk.get("device_id")
    connection = get_db_connection()
    try:
        connection.execute("BEGIN IMMEDIATE")
        cutoff = (datetime.now(timezone.utc) - timedelta(minutes=_correlation_window_minutes())).isoformat()
        existing = connection.execute(
            """SELECT * FROM incidents
               WHERE user_id = ? AND device_id IS ? AND replay_id IS ?
                 AND status IN ('open', 'investigating', 'escalated')
                 AND created_at >= ?
               ORDER BY created_at DESC LIMIT 1""",
            (user_id, device_id, replay_id, cutoff),
        ).fetchone()
        if existing:
            incident = _decode_incident(existing)
            incident["risk_score"] = risk["score"]
            incident["severity"] = risk["level"].title()
            incident["evidence"] = list(dict.fromkeys(incident["evidence"] + (evidence or [])))
            incident["risk_breakdown"] = _compose_risk_breakdown(risk)
            incident["updated_at"] = _now()
            incident["event_ids"] = _link_event_ids(connection, incident["id"], event_ids or [])
            connection.execute(
                """UPDATE incidents
                   SET risk_score = ?, severity = ?, evidence = ?, risk_breakdown = ?, event_ids = ?, updated_at = ?
                   WHERE id = ?""",
                (
                    incident["risk_score"], incident["severity"],
                    json.dumps(incident["evidence"]), json.dumps(incident["risk_breakdown"]),
                    json.dumps(incident["event_ids"]), incident["updated_at"], incident["id"],
                ),
            )
            connection.commit()
            return incident

        incident = {
            "id": f"INC-{uuid4().hex[:10].upper()}",
            "title": title or f"High fused risk for {user_id}",
            "severity": risk["level"].title(),
            "user_id": user_id,
            "device_id": device_id,
            "replay_id": replay_id,
            "risk_score": risk["score"],
            "status": "open",
            "created_at": _now(),
            "updated_at": _now(),
            "evidence": list(dict.fromkeys(evidence or [])),
            "response_action": None,
            "risk_breakdown": _compose_risk_breakdown(risk),
            "event_ids": [],
        }
        incident["event_ids"] = _link_event_ids(connection, incident["id"], event_ids or [])
        incident["incident_number"] = (
            connection.execute("SELECT COALESCE(MAX(incident_number), 0) + 1 FROM incidents").fetchone()[0]
        )
        connection.execute(
            """INSERT INTO incidents
               (id, incident_number, title, severity, user_id, device_id, risk_score, status, created_at,
                updated_at, response_action, evidence, risk_breakdown, event_ids, replay_id)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                incident["id"], incident["incident_number"], incident["title"], incident["severity"], incident["user_id"],
                incident["device_id"], incident["risk_score"], incident["status"],
                incident["created_at"], incident["updated_at"], incident["response_action"],
                json.dumps(incident["evidence"]), json.dumps(incident["risk_breakdown"]),
                json.dumps(incident["event_ids"]),
                replay_id,
            ),
        )
        connection.commit()
        incident["incident_label"] = f"TN-{incident['incident_number']:05d}"
        return incident
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def list_incidents(*, status: str | None = None) -> list[dict[str, Any]]:
    connection = get_db_connection()
    try:
        if status == "active":
            rows = connection.execute(
                "SELECT * FROM incidents WHERE status IN ('open', 'investigating') ORDER BY created_at DESC"
            ).fetchall()
        elif status is None:
            rows = connection.execute("SELECT * FROM incidents ORDER BY created_at DESC").fetchall()
        else:
            rows = connection.execute(
                "SELECT * FROM incidents WHERE status = ? ORDER BY created_at DESC", (status,)
            ).fetchall()
        return [_decode_incident(row) for row in rows]
    finally:
        connection.close()


def get_incident(incident_id: str) -> dict[str, Any] | None:
    connection = get_db_connection()
    try:
        row = connection.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        return _decode_incident(row) if row else None
    finally:
        connection.close()


def attach_events_to_active_incidents(
    user_id: str, event_ids: list[str], *, device_id: str | None = None,
) -> list[dict[str, Any]]:
    if not event_ids:
        return []
    connection = get_db_connection()
    try:
        connection.execute("BEGIN IMMEDIATE")
        if device_id is None:
            rows = connection.execute(
                """SELECT * FROM incidents WHERE user_id = ?
                   AND status IN ('open', 'investigating', 'escalated') AND device_id IS NULL AND replay_id IS NULL""",
                (user_id,),
            ).fetchall()
        else:
            rows = connection.execute(
                """SELECT * FROM incidents WHERE user_id = ? AND device_id = ?
                   AND status IN ('open', 'investigating', 'escalated') AND replay_id IS NULL""",
                (user_id, device_id),
            ).fetchall()
        updated = []
        for row in rows:
            incident = _decode_incident(row)
            incident["event_ids"] = _link_event_ids(connection, incident["id"], event_ids)
            incident["updated_at"] = _now()
            connection.execute(
                "UPDATE incidents SET event_ids = ?, updated_at = ? WHERE id = ?",
                (json.dumps(incident["event_ids"]), incident["updated_at"], incident["id"]),
            )
            updated.append(incident)
        connection.commit()
        return updated
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def get_incident_events(incident_id: str) -> list[dict[str, Any]]:
    connection = get_db_connection()
    try:
        rows = connection.execute(
            """SELECT events.* FROM security_events AS events
               JOIN incident_events AS links ON links.event_id = events.id
               WHERE links.incident_id = ? ORDER BY events.timestamp""",
            (incident_id,),
        ).fetchall()
        events = []
        for row in rows:
            event = dict(row)
            event["risk_indicators"] = json.loads(event["risk_indicators"] or "[]")
            event["event_payload"] = json.loads(event["event_payload"] or "{}")
            events.append(event)
        return events
    finally:
        connection.close()


def transition_incident(
    incident_id: str,
    status: str,
    response_action: str | None = None,
    *,
    actor: str = "system:response",
) -> dict[str, Any] | None:
    """Record the response agent's open-to-investigating transition atomically."""
    if status != "investigating":
        raise ValueError("Lifecycle close/escalate transitions require transition_incident_atomic")
    connection = get_db_connection()
    try:
        connection.execute("BEGIN IMMEDIATE")
        row = connection.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        if row is None:
            connection.rollback()
            return None
        incident = _decode_incident(row)
        if incident["status"] not in {"open", "investigating"}:
            connection.rollback()
            return None
        now = _now()
        next_version = incident["version"] + 1 if incident["status"] == "open" else incident["version"]
        connection.execute(
            """UPDATE incidents SET status = ?, updated_at = ?, response_action = ?, version = ?
               WHERE id = ?""",
            (status, now, response_action or incident["response_action"], next_version, incident_id),
        )
        if incident["status"] == "open":
            transition = {
                "id": f"LCT-{uuid4().hex[:12].upper()}",
                "incident_id": incident_id,
                "version": next_version,
                "action": "response_enforced",
                "from_status": "open",
                "to_status": "investigating",
                "actor": actor,
                "reason": response_action,
                "target": None,
                "disposition": None,
                "learning_verdict": None,
                "learning_excluded": False,
                "created_at": now,
            }
            connection.execute(
                """INSERT INTO incident_lifecycle
                   (id, incident_id, version, action, from_status, to_status, actor, reason,
                    learning_excluded, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?)""",
                (
                    transition["id"], incident_id, next_version, transition["action"],
                    transition["from_status"], transition["to_status"], actor,
                    response_action, now,
                ),
            )
            append_security_event(connection, {
                "user_id": actor.removeprefix("user:"),
                "request_path": f"/api/incidents/{incident_id}/response",
                "http_method": "POST",
                "status_code": 200,
                "event_category": "incident_lifecycle",
                "risk_indicators": ["incident_lifecycle", "response_enforcement"],
                "event_payload": {
                    "actor": actor,
                    "incident_id": incident_id,
                    "action": "response_enforced",
                    "from_status": "open",
                    "to_status": "investigating",
                    "reason": response_action,
                    "version": next_version,
                },
            })
        connection.commit()
        return get_incident(incident_id)
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def reset_incidents() -> None:
    connection = get_db_connection()
    try:
        connection.execute("DELETE FROM incident_events")
        connection.execute("DELETE FROM incidents")
        connection.commit()
    finally:
        connection.close()


def save_investigation(incident_id: str, findings: dict[str, Any]) -> None:
    """Persist Investigator output on the incident without touching its lifecycle status."""
    connection = get_db_connection()
    try:
        connection.execute(
            "UPDATE incidents SET investigator_findings = ?, updated_at = ? WHERE id = ?",
            (json.dumps(findings), _now(), incident_id),
        )
        connection.commit()
    finally:
        connection.close()
