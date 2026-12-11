"""Evidence-based persistent agent memory & outcome evaluation for TrustNet AI 2.0.

Reuses existing ``analyst_feedback``, ``known_bad_indicators``, ``behavior_profiles``,
and ``incidents`` tables while persisting auditable investigation/outcome records
in ``agent_memory``. LLM assumptions are never stored as trusted facts.
"""

from __future__ import annotations

import json
import sqlite3
from typing import Any

from agents import learning
from agents.common import audit, new_id, now_iso
from models.database import get_db_connection, get_readonly_connection

TRUSTED_MEMORY_SOURCES = {"deterministic_outcome", "analyst_validated"}


def _ensure_memory_table(connection: sqlite3.Connection) -> None:
    connection.execute("""CREATE TABLE IF NOT EXISTS agent_memory (
        id TEXT PRIMARY KEY,
        incident_id TEXT NOT NULL,
        user_id TEXT,
        verdict TEXT NOT NULL,
        attack_type TEXT,
        rules_fired TEXT NOT NULL,
        dag_plan_source TEXT,
        dag_status TEXT,
        dag_duration_ms REAL,
        rag_doc_count INTEGER NOT NULL DEFAULT 0,
        action_taken TEXT,
        outcome_status TEXT,
        source_type TEXT NOT NULL,
        created_at TEXT NOT NULL
    )""")


def record_investigation_memory(
    incident: dict[str, Any],
    investigation: dict[str, Any],
    action: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Persist an auditable deterministic investigation/outcome record."""
    dag_trace = investigation.get("dag_trace") or {}
    rag_report = (investigation.get("agent_reports") or {}).get("rag") or {}
    attack_type = str((investigation.get("attack_type") or {}).get("type") or "unknown")
    entry = {
        "id": new_id("MEM"),
        "incident_id": incident["id"],
        "user_id": incident.get("user_id"),
        "verdict": str(investigation.get("verdict") or "inconclusive"),
        "attack_type": attack_type,
        "rules_fired": list(investigation.get("fired_rules") or []),
        "dag_plan_source": dag_trace.get("plan_source") or "legacy",
        "dag_status": dag_trace.get("status") or "completed",
        "dag_duration_ms": dag_trace.get("duration_ms"),
        "rag_doc_count": len(rag_report.get("results") or []),
        "action_taken": (action or {}).get("action"),
        "outcome_status": (action or {}).get("status"),
        "source_type": "deterministic_outcome",
        "created_at": now_iso(),
    }
    connection = get_db_connection()
    try:
        _ensure_memory_table(connection)
        connection.execute(
            """INSERT INTO agent_memory
               (id, incident_id, user_id, verdict, attack_type, rules_fired,
                dag_plan_source, dag_status, dag_duration_ms, rag_doc_count,
                action_taken, outcome_status, source_type, created_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                entry["id"], entry["incident_id"], entry["user_id"], entry["verdict"],
                entry["attack_type"], json.dumps(entry["rules_fired"]),
                entry["dag_plan_source"], entry["dag_status"], entry["dag_duration_ms"],
                entry["rag_doc_count"], entry["action_taken"], entry["outcome_status"],
                entry["source_type"], entry["created_at"],
            ),
        )
        connection.commit()
    finally:
        connection.close()
    return entry


def record_analyst_validated_memory(incident: dict[str, Any], feedback: dict[str, Any]) -> dict[str, Any]:
    """Persist an analyst-validated finding linked to ``analyst_feedback``."""
    entry = {
        "id": new_id("MEM"),
        "incident_id": incident["id"],
        "user_id": incident.get("user_id"),
        "verdict": str(feedback["verdict"]),
        "attack_type": str(((incident.get("investigator_findings") or {}).get("attack_type") or {}).get("type") or "unknown"),
        "rules_fired": list(feedback.get("rules_fired") or []),
        "dag_plan_source": "analyst",
        "dag_status": "validated",
        "dag_duration_ms": None,
        "rag_doc_count": 0,
        "action_taken": f"feedback:{feedback['id']}",
        "outcome_status": "validated",
        "source_type": "analyst_validated",
        "created_at": now_iso(),
    }
    connection = get_db_connection()
    try:
        _ensure_memory_table(connection)
        connection.execute(
            """INSERT INTO agent_memory
               (id, incident_id, user_id, verdict, attack_type, rules_fired,
                dag_plan_source, dag_status, dag_duration_ms, rag_doc_count,
                action_taken, outcome_status, source_type, created_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                entry["id"], entry["incident_id"], entry["user_id"], entry["verdict"],
                entry["attack_type"], json.dumps(entry["rules_fired"]),
                entry["dag_plan_source"], entry["dag_status"], entry["dag_duration_ms"],
                entry["rag_doc_count"], entry["action_taken"], entry["outcome_status"],
                entry["source_type"], entry["created_at"],
            ),
        )
        connection.commit()
    finally:
        connection.close()
    audit("memory", "analyst_validated", incident=incident, actor=f"user:{feedback.get('analyst_id')}", payload={
        "memory_id": entry["id"], "feedback_id": feedback["id"], "verdict": entry["verdict"],
    })
    return entry


def _safe_ro_query(sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
    connection = get_readonly_connection()
    try:
        return [dict(row) for row in connection.execute(sql, params).fetchall()]
    except sqlite3.OperationalError:
        return []
    finally:
        connection.close()


def retrieve_historical_patterns(incident: dict[str, Any], *, limit: int = 5) -> dict[str, Any]:
    """Retrieve analyst-validated findings, behavior profile, and historical incident patterns (read-only)."""
    user_id = str(incident.get("user_id") or "").strip()
    inc_id = str(incident.get("id") or "")
    patterns: list[dict[str, Any]] = []

    # 1. Reuse analyst_feedback joined with incidents
    fb_rows = _safe_ro_query(
        """SELECT f.id, f.incident_id, f.verdict, f.analyst_id, f.rules_fired, f.created_at, i.user_id
           FROM analyst_feedback f
           JOIN incidents i ON i.id = f.incident_id
           WHERE (? = '' OR i.user_id = ?) AND f.incident_id != ?
           ORDER BY f.created_at DESC LIMIT ?""",
        (user_id, user_id, inc_id, limit),
    )
    for row in fb_rows:
        patterns.append({
            "source": "analyst_feedback",
            "incident_id": row["incident_id"],
            "user_id": row.get("user_id"),
            "verdict": row["verdict"],
            "rules_fired": json.loads(row.get("rules_fired") or "[]"),
            "created_at": row["created_at"],
            "trusted": True,
        })

    # 2. Query agent_memory (strictly trusted source_type)
    mem_rows = _safe_ro_query(
        """SELECT id, incident_id, user_id, verdict, attack_type, rules_fired, action_taken, outcome_status, source_type, created_at
           FROM agent_memory
           WHERE source_type IN ('deterministic_outcome', 'analyst_validated')
             AND (? = '' OR user_id = ?) AND incident_id != ?
           ORDER BY created_at DESC LIMIT ?""",
        (user_id, user_id, inc_id, limit),
    )
    for row in mem_rows:
        patterns.append({
            "source": f"agent_memory:{row['source_type']}",
            "incident_id": row["incident_id"],
            "user_id": row.get("user_id"),
            "verdict": row["verdict"],
            "attack_type": row.get("attack_type"),
            "rules_fired": json.loads(row.get("rules_fired") or "[]"),
            "action_taken": row.get("action_taken"),
            "outcome_status": row.get("outcome_status"),
            "created_at": row["created_at"],
            "trusted": True,
        })

    # 3. Reuse behavior_profiles
    profile = learning.get_behavior_profile(user_id) if user_id else None

    return {
        "read_only": True,
        "user_id": user_id or None,
        "patterns": patterns[:limit],
        "behavior_profile": profile,
        "provenance": ["sql:analyst_feedback", "sql:agent_memory", "sql:behavior_profiles"],
    }


def evaluate_agent_outcomes() -> dict[str, Any]:
    """Compute basic agent evaluation and outcome metrics from ``agent_memory`` and ``learning.evaluate()``."""
    rows = _safe_ro_query(
        "SELECT verdict, dag_plan_source, dag_status, dag_duration_ms, rag_doc_count, source_type FROM agent_memory"
    )
    outcomes = [r for r in rows if r["source_type"] == "deterministic_outcome"]
    validated = [r for r in rows if r["source_type"] == "analyst_validated"]
    durations = [float(r["dag_duration_ms"]) for r in outcomes if r.get("dag_duration_ms") is not None]
    avg_ms = round(sum(durations) / len(durations), 2) if durations else None

    return {
        "total_investigation_runs": len(outcomes),
        "completed_dag_runs": sum(1 for r in outcomes if r.get("dag_status") == "completed"),
        "partial_or_failed_runs": sum(1 for r in outcomes if r.get("dag_status") in {"partial", "failed", "timed_out"}),
        "deterministic_plan_runs": sum(1 for r in outcomes if r.get("dag_plan_source") == "deterministic"),
        "llm_plan_runs": sum(1 for r in outcomes if r.get("dag_plan_source") == "llm"),
        "avg_dag_duration_ms": avg_ms,
        "analyst_validated_count": len(validated),
        "validated_true_positives": sum(1 for r in validated if r.get("verdict") == "true_positive"),
        "validated_false_positives": sum(1 for r in validated if r.get("verdict") == "false_positive"),
        "rule_learning": learning.evaluate(),
    }
