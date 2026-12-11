"""TrustNet AI Copilot – Read-only conversational multi-agent cybersecurity assistant.

Integrates the Phase 1-4 Dynamic DAG Planner, Identity, Threat Intelligence,
Risk Analysis, Hybrid RAG, and Persistent Agent Memory behind authentication
and RBAC. Strictly read-only and advisory-only.
"""

from __future__ import annotations

import json
import re
import threading
from typing import Any
from uuid import uuid4

from agents import agent_memory, dag_planner
from agents.common import audit, now_iso
from agents.dag_planner import DAGNode, execute_dag
from agents.llm_client import LLMClient
from agents.notifier import list_notifications, smtp_configured
from models.incident_store import get_incident, list_incidents
from models.risk_engine import compute_risk, list_known_users
from models.security_auth import list_users

_LOCK = threading.RLock()
_SESSIONS: dict[str, dict[str, Any]] = {}
MAX_HISTORY_MESSAGES = 24

_INC_ID_RE = re.compile(r"\b(INC-[A-Za-z0-9_-]+)\b", re.IGNORECASE)
_TN_LABEL_RE = re.compile(r"\bTN-(\d{1,6})\b", re.IGNORECASE)
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_USER_HINT_RE = re.compile(r"\b(?:user|account|for)\s+([A-Za-z0-9_.-]{2,64})\b", re.IGNORECASE)


class CopilotAccessError(PermissionError):
    """Raised when a user tries to access another user's Copilot session."""


def _detect_intents(message: str) -> set[str]:
    text = (message or "").lower()
    intents: set[str] = set()
    has_specific_id = bool(_INC_ID_RE.search(message or "") or _TN_LABEL_RE.search(message or ""))
    if not has_specific_id and any(
        k in text for k in ("all active", "active incidents", "open incidents", "list incidents", "all incidents", "tell incidents", "show incidents", "incidents", "how many incidents", "give all")
    ):
        intents.add("list_active")
    if any(k in text for k in ("risk", "score", "calculat", "formula", "weight", "breakdown", "tier", "factor")):
        intents.add("risk")
    if any(k in text for k in ("ioc", "indicator", "known bad", "known-bad", "threat intel")) or bool(_IP_RE.search(message or "")):
        intents.add("ioc")
    if any(k in text for k in ("blast", "radius", "propagat", "rpg", "asset", "lateral", "reach")):
        intents.add("blast_radius")
    if any(k in text for k in ("history", "historical", "past", "previous", "memory", "feedback", "pattern")):
        intents.add("history")
    if any(k in text for k in ("identity", "device", "mfa", "baseline", "csf", "dis", "restriction", "login")):
        intents.add("identity")
    if any(k in text for k in ("email", "emails", "smtp", "notif", "notification", "notifications", "mailer", "sent mail")):
        intents.add("notifications")
    if any(k in text for k in ("investigate", "incident", "what happened", "analyze", "summary", "summarize", "verdict", "rule")):
        intents.add("investigate")
    if not intents:
        intents.add("general")
    return intents


def _extract_user_id(message: str, explicit_user_id: str | None = None) -> tuple[str | None, bool]:
    """Extract an explicit username from parameter or natural-language query."""
    if explicit_user_id and explicit_user_id.strip():
        return explicit_user_id.strip(), True
    known_usernames = {str(u.get("id")) for u in list_users() if u.get("id")} | set(list_known_users())
    for tok in re.findall(r"[A-Za-z0-9_.-]{2,64}", message or ""):
        if tok in known_usernames:
            return tok, True
    m_user = _USER_HINT_RE.search(message or "")
    if m_user and m_user.group(1).lower() not in {"the", "this", "that", "latest", "final", "risk", "active", "an", "all"}:
        return m_user.group(1), True
    return None, False


def _resolve_context(
    message: str,
    *,
    session: dict[str, Any],
    explicit_incident_id: str | None = None,
    explicit_user_id: str | None = None,
) -> tuple[dict[str, Any], str | None, bool]:
    """Resolve target incident (read-only) and user_id from message or session context."""
    incident: dict[str, Any] | None = None
    user_id, user_explicit = _extract_user_id(message, explicit_user_id)

    if explicit_incident_id:
        incident = get_incident(explicit_incident_id.strip())

    if incident is None:
        m_inc = _INC_ID_RE.search(message or "")
        if m_inc:
            incident = get_incident(m_inc.group(1).upper())

    if incident is None:
        m_tn = _TN_LABEL_RE.search(message or "")
        if m_tn:
            target_num = int(m_tn.group(1))
            for cand in list_incidents()[:100]:
                if cand.get("incident_number") == target_num:
                    incident = cand
                    break

    if incident is None and session.get("last_incident_id") and not user_explicit:
        # Reuse conversation context for follow-up questions unless another user was explicitly named
        incident = get_incident(str(session["last_incident_id"]))

    if incident is None:
        recent = list_incidents()
        if user_explicit and user_id:
            recent = [i for i in recent if str(i.get("user_id") or "").lower() == user_id.lower()]
        if recent:
            open_first = [i for i in recent if i.get("status") not in {"resolved", "dismissed"}]
            pool = open_first or recent
            incident = max(pool, key=lambda i: (float(i.get("risk_score") or 0), str(i.get("updated_at") or "")))

    if not user_id and incident and incident.get("user_id"):
        user_id = str(incident["user_id"])
    if not user_id and session.get("last_user_id"):
        user_id = str(session["last_user_id"])

    if incident is None:
        # Synthetic read-only context dict so DAG/RAG/Risk/Memory tools can still answer general queries
        ips = _IP_RE.findall(message or "")
        risk_info = compute_risk(user_id) if user_id else {"score": 0, "tier": "Monitor", "breakdown": {}}
        incident = {
            "id": "COPILOT-CTX",
            "incident_label": None,
            "user_id": user_id,
            "device_id": None,
            "risk_score": risk_info.get("score", 0),
            "risk_breakdown": risk_info.get("breakdown") or {},
            "severity": "low",
            "status": "open",
            "evidence": [f"Copilot query IP {ip}" for ip in ips],
            "event_ids": [],
        }

    return incident, user_id, user_explicit


def _build_copilot_dag(incident: dict[str, Any], message: str, intents: set[str] | None = None) -> list[DAGNode]:
    """Build a read-only multi-agent DAG scoped to the Copilot query intents."""
    active_intents = intents or {"investigate"}
    if "investigate" in active_intents or len(active_intents) > 1:
        return [
            DAGNode(id="deterministic_rules", task="deterministic_rules"),
            DAGNode(id="identity_analysis", task="identity_analysis"),
            DAGNode(id="threat_intel_analysis", task="threat_intel_analysis"),
            DAGNode(id="rag_retrieval", task="rag_retrieval", params={"query": message, "limit": 5}),
            DAGNode(
                id="risk_analysis",
                task="risk_analysis",
                depends_on=("deterministic_rules", "identity_analysis", "threat_intel_analysis", "rag_retrieval"),
            ),
            DAGNode(
                id="correlate_findings",
                task="correlate_findings",
                depends_on=("deterministic_rules", "identity_analysis", "threat_intel_analysis", "rag_retrieval", "risk_analysis"),
            ),
        ]
    if "risk" in active_intents or "blast_radius" in active_intents:
        return [
            DAGNode(id="deterministic_rules", task="deterministic_rules"),
            DAGNode(id="rag_retrieval", task="rag_retrieval", params={"query": message, "limit": 3}),
            DAGNode(id="risk_analysis", task="risk_analysis", depends_on=("deterministic_rules", "rag_retrieval")),
        ]
    if "ioc" in active_intents:
        return [
            DAGNode(id="threat_intel_analysis", task="threat_intel_analysis"),
            DAGNode(id="rag_retrieval", task="rag_retrieval", params={"query": message, "limit": 4}),
        ]
    if "identity" in active_intents:
        return [
            DAGNode(id="identity_analysis", task="identity_analysis"),
            DAGNode(id="rag_retrieval", task="rag_retrieval", params={"query": message, "limit": 3}),
        ]
    return [
        DAGNode(id="deterministic_rules", task="deterministic_rules"),
        DAGNode(id="rag_retrieval", task="rag_retrieval", params={"query": message, "limit": 3}),
    ]


def _format_risk_explanation(
    incident: dict[str, Any],
    user_id: str | None,
    risk_out: dict[str, Any],
    ambiguous_others: list[str] | None = None,
) -> tuple[str, list[str]]:
    target_user = user_id or str(incident.get("user_id") or "")
    live = compute_risk(target_user) if target_user else None
    label = incident.get("incident_label") or incident.get("id")
    if not live:
        return (
            "No user risk signals are available to explain. Specify a username (e.g. 'sumukh') or incident ID (e.g. 'TN-00001').",
            [],
        )

    score = live.get("score", 0)
    level = live.get("level", "low")
    tier = risk_out.get("risk_tier") or level
    formula = live.get("formula", "")
    breakdown = live.get("breakdown") or {}
    adj = live.get("adjustments") or {}
    thresholds = live.get("thresholds") or {}
    events = live.get("event_breakdown") or []

    lines = [
        f"Risk Score Calculation for {target_user} (Incident {label}):",
        f"Final Risk Score: {score}/100 (level: {level}, tier: {tier}, restrict >= {thresholds.get('restrict', 61)}, block > {thresholds.get('block', 85)}).",
        f"Formula: {formula}",
        "",
        "Channel Breakdown (score x weight = contribution):",
    ]
    findings: list[str] = [f"Final score={score}/100 ({tier}), base_score={adj.get('base_score', 0)}"]
    for ch_name in ("behavioral", "isolation_forest", "classifier", "device_trust", "network", "geo"):
        ch = breakdown.get(ch_name) or {}
        if ch_name == "classifier":
            val_desc = f"label={ch.get('label', 'unknown')} ({ch.get('confidence', 0)}%)"
        elif ch_name == "device_trust":
            val_desc = f"status={ch.get('status', 'unknown')}, penalty={ch.get('penalty', 0)}"
        else:
            val_desc = f"score={ch.get('score', 0)}"
        w = ch.get("weight", 0)
        c = ch.get("contribution", 0)
        lines.append(f"- {ch_name}: {val_desc}, weight={w}, contribution=+{c}")
        if c:
            findings.append(f"{ch_name}: +{c} (weight {w})")

    lines.extend([
        "",
        "Adjustments & Deterministic Events:",
        f"- base_score={adj.get('base_score', 0)} x sensitivity={adj.get('sensitivity_multiplier', 1.0)}",
        f"- event_points=+{adj.get('event_points', 0)}, asset_criticality=+{adj.get('asset_criticality_points', 0)}, "
        f"known_bad_ip=+{adj.get('known_bad_ip_points', 0)}, analyst_feedback={adj.get('analyst_feedback_points', 0)}",
    ])
    for ev in events[:5]:
        if ev.get("points"):
            lines.append(f"  * {ev.get('event_type')}: +{ev.get('points')} pts ({ev.get('reason')})")

    if ambiguous_others:
        lines.append(
            f"\nNote: Multiple active incidents exist ({', '.join(ambiguous_others[:5])}). "
            f"Showing {label}; ask with a specific TN-... ID or username to inspect another."
        )
    return "\n".join(lines), findings


def _format_email_notifications(
    message: str,
    incident: dict[str, Any],
    user: dict[str, Any] | None = None,
    *,
    explicit_target: bool = False,
) -> tuple[str, list[str], dict[str, Any]]:
    """Summarize persisted email/notification delivery records within RBAC scope."""
    role = str((user or {}).get("role") or "").lower()
    recipient_scope = None if role in {"admin", "analyst"} else (user or {}).get("email")
    text_lower = (message or "").lower()
    scoped_to_incident = (
        (explicit_target or "this incident" in text_lower)
        and incident.get("id")
        and incident.get("id") != "COPILOT-CTX"
    )
    if scoped_to_incident:
        rows = list_notifications(limit=50, incident_id=incident["id"], recipient=recipient_scope)
        scope_desc = f"for {incident.get('incident_label') or incident['id']}"
    else:
        rows = list_notifications(limit=50, recipient=recipient_scope)
        scope_desc = "across TrustNet" if recipient_scope is None else f"for {recipient_scope}"

    sent_rows = [r for r in rows if str(r.get("status") or "").lower() == "sent"]
    queued_rows = [r for r in rows if str(r.get("status") or "").lower() == "queued"]
    skipped_rows = [r for r in rows if str(r.get("status") or "").lower() == "skipped"]
    failed_rows = [r for r in rows if str(r.get("status") or "").lower() == "failed"]

    smtp_ready = smtp_configured()
    header = (
        f"Email & notification summary {scope_desc} (SMTP configured: {'yes' if smtp_ready else 'no'}): "
        f"{len(sent_rows)} sent, {len(queued_rows)} queued, {len(skipped_rows)} skipped, {len(failed_rows)} failed "
        f"({len(rows)} total)."
    )
    lines = [header]
    findings = [header]

    if not rows:
        lines.append("No email notifications have been recorded for this scope yet.")
    else:
        for r in sent_rows[:8]:
            lines.append(
                f"  * [SENT] {r.get('incident_id')} -> {r.get('recipient')} | "
                f"subject: {r.get('subject')} | sent_at: {r.get('sent_at') or r.get('created_at')}"
            )
            findings.append(f"Sent email to {r.get('recipient')} ({r.get('incident_id')}): {r.get('subject')}")
        for r in failed_rows[:5]:
            lines.append(
                f"  * [FAILED] {r.get('incident_id')} -> {r.get('recipient')} | "
                f"subject: {r.get('subject')} | error: {r.get('error') or 'unknown'}"
            )
            findings.append(f"Failed email to {r.get('recipient')}: {r.get('error') or 'unknown'}")
        if not sent_rows and skipped_rows:
            for r in skipped_rows[:5]:
                lines.append(
                    f"  * [SKIPPED] {r.get('incident_id')} -> {r.get('recipient')} | "
                    f"subject: {r.get('subject')} | reason: {r.get('error') or 'stored in-app only'}"
                )
        for r in queued_rows[:5]:
            lines.append(
                f"  * [QUEUED] {r.get('incident_id')} -> {r.get('recipient')} | subject: {r.get('subject')}"
            )

    compact_summary = {
        "scope": scope_desc,
        "smtp_configured": smtp_ready,
        "counts": {
            "sent": len(sent_rows),
            "queued": len(queued_rows),
            "skipped": len(skipped_rows),
            "failed": len(failed_rows),
            "total": len(rows),
        },
        "recent": [
            {
                "incident_id": r.get("incident_id"),
                "recipient": r.get("recipient"),
                "status": r.get("status"),
                "subject": str(r.get("subject") or "")[:100],
                "sent_at": r.get("sent_at"),
                "error": r.get("error"),
            }
            for r in (sent_rows + failed_rows + queued_rows + skipped_rows)[:5]
        ],
    }
    return "\n".join(lines), findings, compact_summary


def _synthesize_deterministic(
    message: str,
    intents: set[str],
    incident: dict[str, Any],
    dag_result: dict[str, Any],
    memory_patterns: dict[str, Any],
    *,
    ambiguous_others: list[str] | None = None,
    filter_user_id: str | None = None,
    user: dict[str, Any] | None = None,
    explicit_target: bool = False,
) -> tuple[str, list[str], list[str]]:
    outputs = dag_result.get("outputs") or {}
    rules = outputs.get("deterministic_rules") or {}
    identity = outputs.get("identity_analysis") or {}
    intel = outputs.get("threat_intel_analysis") or {}
    risk = outputs.get("risk_analysis") or {}
    rag = outputs.get("rag_retrieval") or {}

    label = incident.get("incident_label") or incident.get("id")
    verdict = rules.get("verdict") or "inconclusive"
    conf = float(rules.get("confidence") or 0.0)
    fired = rules.get("fired_rules") or []
    attack_type = ((rules.get("attack_type") or {}).get("type") or "unknown").replace("_", " ")

    findings: list[str] = []
    sections: list[str] = []

    all_incidents = list_incidents()
    if filter_user_id:
        all_incidents = [i for i in all_incidents if str(i.get("user_id") or "").lower() == filter_user_id.lower()]
    active_incidents = [i for i in all_incidents if str(i.get("status") or "").lower() not in {"resolved", "dismissed"}]
    active_incidents.sort(key=lambda i: (float(i.get("risk_score") or 0), str(i.get("updated_at") or "")), reverse=True)

    if "list_active" in intents:
        scope_label = f" for user {filter_user_id}" if filter_user_id else ""
        if active_incidents:
            lines = [f"Found {len(active_incidents)} active incident(s){scope_label} ({len(all_incidents)} total):"]
            for idx, item in enumerate(active_incidents[:15], start=1):
                lbl = item.get("incident_label") or item.get("id")
                lines.append(
                    f"{idx}. {lbl} ({item['id']}) · user: {item.get('user_id') or 'unknown'} · "
                    f"severity: {item.get('severity', 'n/a')} · status: {item.get('status', 'open')} · "
                    f"risk: {item.get('risk_score', 0)}/100"
                )
                findings.append(
                    f"{lbl}: user={item.get('user_id') or 'unknown'}, status={item.get('status')}, risk={item.get('risk_score', 0)}/100"
                )
            sections.append("\n".join(lines))
        else:
            sections.append(f"Found 0 active incidents{scope_label} ({len(all_incidents)} total).")

    # Answer the exact requested dimension(s) directly
    if "risk" in intents and "list_active" not in intents:
        risk_text, risk_findings = _format_risk_explanation(
            incident, incident.get("user_id"), risk, ambiguous_others=ambiguous_others
        )
        sections.append(risk_text)
        findings.extend(risk_findings)

    if "blast_radius" in intents:
        br = risk.get("blast_radius") or {}
        assets = br.get("reachable_assets") or []
        if assets:
            top_assets = ", ".join(f"{a.get('label') or a.get('asset_id')} ({a.get('propagation_risk', 0)}%)" for a in assets[:5])
            sections.append(f"RPG blast radius for {incident.get('user_id') or label} reaches {br.get('asset_count', 0)} asset(s): {top_assets}.")
        else:
            sections.append(f"RPG blast radius for {incident.get('user_id') or label}: 0 reachable protected assets found.")

    if "ioc" in intents:
        matched = intel.get("matched_iocs") or []
        if matched:
            ioc_list = ", ".join(f"{m['indicator_type']}={m['indicator_value']}" for m in matched[:5])
            sections.append(f"Matched known-bad IOCs for {label}: {ioc_list}.")
        else:
            sections.append(intel.get("summary") or "No known-bad IOC matches found in local Threat Intelligence.")

    if "identity" in intents and identity.get("summary"):
        sections.append(identity["summary"])

    if "history" in intents:
        patterns = memory_patterns.get("patterns") or []
        if patterns:
            summary_pats = "; ".join(f"{p['incident_id']} ({p['verdict']})" for p in patterns[:4])
            sections.append(f"Historical incident patterns for {incident.get('user_id') or label}: {summary_pats}.")
        else:
            sections.append("No prior historical incident patterns recorded in agent memory for this identity.")

    if "notifications" in intents:
        notif_text, notif_findings, _ = _format_email_notifications(
            message, incident, user=user, explicit_target=explicit_target
        )
        sections.append(notif_text)
        findings.extend(notif_findings)

    if "investigate" in intents and "list_active" not in intents:
        if incident.get("id") != "COPILOT-CTX":
            sections.insert(0, (
                f"Incident {label} (user: {incident.get('user_id') or 'unknown'}, severity: {incident.get('severity', 'n/a')}): "
                f"Deterministic verdict is {verdict.upper()} ({conf:.0%} confidence, attack pattern: {attack_type})."
            ))
        else:
            sections.insert(0, (
                f"No active incidents found. Current risk score for {incident.get('user_id') or 'system'}: "
                f"{risk.get('current_user_risk_score', 0)}/100 ({risk.get('risk_tier', 'Monitor')})."
            ))

    if "general" in intents and not sections:
        sections.append(
            "I can investigate incidents, explain risk score calculations (weights, channel contributions, events), "
            "check known-bad IOCs, trace RPG blast radius, check sent email notifications, or retrieve historical memory patterns. "
            "Include a specific TN-... ID or username for targeted analysis."
        )

    if fired and "risk" not in intents:
        findings.append(f"Fired rules: {', '.join(fired)}")
    if identity.get("summary") and identity["summary"] not in findings:
        findings.append(identity["summary"])
    if intel.get("summary") and intel["summary"] not in findings:
        findings.append(intel["summary"])
    if risk.get("summary") and risk["summary"] not in findings:
        findings.append(risk["summary"])
    if memory_patterns.get("patterns"):
        findings.append(f"Historical memory: {len(memory_patterns['patterns'])} prior record(s) found.")
    rag_results = rag.get("results") or []
    if rag_results:
        findings.append(f"Hybrid RAG ({rag.get('retrieval_method')}): {len(rag_results)} evidence/playbook match(es).")

    follow_ups = [
        "Explain how the final risk score was calculated",
        "Show RPG blast radius and reachable assets",
        "Check matched known-bad IOCs and playbooks",
        "Show historical incident patterns from memory",
    ]
    return "\n\n".join(sections), findings, follow_ups


_COPILOT_SCHEMA: dict[str, Any] = {
    "required": ["answer", "key_findings"],
    "properties": {
        "answer": {"type": "string"},
        "key_findings": {"type": "array"},
        "follow_ups": {"type": "array"},
    },
}


def chat(
    message: str,
    *,
    user: dict[str, Any],
    conversation_id: str | None = None,
    incident_id: str | None = None,
    user_id: str | None = None,
    llm_client: LLMClient | None = None,
) -> dict[str, Any]:
    """Handle one read-only Copilot turn with multi-agent DAG + RAG + Memory."""
    clean_message = (message or "").strip()
    if not clean_message:
        raise ValueError("Message cannot be empty.")
    if len(clean_message) > 2000:
        raise ValueError("Message exceeds 2000 characters.")

    conv_id = (conversation_id or "").strip() or f"COP-{uuid4().hex[:12].upper()}"
    with _LOCK:
        session = _SESSIONS.get(conv_id)
        if session is not None and session["owner_id"] != user["id"]:
            raise CopilotAccessError("You do not have access to this Copilot conversation.")
        if session is None:
            session = {
                "conversation_id": conv_id,
                "owner_id": user["id"],
                "created_at": now_iso(),
                "updated_at": now_iso(),
                "last_incident_id": None,
                "last_user_id": None,
                "messages": [],
            }
            _SESSIONS[conv_id] = session
        session_snapshot = dict(session)

    intents = _detect_intents(clean_message)
    incident, resolved_user_id, user_explicit = _resolve_context(
        clean_message,
        session=session_snapshot,
        explicit_incident_id=incident_id,
        explicit_user_id=user_id,
    )

    client = llm_client or LLMClient.for_copilot()
    nodes = _build_copilot_dag(incident, clean_message, intents)
    plan_meta = {
        "plan_id": f"COPDAG-{uuid4().hex[:8].upper()}",
        "plan_source": "copilot_dag",
    }

    # When no specific incident/user ID is targeted and there are multiple active incidents,
    # aggregate read-only DAG + memory results across ALL active incidents.
    has_explicit_target = bool(
        incident_id
        or user_id
        or _INC_ID_RE.search(clean_message)
        or _TN_LABEL_RE.search(clean_message)
    )
    all_incidents = list_incidents()
    if user_explicit and resolved_user_id:
        all_incidents = [i for i in all_incidents if str(i.get("user_id") or "").lower() == resolved_user_id.lower()]
    active_incidents = [
        i for i in all_incidents
        if str(i.get("status") or "").lower() not in {"resolved", "dismissed"}
    ]
    active_incidents.sort(key=lambda i: (float(i.get("risk_score") or 0), str(i.get("updated_at") or "")), reverse=True)

    text_lower = clean_message.lower()
    wants_all = "list_active" in intents or any(k in text_lower for k in ("all active", "all incidents", "every incident"))
    wants_latest = any(k in text_lower for k in ("latest", "newest", "most recent", "last incident"))
    multi_active_mode = (not has_explicit_target) and (not wants_latest) and wants_all and (not user_explicit)

    ambiguous_others = [
        (i.get("incident_label") or i["id"])
        for i in active_incidents
        if i["id"] != incident.get("id")
    ] if (not has_explicit_target and not session_snapshot.get("last_incident_id") and len(active_incidents) > 1) else None

    dag_result = execute_dag(incident, nodes, plan_meta=plan_meta)
    memory_patterns = agent_memory.retrieve_historical_patterns(incident, limit=5)

    if multi_active_mode and active_incidents:
        per_inc_sections: list[str] = [
            f"Found {len(active_incidents)} active incident(s) ({len(all_incidents)} total):"
        ]
        det_findings: list[str] = []
        for idx, act_inc in enumerate(active_incidents[:10], start=1):
            lbl = act_inc.get("incident_label") or act_inc["id"]
            if "list_active" in intents:
                per_inc_sections.append(
                    f"{idx}. {lbl} ({act_inc['id']}) · user: {act_inc.get('user_id') or 'unknown'} · "
                    f"severity: {act_inc.get('severity', 'n/a')} · status: {act_inc.get('status', 'open')} · "
                    f"risk: {act_inc.get('risk_score', 0)}/100"
                )
                det_findings.append(
                    f"{lbl}: user={act_inc.get('user_id') or 'unknown'}, risk={act_inc.get('risk_score', 0)}/100"
                )
            else:
                act_dag = (
                    dag_result
                    if act_inc["id"] == incident.get("id")
                    else execute_dag(act_inc, _build_copilot_dag(act_inc, clean_message, intents), plan_meta=plan_meta)
                )
                act_mem = (
                    memory_patterns
                    if act_inc["id"] == incident.get("id")
                    else agent_memory.retrieve_historical_patterns(act_inc, limit=2)
                )
                act_ans, act_finds, _ = _synthesize_deterministic(
                    clean_message,
                    (intents - {"list_active"}) or {"investigate"},
                    act_inc,
                    act_dag,
                    act_mem,
                    user=user,
                    explicit_target=True,
                )
                per_inc_sections.append(f"[{idx}] {lbl} ({act_inc['id']})\n{act_ans}")
                det_findings.extend(f"{lbl}: {f}" for f in act_finds[:2])
        det_answer = "\n\n".join(per_inc_sections)
        det_follow_ups = [
            "Explain how the final risk score was calculated",
            "Show RPG blast radius and reachable assets",
            "Check matched known-bad IOCs and playbooks",
            "Show historical incident patterns from memory",
        ]
        rag_results = ((dag_result.get("outputs") or {}).get("rag_retrieval") or {}).get("results") or []
    else:
        det_answer, det_findings, det_follow_ups = _synthesize_deterministic(
            clean_message,
            intents,
            incident,
            dag_result,
            memory_patterns,
            ambiguous_others=ambiguous_others,
            filter_user_id=resolved_user_id if user_explicit else None,
            user=user,
            explicit_target=has_explicit_target,
        )
        rag_results = ((dag_result.get("outputs") or {}).get("rag_retrieval") or {}).get("results") or []
    sources = [
        {
            "doc_id": r.get("doc_id"),
            "source_type": r.get("source_type"),
            "source_ref": r.get("source_ref"),
            "timestamp": r.get("timestamp"),
            "score": r.get("score"),
            "provenance": r.get("provenance"),
        }
        for r in rag_results[:6]
    ]

    answer = det_answer
    key_findings = det_findings
    follow_ups = det_follow_ups
    llm_used = False

    if client.is_available() and "list_active" not in intents:
        outputs = dag_result.get("outputs") or {}
        recent_history = [
            f"{m.get('role')}:{str(m.get('message') or '')[:100]}"
            for m in (session_snapshot.get("messages") or [])[-2:]
        ]
        risk_live = compute_risk(resolved_user_id) if resolved_user_id else None
        notif_summary = None
        if "notifications" in intents:
            _, _, notif_summary = _format_email_notifications(
                clean_message, incident, user=user, explicit_target=has_explicit_target
            )
        grounded_context = {
            "q": clean_message,
            "history": recent_history,
            "incident": f"{incident.get('incident_label') or incident.get('id')} ({incident.get('id')}) user={resolved_user_id} sev={incident.get('severity')}",
            "findings": det_findings[:4],
            "agent_outputs": {
                "verdict": (outputs.get("deterministic_rules") or {}).get("verdict"),
                "rules": (outputs.get("deterministic_rules") or {}).get("fired_rules"),
                "risk_engine": {
                    "score": risk_live.get("score"),
                    "channels": {
                        k: v.get("contribution")
                        for k, v in (risk_live.get("breakdown") or {}).items()
                        if v.get("contribution")
                    },
                } if risk_live else None,
                "email_notifications": notif_summary,
            },
            "sources": [s.get("doc_id") for s in sources[:3]],
        }
        prompt_focus = (
            "Answer the email/notification question in 2-3 clear sentences using ONLY the JSON below "
            "(include sent/skipped/failed counts, recipients, subjects, and any errors)."
            if "notifications" in intents
            else "Explain these TrustNet findings in 2-3 clear sentences using ONLY the JSON below (include incident label, user, verdict, and risk score)."
        )
        llm_resp = client.generate_json(
            f"{prompt_focus} "
            'Return JSON: {"answer":"<2-3 sentences>","key_findings":["<finding1>","<finding2>"]}.\n'
            f"Data:{json.dumps(grounded_context, separators=(',', ':'), default=str)}",
            _COPILOT_SCHEMA,
        )
        if llm_resp.ok and llm_resp.data:
            answer = str(llm_resp.data["answer"]).strip() or det_answer
            key_findings = [str(x) for x in (llm_resp.data.get("key_findings") or det_findings)[:6]]
            if llm_resp.data.get("follow_ups"):
                follow_ups = [str(x) for x in llm_resp.data["follow_ups"][:4]]
            llm_used = True

    dag_trace = dag_result.get("trace") or {}
    agent_activity = [
        {
            "id": n.get("id"),
            "task": n.get("task"),
            "status": n.get("status"),
            "duration_ms": n.get("duration_ms"),
        }
        for n in (dag_trace.get("nodes") or [])
    ]

    turn_record = {
        "id": f"MSG-{uuid4().hex[:10].upper()}",
        "role": "assistant",
        "message": answer,
        "key_findings": key_findings,
        "agent_activity": agent_activity,
        "sources": sources,
        "suggested_follow_ups": follow_ups,
        "llm_used": llm_used,
        "created_at": now_iso(),
    }

    with _LOCK:
        target_session = _SESSIONS[conv_id]
        target_session["updated_at"] = now_iso()
        if incident.get("id") != "COPILOT-CTX":
            target_session["last_incident_id"] = incident.get("id")
        if resolved_user_id:
            target_session["last_user_id"] = resolved_user_id
        target_session["messages"].append({
            "id": f"MSG-{uuid4().hex[:10].upper()}",
            "role": "user",
            "message": clean_message,
            "created_at": now_iso(),
        })
        target_session["messages"].append(turn_record)
        target_session["messages"] = target_session["messages"][-MAX_HISTORY_MESSAGES:]

    audit(
        "copilot",
        "query",
        incident=incident if incident.get("id") != "COPILOT-CTX" else None,
        actor=f"user:{user['id']}",
        payload={
            "conversation_id": conv_id,
            "intents": sorted(intents),
            "dag_plan_id": dag_trace.get("plan_id"),
            "dag_status": dag_trace.get("status"),
            "llm_used": llm_used,
            "llm_provider": client.config.provider if llm_used else "none",
            "llm_model": client.config.model if llm_used else "",
            "read_only": True,
        },
    )

    return {
        "conversation_id": conv_id,
        "read_only": True,
        "advisory_only": True,
        "llm_used": llm_used,
        "llm_provider": client.config.provider if llm_used else "none",
        "llm_model": client.config.model if llm_used else "",
        "resolved_incident_id": None if incident.get("id") == "COPILOT-CTX" else incident.get("id"),
        "resolved_user_id": resolved_user_id,
        "answer": answer,
        "key_findings": key_findings,
        "agent_activity": agent_activity,
        "dag_trace": dag_trace,
        "sources": sources,
        "suggested_follow_ups": follow_ups,
    }


def get_history(conversation_id: str, *, user: dict[str, Any]) -> dict[str, Any] | None:
    with _LOCK:
        session = _SESSIONS.get(conversation_id)
        if session is None:
            return None
        if session["owner_id"] != user["id"]:
            raise CopilotAccessError("You do not have access to this Copilot conversation.")
        return {
            "conversation_id": session["conversation_id"],
            "last_incident_id": session["last_incident_id"],
            "last_user_id": session["last_user_id"],
            "messages": list(session["messages"]),
        }


def reset_copilot_sessions() -> None:
    with _LOCK:
        _SESSIONS.clear()
