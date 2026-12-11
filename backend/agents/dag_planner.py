"""Dynamic DAG-based investigation planner and parallel read-only executor.

All DAG tasks are strictly read-only and reuse existing TrustNet modules
(``investigator``, ``risk_engine``, ``network_topology``, ``device_registry``).
LLM planning is advisory-only and falls back deterministically when disabled
or unavailable.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeoutError
from dataclasses import dataclass, field
import os
import time
from typing import Any, Callable
from uuid import uuid4

from agents import investigator
from agents.hybrid_rag import retrieve_context
from agents.identity_agent import analyze_identity
from agents.llm_client import LLMClient
from agents.risk_analysis_agent import analyze_risk
from agents.threat_intel_agent import analyze_threat_intel
from models.network_topology import build_network_topology
from models.risk_engine import compute_risk

_TRUTHY = {"1", "true", "yes", "on"}
DEFAULT_MAX_NODES = 12
DEFAULT_MAX_DEPTH = 6


def is_agentic_enabled() -> bool:
    """Return True only when TRUSTNET_AGENTIC_ENABLED is explicitly enabled."""
    return os.environ.get("TRUSTNET_AGENTIC_ENABLED", "false").strip().lower() in _TRUTHY


class DAGValidationError(ValueError):
    """Raised when a proposed investigation DAG is invalid, cyclic, or exceeds limits."""


@dataclass(frozen=True)
class DAGNode:
    id: str
    task: str
    depends_on: tuple[str, ...] = ()
    params: dict[str, Any] = field(default_factory=dict)


TaskHandler = Callable[[dict[str, Any], dict[str, Any], dict[str, Any]], dict[str, Any]]


def _task_evidence_timeline(incident: dict[str, Any], _deps: dict[str, Any], params: dict[str, Any]) -> dict[str, Any]:
    minutes = int(params.get("minutes", 60))
    tools = investigator.EvidenceTools(incident)
    attempts = tools.login_attempts(minutes)
    events = tools.user_events(minutes, limit=100)
    return {
        "failed_logins": sum(1 for a in attempts if not a.get("success")),
        "successful_logins": sum(1 for a in attempts if a.get("success")),
        "unique_ips": sorted({a["ip"] for a in attempts if a.get("ip")} | {e["ip_address"] for e in events if e.get("ip_address")}),
        "event_count": len(events),
        "read_only": True,
    }


def _task_device_posture(incident: dict[str, Any], _deps: dict[str, Any], _params: dict[str, Any]) -> dict[str, Any]:
    tools = investigator.EvidenceTools(incident)
    device = tools.device()
    return {
        "device_id": incident.get("device_id"),
        "present": device is not None,
        "trust_status": (device or {}).get("trust_status"),
        "quarantined": bool((device or {}).get("quarantined")),
        "read_only": True,
    }


def _task_deterministic_rules(incident: dict[str, Any], _deps: dict[str, Any], _params: dict[str, Any]) -> dict[str, Any]:
    finding = investigator.investigate(incident)
    return {
        "investigation": finding,
        "verdict": finding["verdict"],
        "confidence": finding["confidence"],
        "fired_rules": finding["fired_rules"],
        "attack_type": finding.get("attack_type"),
        "read_only": True,
    }


def _task_risk_context(incident: dict[str, Any], _deps: dict[str, Any], _params: dict[str, Any]) -> dict[str, Any]:
    user_id = str(incident.get("user_id") or "")
    live_risk = compute_risk(user_id) if user_id else {"score": incident.get("risk_score", 0), "tier": "Monitor"}
    return {
        "user_id": user_id or None,
        "incident_risk_score": incident.get("risk_score"),
        "current_user_risk_score": live_risk.get("score"),
        "current_tier": live_risk.get("tier"),
        "read_only": True,
    }


def _task_blast_radius(incident: dict[str, Any], _deps: dict[str, Any], _params: dict[str, Any]) -> dict[str, Any]:
    user_id = str(incident.get("user_id") or "")
    if not user_id:
        return {"reachable_assets": [], "asset_count": 0, "read_only": True}
    topology = build_network_topology()
    nodes = {n["id"]: n for n in topology.get("nodes", [])}
    start = f"user:{user_id}"
    if start not in nodes:
        return {"reachable_assets": [], "asset_count": 0, "read_only": True}
    seen = {start}
    queue = [start]
    while queue:
        cur = queue.pop(0)
        for edge in topology.get("edges", []):
            if edge.get("from") == cur and edge.get("active", True) and edge.get("to") not in seen:
                seen.add(edge["to"])
                queue.append(edge["to"])
    assets = sorted(
        (
            {
                "id": nid.split(":", 1)[1],
                "label": nodes[nid].get("label"),
                "propagation_risk": nodes[nid].get("propagationRisk"),
            }
            for nid in seen
            if nid.startswith("asset:")
        ),
        key=lambda item: -(float(item.get("propagation_risk") or 0)),
    )
    return {"reachable_assets": assets[:8], "asset_count": len(assets), "read_only": True}


def _task_identity_analysis(incident: dict[str, Any], _deps: dict[str, Any], params: dict[str, Any]) -> dict[str, Any]:
    return analyze_identity(incident, window_minutes=int(params.get("minutes", 60)))


def _task_threat_intel_analysis(incident: dict[str, Any], _deps: dict[str, Any], params: dict[str, Any]) -> dict[str, Any]:
    return analyze_threat_intel(incident, window_minutes=int(params.get("minutes", 60)))


def _task_risk_analysis(incident: dict[str, Any], deps: dict[str, Any], _params: dict[str, Any]) -> dict[str, Any]:
    return analyze_risk(incident, upstream_outputs=deps)


def _task_rag_retrieval(incident: dict[str, Any], _deps: dict[str, Any], params: dict[str, Any]) -> dict[str, Any]:
    limit = int(params.get("limit", 8))
    return retrieve_context(incident, query=params.get("query"), limit=limit)


def _task_correlate_findings(incident: dict[str, Any], deps: dict[str, Any], _params: dict[str, Any]) -> dict[str, Any]:
    rules_out = deps.get("deterministic_rules") or {}
    timeline_out = deps.get("evidence_timeline") or {}
    risk_out = deps.get("risk_analysis") or deps.get("risk_context") or {}
    blast_out = risk_out.get("blast_radius") or deps.get("blast_radius") or {}
    identity_out = deps.get("identity_analysis") or {}
    intel_out = deps.get("threat_intel_analysis") or {}
    device_out = identity_out.get("device_posture") or deps.get("device_posture") or {}
    fired = rules_out.get("fired_rules") or []
    verdict = rules_out.get("verdict") or "inconclusive"
    confidence = rules_out.get("confidence") or 0.0
    parts = [
        f"Deterministic verdict={verdict} (confidence={confidence:.2f}, rules={len(fired)})",
    ]
    if identity_out:
        parts.append(f"identity_signals={len(identity_out.get('signals', []))}")
    elif timeline_out:
        parts.append(f"failed_logins={timeline_out.get('failed_logins', 0)}")
    if intel_out:
        parts.append(f"matched_iocs={intel_out.get('matched_ioc_count', 0)}")
    if device_out.get("device_id"):
        parts.append(f"device_trust={device_out.get('trust_status')}")
    if risk_out.get("current_user_risk_score") is not None:
        parts.append(f"risk={risk_out.get('current_user_risk_score')}/100 ({risk_out.get('risk_tier') or risk_out.get('current_tier')})")
    if blast_out.get("asset_count"):
        parts.append(f"reachable_assets={blast_out['asset_count']}")
    return {
        "advisory_summary": "; ".join(parts),
        "recommended_action": (rules_out.get("attack_type") or {}).get("recommended_action"),
        "read_only": True,
    }


READ_ONLY_TASKS: dict[str, TaskHandler] = {
    "evidence_timeline": _task_evidence_timeline,
    "device_posture": _task_device_posture,
    "deterministic_rules": _task_deterministic_rules,
    "risk_context": _task_risk_context,
    "blast_radius": _task_blast_radius,
    "identity_analysis": _task_identity_analysis,
    "threat_intel_analysis": _task_threat_intel_analysis,
    "risk_analysis": _task_risk_analysis,
    "rag_retrieval": _task_rag_retrieval,
    "correlate_findings": _task_correlate_findings,
}


def validate_dag(
    nodes: list[DAGNode] | list[dict[str, Any]],
    *,
    allowed_tasks: set[str] | None = None,
    max_nodes: int = DEFAULT_MAX_NODES,
    max_depth: int = DEFAULT_MAX_DEPTH,
) -> tuple[list[DAGNode], int]:
    """Validate DAG structure, allowlisted tasks, acyclicity, node count, and depth.

    Returns ``(normalized_nodes, depth)`` or raises ``DAGValidationError``.
    """
    if not isinstance(nodes, list) or not nodes:
        raise DAGValidationError("DAG must contain at least one node.")
    if len(nodes) > max_nodes:
        raise DAGValidationError(f"DAG exceeds max_nodes limit ({len(nodes)} > {max_nodes}).")

    allowed = allowed_tasks if allowed_tasks is not None else set(READ_ONLY_TASKS.keys())
    normalized: list[DAGNode] = []
    seen_ids: set[str] = set()

    for raw in nodes:
        if isinstance(raw, DAGNode):
            node = raw
        elif isinstance(raw, dict):
            node_id = str(raw.get("id") or "").strip()
            task = str(raw.get("task") or "").strip()
            deps = raw.get("depends_on") or []
            if not isinstance(deps, list):
                raise DAGValidationError(f"Node '{node_id}' depends_on must be a list.")
            params = raw.get("params") or {}
            if not isinstance(params, dict):
                raise DAGValidationError(f"Node '{node_id}' params must be an object.")
            node = DAGNode(id=node_id, task=task, depends_on=tuple(str(d) for d in deps), params=params)
        else:
            raise DAGValidationError("Invalid DAG node entry.")

        if not node.id:
            raise DAGValidationError("DAG node id cannot be empty.")
        if node.id in seen_ids:
            raise DAGValidationError(f"Duplicate DAG node id '{node.id}'.")
        if node.task not in allowed:
            raise DAGValidationError(f"Task '{node.task}' is not in the read-only task allowlist.")
        seen_ids.add(node.id)
        normalized.append(node)

    by_id = {n.id: n for n in normalized}
    for node in normalized:
        for dep in node.depends_on:
            if dep == node.id:
                raise DAGValidationError(f"Node '{node.id}' cannot depend on itself.")
            if dep not in by_id:
                raise DAGValidationError(f"Node '{node.id}' depends on unknown node '{dep}'.")

    # Cycle detection + depth calculation using Kahn's topological sort
    in_degree = {n.id: len(set(n.depends_on)) for n in normalized}
    dependents: dict[str, list[str]] = {n.id: [] for n in normalized}
    for n in normalized:
        for dep in set(n.depends_on):
            dependents[dep].append(n.id)

    depth_of: dict[str, int] = {nid: 1 for nid, deg in in_degree.items() if deg == 0}
    queue = [nid for nid, deg in in_degree.items() if deg == 0]
    visited = 0

    while queue:
        current = queue.pop(0)
        visited += 1
        for child in dependents[current]:
            depth_of[child] = max(depth_of.get(child, 1), depth_of[current] + 1)
            in_degree[child] -= 1
            if in_degree[child] == 0:
                queue.append(child)

    if visited != len(normalized):
        raise DAGValidationError("Cycle detected in investigation DAG.")

    max_observed_depth = max(depth_of.values()) if depth_of else 0
    if max_observed_depth > max_depth:
        raise DAGValidationError(f"DAG exceeds max_depth limit ({max_observed_depth} > {max_depth}).")

    return normalized, max_observed_depth


def default_investigation_dag(incident: dict[str, Any]) -> list[DAGNode]:
    """Build a deterministic parallel read-only investigation DAG using specialized agents."""
    return [
        DAGNode(id="deterministic_rules", task="deterministic_rules"),
        DAGNode(id="identity_analysis", task="identity_analysis"),
        DAGNode(id="threat_intel_analysis", task="threat_intel_analysis"),
        DAGNode(id="rag_retrieval", task="rag_retrieval"),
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


_PLAN_SCHEMA: dict[str, Any] = {
    "required": ["nodes"],
    "properties": {
        "nodes": {"type": "array"},
        "rationale": {"type": "string"},
    },
}


def plan_investigation_dag(
    incident: dict[str, Any],
    *,
    llm_client: LLMClient | None = None,
) -> tuple[list[DAGNode], int, dict[str, Any]]:
    """Plan and validate an investigation DAG, falling back deterministically if LLM is off/unavailable/invalid."""
    client = llm_client or LLMClient()
    meta: dict[str, Any] = {
        "plan_id": f"DAG-{uuid4().hex[:10].upper()}",
        "plan_source": "deterministic",
        "llm_attempted": False,
        "llm_fallback_reason": None,
    }

    if client.is_available():
        meta["llm_attempted"] = True
        prompt = (
            "Plan a read-only cybersecurity investigation DAG for this incident.\n"
            f"Available tasks: {sorted(READ_ONLY_TASKS.keys())}.\n"
            "Always include 'deterministic_rules'. Independent tasks must have depends_on=[].\n"
            f"Incident context: id={incident.get('id')}, user_id={incident.get('user_id')}, "
            f"device_id={incident.get('device_id')}, risk_score={incident.get('risk_score')}, "
            f"severity={incident.get('severity')}.\n"
            "Return JSON: {\"rationale\": \"...\", \"nodes\": [{\"id\": \"...\", \"task\": \"...\", \"depends_on\": [...]}]}"
        )
        resp = client.generate_json(prompt, _PLAN_SCHEMA)
        if resp.ok and resp.data:
            try:
                nodes, depth = validate_dag(resp.data["nodes"])
                if not any(n.task == "deterministic_rules" for n in nodes):
                    raise DAGValidationError("Plan omitted required 'deterministic_rules' task.")
                meta["plan_source"] = "llm"
                meta["llm_provider"] = resp.provider
                meta["llm_model"] = resp.model
                meta["llm_latency_ms"] = resp.latency_ms
                meta["rationale"] = resp.data.get("rationale")
                return nodes, depth, meta
            except DAGValidationError as exc:
                meta["llm_fallback_reason"] = f"Invalid LLM DAG rejected: {exc}"
        else:
            meta["llm_fallback_reason"] = resp.error or "LLM returned unusable output"

    fallback_nodes = default_investigation_dag(incident)
    nodes, depth = validate_dag(fallback_nodes)
    return nodes, depth, meta


def execute_dag(
    incident: dict[str, Any],
    nodes: list[DAGNode] | list[dict[str, Any]],
    *,
    plan_meta: dict[str, Any] | None = None,
    task_registry: dict[str, TaskHandler] | None = None,
    max_workers: int = 4,
    task_timeout_seconds: float = 5.0,
    dag_timeout_seconds: float = 15.0,
) -> dict[str, Any]:
    """Validate and execute a DAG in parallel respecting dependencies, timeouts, and failure isolation."""
    validated_nodes, depth = validate_dag(
        nodes,
        allowed_tasks=set((task_registry or READ_ONLY_TASKS).keys()),
    )
    registry = task_registry or READ_ONLY_TASKS
    started_at = time.perf_counter()
    node_map = {n.id: n for n in validated_nodes}
    outputs: dict[str, dict[str, Any]] = {}
    trace_nodes: dict[str, dict[str, Any]] = {}
    pending = set(node_map.keys())
    completed: set[str] = set()
    overall_status = "completed"

    with ThreadPoolExecutor(max_workers=max(1, min(max_workers, len(validated_nodes)))) as pool:
        while pending:
            elapsed = time.perf_counter() - started_at
            if elapsed >= dag_timeout_seconds:
                overall_status = "timed_out"
                for nid in sorted(pending):
                    node = node_map[nid]
                    trace_nodes[nid] = {
                        "id": nid,
                        "task": node.task,
                        "depends_on": list(node.depends_on),
                        "status": "timed_out",
                        "duration_ms": 0.0,
                        "error": f"DAG budget exceeded ({dag_timeout_seconds}s)",
                    }
                break

            ready = [
                node_map[nid]
                for nid in sorted(pending)
                if all(dep in completed for dep in node_map[nid].depends_on)
            ]
            if not ready:
                overall_status = "failed"
                break

            futures = {}
            node_start: dict[str, float] = {}
            for node in ready:
                dep_outputs = {dep: outputs.get(dep, {}) for dep in node.depends_on}
                node_start[node.id] = time.perf_counter()
                futures[node.id] = pool.submit(registry[node.task], incident, dep_outputs, node.params)

            remaining_dag = max(0.05, dag_timeout_seconds - (time.perf_counter() - started_at))
            per_wait = min(task_timeout_seconds, remaining_dag)

            for node in ready:
                nid = node.id
                pending.discard(nid)
                completed.add(nid)
                fut = futures[nid]
                try:
                    result = fut.result(timeout=per_wait)
                    dur_ms = round((time.perf_counter() - node_start[nid]) * 1000, 2)
                    outputs[nid] = result if isinstance(result, dict) else {"value": result}
                    trace_nodes[nid] = {
                        "id": nid,
                        "task": node.task,
                        "depends_on": list(node.depends_on),
                        "status": "completed",
                        "duration_ms": dur_ms,
                        "error": None,
                    }
                except FutureTimeoutError:
                    fut.cancel()
                    dur_ms = round((time.perf_counter() - node_start[nid]) * 1000, 2)
                    overall_status = "partial"
                    trace_nodes[nid] = {
                        "id": nid,
                        "task": node.task,
                        "depends_on": list(node.depends_on),
                        "status": "timed_out",
                        "duration_ms": dur_ms,
                        "error": f"Task exceeded {task_timeout_seconds}s timeout",
                    }
                except Exception as exc:  # noqa: BLE001 - isolate task failure
                    dur_ms = round((time.perf_counter() - node_start[nid]) * 1000, 2)
                    overall_status = "partial"
                    trace_nodes[nid] = {
                        "id": nid,
                        "task": node.task,
                        "depends_on": list(node.depends_on),
                        "status": "failed",
                        "duration_ms": dur_ms,
                        "error": f"{type(exc).__name__}: {exc}",
                    }

    total_ms = round((time.perf_counter() - started_at) * 1000, 2)
    ordered_trace = [trace_nodes[n.id] for n in validated_nodes if n.id in trace_nodes]
    correlate_out = next(
        (outputs[n.id] for n in validated_nodes if n.task == "correlate_findings" and n.id in outputs),
        {},
    )
    rules_out = next(
        (outputs[n.id] for n in validated_nodes if n.task == "deterministic_rules" and n.id in outputs),
        {},
    )
    agent_reports = {
        key: outputs[n.id]
        for key, task_name in (
            ("identity", "identity_analysis"),
            ("threat_intel", "threat_intel_analysis"),
            ("risk_analysis", "risk_analysis"),
            ("rag", "rag_retrieval"),
        )
        for n in validated_nodes
        if n.task == task_name and n.id in outputs
    }
    trace = {
        **(plan_meta or {"plan_id": f"DAG-{uuid4().hex[:10].upper()}", "plan_source": "deterministic"}),
        "status": overall_status,
        "max_depth": depth,
        "node_count": len(validated_nodes),
        "duration_ms": total_ms,
        "nodes": ordered_trace,
        "advisory_summary": correlate_out.get("advisory_summary"),
    }
    return {
        "trace": trace,
        "outputs": outputs,
        "investigation": rules_out.get("investigation"),
        "agent_reports": agent_reports,
    }
