"""Specialized Risk Analysis Agent (read-only) for TrustNet AI 2.0.

Consumes deterministic ``risk_engine`` outputs, analyzes RPG blast radius
(``network_topology.build_network_topology``), and correlates findings from
the Investigator, Identity, and Threat Intelligence agents without modifying
authoritative risk scores.
"""

from __future__ import annotations

from typing import Any

from models.network_topology import build_network_topology
from models.risk_engine import compute_risk, risk_tier_for_score


def _compute_blast_radius(user_id: str) -> dict[str, Any]:
    if not user_id:
        return {"reachable_assets": [], "asset_count": 0, "highest_propagation_risk": 0.0}
    try:
        topology = build_network_topology()
    except Exception:
        return {"reachable_assets": [], "asset_count": 0, "highest_propagation_risk": 0.0}

    nodes = {n["id"]: n for n in topology.get("nodes", [])}
    assets_meta = {a["asset_id"]: a for a in topology.get("assets", [])}
    start = f"user:{user_id}"
    if start not in nodes:
        return {"reachable_assets": [], "asset_count": 0, "highest_propagation_risk": 0.0}

    seen = {start}
    queue = [start]
    while queue:
        cur = queue.pop(0)
        for edge in topology.get("edges", []):
            if edge.get("from") == cur and edge.get("active", True) and edge.get("to") not in seen:
                seen.add(edge["to"])
                queue.append(edge["to"])

    reachable = sorted(
        (
            {
                "asset_id": nid.split(":", 1)[1],
                "label": nodes[nid].get("label"),
                "criticality": assets_meta.get(nid.split(":", 1)[1], {}).get("criticality"),
                "propagation_risk": float(nodes[nid].get("propagationRisk") or 0.0),
            }
            for nid in seen
            if nid.startswith("asset:")
        ),
        key=lambda item: -item["propagation_risk"],
    )
    highest = reachable[0]["propagation_risk"] if reachable else 0.0
    return {
        "reachable_assets": reachable[:8],
        "asset_count": len(reachable),
        "highest_propagation_risk": highest,
    }


def analyze_risk(
    incident: dict[str, Any],
    *,
    upstream_outputs: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Synthesize deterministic risk factors, RPG blast radius, and correlated agent signals."""
    user_id = str(incident.get("user_id") or "").strip()
    live_risk = compute_risk(user_id) if user_id else {
        "score": float(incident.get("risk_score") or 0),
        "tier": risk_tier_for_score(float(incident.get("risk_score") or 0)),
        "breakdown": incident.get("risk_breakdown") or {},
    }
    incident_score = float(incident.get("risk_score") or 0)
    live_score = float(live_risk.get("score") or 0)
    tier = str(live_risk.get("tier") or risk_tier_for_score(live_score))
    breakdown = live_risk.get("breakdown") or incident.get("risk_breakdown") or {}

    blast_radius = _compute_blast_radius(user_id)

    deps = upstream_outputs or {}
    rules_out = deps.get("deterministic_rules") or {}
    identity_out = deps.get("identity_analysis") or {}
    intel_out = deps.get("threat_intel_analysis") or {}
    rag_out = deps.get("rag_retrieval") or {}
    rag_refs = [
        {"doc_id": r.get("doc_id"), "source_ref": r.get("source_ref"), "score": r.get("score")}
        for r in (rag_out.get("results") or intel_out.get("rag_context") or [])[:5]
    ]

    contributing_factors: list[str] = []
    if breakdown.get("behavioral", {}).get("score"):
        contributing_factors.append(f"behavioral/CSF score={breakdown['behavioral']['score']}")
    if breakdown.get("isolation_forest", {}).get("score"):
        contributing_factors.append(f"isolation_forest={breakdown['isolation_forest']['score']}")
    if breakdown.get("classifier", {}).get("label") not in (None, "benign", "unknown"):
        clf = breakdown["classifier"]
        contributing_factors.append(f"classifier={clf.get('label')} ({clf.get('confidence')}%)")
    if breakdown.get("device_trust", {}).get("status") in {"unknown", "flagged"}:
        contributing_factors.append(f"device_trust={breakdown['device_trust']['status']}")
    if rules_out.get("fired_rules"):
        contributing_factors.append(f"rules_fired={','.join(rules_out['fired_rules'])}")
    if identity_out.get("signals"):
        contributing_factors.append(f"identity_signals={','.join(identity_out['signals'])}")
    if intel_out.get("matched_ioc_count"):
        contributing_factors.append(f"matched_iocs={intel_out['matched_ioc_count']}")
    if blast_radius["asset_count"]:
        contributing_factors.append(
            f"rpg_reachable_assets={blast_radius['asset_count']} (max_prop={blast_radius['highest_propagation_risk']}%)"
        )

    return {
        "agent": "risk_analysis",
        "read_only": True,
        "authoritative_risk_unchanged": True,
        "user_id": user_id or None,
        "incident_risk_score": incident_score,
        "current_user_risk_score": live_score,
        "risk_tier": tier,
        "blast_radius": blast_radius,
        "contributing_factors": contributing_factors,
        "rag_references": rag_refs,
        "provenance": [
            "risk_engine:compute_risk",
            "rpg:build_network_topology",
            "agent:investigator",
            "agent:identity",
            "agent:threat_intel",
        ],
        "summary": (
            f"Risk {live_score}/100 ({tier}), incident_score={incident_score}/100, "
            f"RPG reachable_assets={blast_radius['asset_count']}, "
            f"factors={len(contributing_factors)}"
        ),
    }
