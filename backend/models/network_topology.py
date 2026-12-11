"""Build the dashboard topology from live identities, devices, and asset policy."""

from __future__ import annotations

import json
import math
from typing import Any

from models.database import get_db_connection
from models.device_registry import list_devices
from models.incident_store import list_incidents
from models.security_auth import list_users

_DEMO_ASSETS = (
    ("asset-people-api", "People Directory API", "app", 3, "internal"),
    ("asset-analytics-db", "Analytics Warehouse", "database", 4, "confidential"),
    ("asset-identity-vault", "Identity Vault", "database", 5, "restricted"),
    ("admin-db", "Administration Database", "database", 5, "restricted"),
    ("finance-db", "Finance Database", "database", 5, "restricted"),
    ("hr-records", "Human Resources Records", "database", 4, "confidential"),
    ("file-export-log", "File Export Log", "service", 4, "confidential"),
)

# Demo authorization is least-privilege: analysts and viewers cannot write or
# reach the restricted identity vault.
_DEMO_POLICIES = (
    ("admin", "asset-people-api", "read", 1),
    ("admin", "asset-people-api", "write", 1),
    ("admin", "asset-analytics-db", "read", 1),
    ("admin", "asset-analytics-db", "write", 1),
    ("admin", "asset-identity-vault", "read", 1),
    ("admin", "asset-identity-vault", "write", 1),
    ("analyst", "asset-people-api", "read", 1),
    ("analyst", "asset-analytics-db", "read", 1),
    ("viewer", "asset-people-api", "read", 1),
    ("admin", "admin-db", "read", 1),
    ("admin", "admin-db", "write", 1),
    ("admin", "finance-db", "read", 1),
    ("admin", "finance-db", "write", 1),
    ("admin", "hr-records", "read", 1),
    ("admin", "file-export-log", "read", 1),
    ("analyst", "finance-db", "read", 1),
    ("analyst", "hr-records", "read", 1),
    ("analyst", "file-export-log", "read", 1),
)

PROPAGATION_VERSION = "risk-propagation-v1"
PROPAGATION_DECAY = 0.8
PROPAGATION_WEIGHTS = {"registered_device": 1.0, "read_policy": 0.6}


def filter_topology_scope(
    users: list[dict[str, Any]],
    devices: list[dict[str, Any]],
    incidents: list[dict[str, Any]],
    synthetic_users: set[str],
    include_simulated: bool,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    if include_simulated:
        return users, devices, incidents
    scoped_users = [user for user in users if user["id"] not in synthetic_users]
    scoped_user_ids = {user["id"] for user in scoped_users}
    scoped_devices = [
        device for device in devices
        if device["user_id"] in scoped_user_ids
        and not device["is_synthetic"]
    ]
    scoped_incidents = [
        incident for incident in incidents
        if not incident.get("replay_id") and incident["user_id"] not in synthetic_users
    ]
    return scoped_users, scoped_devices, scoped_incidents


def calculate_risk_propagation(nodes: list[dict[str, Any]], edges: list[dict[str, Any]]) -> dict[str, Any]:
    """Return deterministic maximum-contribution paths for the documented model."""
    by_id = {node["id"]: node for node in nodes}
    edges_by_source: dict[str, list[dict[str, Any]]] = {}
    for edge in sorted(edges, key=lambda item: (item["from"], item["to"])):
        if not edge.get("active") or edge.get("accessAttempt") or edge.get("allowed") is False:
            continue
        if edge["from"] not in by_id or edge["to"] not in by_id:
            continue
        edges_by_source.setdefault(edge["from"], []).append(edge)

    paths_by_source_asset: dict[tuple[str, str], dict[str, Any]] = {}
    unscored_sources: list[dict[str, str]] = []
    node_risks = {node["id"]: 0.0 for node in nodes}
    best_asset: dict[str, dict[str, Any]] = {}
    sources = sorted(
        (node for node in nodes if node.get("type") in {"user", "device"}),
        key=lambda node: node["id"],
    )
    for source in sources:
        raw_risk = source.get("sourceRisk")
        try:
            source_risk = float(raw_risk)
        except (TypeError, ValueError):
            source_risk = math.nan
        if not math.isfinite(source_risk):
            unscored_sources.append({
                "source_id": source["id"],
                "reason": "No fused user-risk score is recorded for this identity or its owner.",
            })
            continue
        source_risk = max(0.0, min(100.0, source_risk))
        node_risks[source["id"]] = max(node_risks[source["id"]], source_risk)
        best: dict[str, tuple[float, list[dict[str, Any]]]] = {source["id"]: (1.0, [])}
        pending = [source["id"]]
        while pending:
            current_id = pending.pop(0)
            prior_factor, prior_hops = best[current_id]
            for edge in edges_by_source.get(current_id, []):
                target = by_id[edge["to"]]
                is_asset = target["id"].startswith("asset:")
                if not is_asset and target.get("type") != "device":
                    continue
                weight = PROPAGATION_WEIGHTS["read_policy" if is_asset else "registered_device"]
                factor = prior_factor * weight * PROPAGATION_DECAY
                existing = best.get(target["id"])
                if existing and factor <= existing[0] + 1e-12:
                    continue
                contribution = max(0.0, min(100.0, source_risk * factor))
                hop = {
                    "from": current_id,
                    "to": target["id"],
                    "permission": "read policy" if is_asset else "registered device",
                    "weight": weight,
                    "decay": PROPAGATION_DECAY,
                    "factor": factor,
                    "contribution": contribution,
                }
                hops = [*prior_hops, hop]
                best[target["id"]] = (factor, hops)
                node_risks[target["id"]] = max(node_risks[target["id"]], contribution)
                if is_asset:
                    candidate = {
                        "source_id": source["id"],
                        "asset_id": target["id"],
                        "source_risk": source_risk,
                        "contribution": contribution,
                        "hops": hops,
                    }
                    current_best = best_asset.get(target["id"])
                    if current_best is None or contribution > current_best["contribution"] or (
                        contribution == current_best["contribution"]
                        and source["id"] < current_best["source_id"]
                    ):
                        best_asset[target["id"]] = candidate
                    paths_by_source_asset[(source["id"], target["id"])] = candidate
                else:
                    pending.append(target["id"])

    paths = sorted(paths_by_source_asset.values(), key=lambda path: (path["source_id"], path["asset_id"]))
    simulated_overlays = []
    for source in sources:
        if source.get("type") != "user" or not source.get("isSynthetic", source.get("is_synthetic", False)):
            continue
        source_paths = [path for path in paths if path["source_id"] == source["id"]]
        if not source_paths:
            continue
        highest_path = min(source_paths, key=lambda path: (-path["contribution"], path["asset_id"]))
        ordered_paths = sorted(
            source_paths,
            key=lambda path: (
                path["contribution"],
                path["asset_id"] == highest_path["asset_id"],
                path["asset_id"],
            ),
        )
        unique_edges: dict[tuple[str, str], dict[str, Any]] = {}
        edge_ranks: dict[tuple[str, str], int] = {}
        for path_rank, path in enumerate(ordered_paths):
            for phase, hop in enumerate(path["hops"], start=1):
                key = (hop["from"], hop["to"])
                edge = unique_edges.get(key)
                if edge is None:
                    edge = {
                        **hop,
                        "phase": phase,
                        "asset_id": path["asset_id"],
                        "path_contribution": path["contribution"],
                        "is_highest_risk_path": path["asset_id"] == highest_path["asset_id"],
                    }
                    unique_edges[key] = edge
                    edge_ranks[key] = path_rank
                else:
                    edge["is_highest_risk_path"] = (
                        edge["is_highest_risk_path"] or path["asset_id"] == highest_path["asset_id"]
                    )
                    if hop["contribution"] > edge["contribution"]:
                        edge["contribution"] = hop["contribution"]
        ordered_edges = sorted(
            unique_edges.values(),
            key=lambda edge: (
                edge["phase"],
                edge_ranks[(edge["from"], edge["to"])],
                edge["asset_id"],
                edge["from"],
                edge["to"],
            ),
        )
        for order, edge in enumerate(ordered_edges):
            edge["order"] = order
        simulated_overlays.append({
            "source_id": source["id"],
            "source_risk": max(0.0, min(100.0, float(source["sourceRisk"]))),
            "paths": ordered_paths,
            "ordered_edges": ordered_edges,
            "highest_risk_asset_id": highest_path["asset_id"],
        })
    asset_risks = {
        asset["id"]: {
            "contribution": best_asset[asset["id"]]["contribution"],
            "source_id": best_asset[asset["id"]]["source_id"],
        }
        for asset in sorted(nodes, key=lambda node: node["id"])
        if asset["id"].startswith("asset:") and asset["id"] in best_asset
    }
    return {
        "model_version": PROPAGATION_VERSION,
        "parameters": {
            "decay": PROPAGATION_DECAY,
            "permission_weights": dict(PROPAGATION_WEIGHTS),
            "score_range": [0, 100],
        },
        "paths": paths,
        "simulated_overlays": simulated_overlays,
        "asset_risks": asset_risks,
        "node_risks": node_risks,
        "unscored_sources": unscored_sources,
    }


def seed_protected_assets() -> None:
    connection = get_db_connection()
    try:
        connection.execute("BEGIN IMMEDIATE")
        connection.executemany(
            """INSERT OR IGNORE INTO protected_assets
               (asset_id, label, asset_type, criticality, classification)
               VALUES (?, ?, ?, ?, ?)""",
            _DEMO_ASSETS,
        )
        connection.executemany(
            """INSERT OR IGNORE INTO asset_policies (role, asset_id, action, allowed)
               VALUES (?, ?, ?, ?)""",
            _DEMO_POLICIES,
        )
        connection.commit()
    finally:
        connection.close()


def list_protected_assets() -> list[dict[str, Any]]:
    connection = get_db_connection()
    try:
        rows = connection.execute(
            """SELECT asset_id, label, asset_type, criticality, classification
               FROM protected_assets ORDER BY criticality DESC, label"""
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        connection.close()


def authorize_asset_read(role: str, asset_id: str) -> dict[str, Any] | None:
    connection = get_db_connection()
    try:
        asset = connection.execute(
            """SELECT asset_id, label, asset_type, criticality, classification
               FROM protected_assets WHERE asset_id = ?""",
            (asset_id,),
        ).fetchone()
        if asset is None:
            return None
        policy = connection.execute(
            """SELECT allowed FROM asset_policies
               WHERE role = ? AND asset_id = ? AND action = 'read'""",
            (role, asset_id),
        ).fetchone()
        return {"asset": dict(asset), "allowed": bool(policy and policy["allowed"])}
    finally:
        connection.close()


def build_network_topology(include_simulated: bool = True) -> dict[str, Any]:
    from models.data_provenance import simulated_user_ids
    from models.account_restrictions import active_restriction
    from models.risk_engine import compute_risk, list_known_users
    synthetic_users = simulated_user_ids()
    users, devices, incidents = filter_topology_scope(
        list_users(),
        list_devices(),
        list_incidents(status="active"),
        synthetic_users,
        include_simulated,
    )
    user_ids = {user["id"] for user in users}
    assets = list_protected_assets()
    asset_ids = {asset["asset_id"] for asset in assets}
    known_risk_users = set(list_known_users())
    fused_risks = {
        user_id: compute_risk(user_id)["score"]
        for user_id in known_risk_users & user_ids
    }
    user_risk: dict[str, float] = {}
    device_risk: dict[str, float] = {}
    compromised_users: set[str] = set()
    compromised_devices: set[str] = set()
    for incident in incidents:
        user_id = incident["user_id"]
        user_risk[user_id] = max(user_risk.get(user_id, 0.0), float(incident["risk_score"]))
        device_id = incident.get("device_id")
        if device_id:
            device_risk[device_id] = max(device_risk.get(device_id, 0.0), float(incident["risk_score"]))
        evidence = [str(item).lower() for item in incident.get("evidence", [])]
        if any("confirmed compromise" in item or "confirmed compromised" in item for item in evidence):
            compromised_users.add(user_id)
            if device_id:
                compromised_devices.add(device_id)

    connection = get_db_connection()
    try:
        policies = connection.execute(
            "SELECT role, asset_id FROM asset_policies WHERE allowed = 1 AND action = 'read'"
        ).fetchall()
    finally:
        connection.close()
    accessible_assets: dict[str, set[str]] = {}
    for policy in policies:
        accessible_assets.setdefault(policy["role"], set()).add(policy["asset_id"])

    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    positions = {
        "user": _column_positions(users, 105),
        "device": _column_positions(devices, 400),
        "asset": _column_positions(assets, 695),
    }

    def add_node(node_id: str, label: str, node_type: str, x: float, y: float, risk: float,
                 criticality: int | None = None, is_synthetic: bool = False,
                 source_risk: float | None = None, incident_linked: bool = False,
                 compromised: bool = False, contained: bool = False,
                 propagation_reason: str = "") -> None:
        extra = {} if criticality is None else {
            "criticality": criticality,
            # Blast radius = propagated risk scaled by the saved asset criticality (F-28).
            "blastRadius": round(risk * criticality / 5),
        }
        nodes.append({
            **extra,
            "id": node_id,
            "label": label,
            "type": node_type,
            "x": x,
            "y": y,
            "compromised": compromised,
            "contained": contained,
            "propagationRisk": round(risk),
            "isSynthetic": is_synthetic,
            "sourceRisk": source_risk,
            "incidentLinked": incident_linked,
            "propagationReason": propagation_reason,
        })

    users_by_id = {user["id"]: user for user in users}
    for user, (x, y) in zip(users, positions["user"]):
        add_node(f"user:{user['id']}", user["email"], "user", x, y, fused_risks.get(user["id"], 0.0),
                 is_synthetic=user["id"] in synthetic_users, source_risk=fused_risks.get(user["id"]),
                 incident_linked=user["id"] in user_risk,
                 compromised=user["id"] in compromised_users,
                 contained=active_restriction(user["id"]) is not None,
                 propagation_reason="Current fused user risk; authorized paths are evaluated separately.")

    for device, (x, y) in zip(devices, positions["device"]):
        user = users_by_id.get(device["user_id"])
        risk = fused_risks.get(device["user_id"], 0.0)
        device_node_id = f"device:{device['device_id']}"
        add_node(device_node_id, device["label"], "device", x, y, risk,
                 is_synthetic=device["is_synthetic"] or device["user_id"] in synthetic_users,
                 source_risk=fused_risks.get(device["user_id"]),
                 incident_linked=device["device_id"] in device_risk,
                 compromised=device["device_id"] in compromised_devices,
                 contained=device["quarantined"] or device["trust_status"] == "revoked",
                 propagation_reason="Proxy of the owner's current fused user risk.")
        if user:
            edges.append({
                "from": f"user:{user['id']}", "to": device_node_id,
                "active": True, "attackPath": False,
            })
            for asset_id in accessible_assets.get(user["role"], set()):
                if asset_id not in asset_ids:
                    continue
                edges.append({
                    "from": device_node_id, "to": f"asset:{asset_id}",
                    "active": True, "attackPath": False,
                })

    # Include real persisted protected-asset access attempts in the topology. A denied
    # access is still an attempted path and is rendered as an attack edge, not as an
    # authorized relationship. Event payloads contain metadata only.
    authorized_asset_risks = calculate_risk_propagation(nodes, edges)["asset_risks"]
    connection = get_db_connection()
    try:
        access_rows = connection.execute(
            "SELECT event_payload FROM security_events WHERE event_category='protected_asset_access' ORDER BY timestamp DESC LIMIT 500"
        ).fetchall()
    finally:
        connection.close()
    access_edges: list[dict[str, Any]] = []
    known_edge_pairs = {(edge["from"], edge["to"]) for edge in edges}
    known_device_ids = {device["device_id"] for device in devices}
    known_asset_ids = {asset["asset_id"] for asset in assets}
    for row in access_rows:
        try:
            payload = json.loads(row["event_payload"] or "{}")
        except (TypeError, ValueError):
            continue
        asset_id = str(payload.get("asset_id") or "")
        device_id = str(payload.get("device_id") or "")
        if asset_id not in known_asset_ids:
            continue
        if device_id in known_device_ids:
            source, target = f"device:{device_id}", f"asset:{asset_id}"
            if (source, target) not in known_edge_pairs:
                access_edges.append({"from": source, "to": target, "active": True,
                                     "attackPath": not bool(payload.get("allowed", False)) or
                                                   authorized_asset_risks.get(target, {}).get("contribution", 0.0) >= 50,
                                     "accessAttempt": True, "allowed": bool(payload.get("allowed", False))})
                known_edge_pairs.add((source, target))

    for asset, (x, y) in zip(assets, positions["asset"]):
        add_node(
            f"asset:{asset['asset_id']}", asset["label"], asset["asset_type"],
            x, y, 0.0, criticality=int(asset["criticality"]),
            propagation_reason="Maximum authorized-path contribution from scored sources; not a sum.",
        )
    edges.extend(access_edges)
    propagation = calculate_risk_propagation(nodes, edges)
    for node in nodes:
        node["propagationRisk"] = round(propagation["node_risks"][node["id"]])
        node["propagationReason"] = (
            "Unscored: no fused user-risk score is recorded."
            if node.get("sourceRisk") is None and node["type"] in {"user", "device"}
            else node["propagationReason"]
        )
    for asset_id, result in propagation["asset_risks"].items():
        result["label"] = next((node["label"] for node in nodes if node["id"] == asset_id), asset_id)
    return {
        "nodes": nodes,
        "edges": edges,
        "assets": assets,
        "policy_default": "deny",
        "propagation": propagation,
    }


def _column_positions(items: list[dict[str, Any]], x: float) -> list[tuple[float, float]]:
    if not items:
        return []
    spacing = 380 / (len(items) + 1)
    return [(x, 50 + spacing * index) for index in range(1, len(items) + 1)]
