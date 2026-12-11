"""Explainable fusion of the security signals currently collected by the demo."""

from __future__ import annotations

import math
from datetime import datetime, timezone
from typing import Any

from models import database as database_module
from models.database import get_db_connection, initialize_database
from models.device_registry import list_devices
from models.network_monitor import network_score_for_user
from models import risk_policy
from models.asset_criticality import exposure_points

# Weighted, bounded, and explicitly documented. Physical telemetry remains a stub.
WEIGHTS = {
    "behavioral": 0.30,
    "anomaly": 0.20,
    "classifier": 0.10,
    "device_trust": 0.20,
    "network": 0.20,
}
DEVICE_PENALTY = {"trusted": 0.0, "unknown": 50.0, "flagged": 100.0}
RESTRICT_THRESHOLD = 61.0
HIGH_RISK_THRESHOLD = RESTRICT_THRESHOLD
BLOCK_THRESHOLD = 85.0
_POLICY_DATABASE_PATH: str | None = None
_restrict_threshold = RESTRICT_THRESHOLD

_latest_signals: dict[str, dict[str, Any]] = {}
_user_events: dict[str, list[dict[str, Any]]] = {}
_seen_event_ids: dict[str, set[str]] = {}
_seen_event_signatures: dict[str, set[tuple[str, str, str | None]]] = {}
_SIGNALS_DATABASE_PATH: str | None = None


def _ensure_signals_loaded() -> None:
    global _SIGNALS_DATABASE_PATH
    active_path = database_module._DB_PATH
    if _SIGNALS_DATABASE_PATH == active_path:
        return
    initialize_database()
    connection = get_db_connection()
    try:
        for migration in (
            "ALTER TABLE risk_signals ADD COLUMN geo_score REAL NOT NULL DEFAULT 0",
            "ALTER TABLE risk_signals ADD COLUMN ip_address TEXT",
        ):
            try:
                connection.execute(migration)
                connection.commit()
            except Exception:  # column already exists
                pass
        connection.execute(
            """CREATE TABLE IF NOT EXISTS risk_events (
                   id INTEGER PRIMARY KEY AUTOINCREMENT,
                   user_id TEXT NOT NULL,
                   event_id TEXT NOT NULL,
                   event_type TEXT NOT NULL,
                   reason TEXT NOT NULL,
                   ip_address TEXT,
                   created_at TEXT NOT NULL,
                   UNIQUE(user_id, event_id)
               )"""
        )
        connection.commit()
        rows = connection.execute("SELECT * FROM risk_signals").fetchall()
        event_rows = connection.execute("SELECT * FROM risk_events ORDER BY id ASC").fetchall()
    finally:
        connection.close()
    _latest_signals.clear()
    _user_events.clear()
    _seen_event_ids.clear()
    _seen_event_signatures.clear()
    for row in rows:
        _latest_signals[row["user_id"]] = {
            "behavioral_score": row["behavioral_score"],
            "anomaly_score": row["anomaly_score"],
            "classifier_label": row["classifier_label"],
            "classifier_confidence": row["classifier_confidence"],
            "device_id": row["device_id"],
            "device_trust_status": row["device_trust_status"],
            "geo_score": row["geo_score"],
            "ip_address": row["ip_address"] if "ip_address" in row.keys() else None,
        }
    for erow in event_rows:
        uid = erow["user_id"]
        eid = erow["event_id"]
        etype = erow["event_type"]
        reason = erow["reason"]
        ip_addr = erow["ip_address"]
        _seen_event_ids.setdefault(uid, set()).add(eid)
        _seen_event_signatures.setdefault(uid, set()).add((etype, reason, ip_addr))
        _user_events.setdefault(uid, []).append({
            "event_id": eid,
            "event_type": etype,
            "reason": reason,
            "ip_address": ip_addr,
        })
    _SIGNALS_DATABASE_PATH = active_path


def _persist_signals(user_id: str, signals: dict[str, Any]) -> None:
    connection = get_db_connection()
    try:
        connection.execute(
            """INSERT INTO risk_signals
               (user_id, behavioral_score, anomaly_score, classifier_label,
                classifier_confidence, device_id, device_trust_status, geo_score, ip_address, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(user_id) DO UPDATE SET
                 behavioral_score = excluded.behavioral_score,
                 anomaly_score = excluded.anomaly_score,
                 classifier_label = excluded.classifier_label,
                 classifier_confidence = excluded.classifier_confidence,
                 device_id = excluded.device_id,
                 device_trust_status = excluded.device_trust_status,
                 geo_score = excluded.geo_score,
                 ip_address = excluded.ip_address,
                 updated_at = excluded.updated_at""",
            (
                user_id, signals["behavioral_score"], signals["anomaly_score"],
                signals["classifier_label"], signals["classifier_confidence"],
                signals["device_id"], signals["device_trust_status"], signals.get("geo_score", 0.0),
                signals.get("ip_address"), datetime.now(timezone.utc).isoformat(),
            ),
        )
        connection.commit()
    finally:
        connection.close()


def get_restrict_threshold() -> float:
    global _POLICY_DATABASE_PATH, _restrict_threshold
    active_path = database_module._DB_PATH
    if _POLICY_DATABASE_PATH != active_path:
        initialize_database()
        connection = get_db_connection()
        try:
            row = connection.execute(
                "SELECT value FROM policy_settings WHERE key = 'restrict_threshold'"
            ).fetchone()
        finally:
            connection.close()
        _restrict_threshold = float(row["value"]) if row else RESTRICT_THRESHOLD
        _POLICY_DATABASE_PATH = active_path
    return _restrict_threshold


def set_restrict_threshold(value: float) -> float:
    global _POLICY_DATABASE_PATH, _restrict_threshold
    try:
        threshold = float(value)
    except (TypeError, ValueError) as error:
        raise ValueError("Restrict threshold must be numeric.") from error
    if not math.isfinite(threshold) or threshold < 50 or threshold > BLOCK_THRESHOLD:
        raise ValueError("Restrict threshold must be between 50 and 85.")
    threshold = round(threshold, 2)
    initialize_database()
    connection = get_db_connection()
    try:
        connection.execute(
            """INSERT INTO policy_settings (key, value, updated_at)
               VALUES ('restrict_threshold', ?, ?)
               ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at""",
            (str(threshold), datetime.now(timezone.utc).isoformat()),
        )
        connection.commit()
    finally:
        connection.close()
    _restrict_threshold = threshold
    _POLICY_DATABASE_PATH = database_module._DB_PATH
    return threshold


def _clamp(value: float) -> float:
    return max(0.0, min(100.0, float(value)))


def _normalize(value: Any, *, default: float = 0.0) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    if number != number or number in (float("inf"), float("-inf")):
        return default
    return max(0.0, min(1.0, number))


def calculate_centralized_risk(features: dict[str, Any]) -> float:
    """Compute the centralized risk formula required by the project spec."""
    if not isinstance(features, dict):
        raise ValueError("Risk features must be a dictionary.")
    csf = _normalize(features.get("csf"), default=0.0)
    network = _normalize(features.get("network"), default=0.0)
    device_untrusted = _normalize(features.get("deviceUntrusted"), default=0.0)
    geo_flag = _normalize(features.get("geoFlag"), default=0.0)
    score = 100.0 * (
        0.50 * csf + 0.20 * network + 0.20 * device_untrusted + 0.10 * geo_flag
    )
    return round(max(0.0, min(100.0, score)), 2)


def risk_tier_for_score(score: float) -> str:
    """Map risk score to the monitoring tier specified by the project."""
    normalized = max(0.0, min(100.0, float(score)))
    if normalized <= 30:
        return "Monitor"
    restrict_threshold = get_restrict_threshold()
    if normalized < restrict_threshold:
        return "MFA"
    if normalized <= BLOCK_THRESHOLD:
        return "Restrict"
    return "Block"


def explain_centralized_risk(features: dict[str, Any]) -> dict[str, Any]:
    normalized = {
        "csf": _normalize(features.get("csf"), default=0.0),
        "network": _normalize(features.get("network"), default=0.0),
        "deviceUntrusted": _normalize(features.get("deviceUntrusted"), default=0.0),
        "geoFlag": _normalize(features.get("geoFlag"), default=0.0),
    }
    risk_score = calculate_centralized_risk(normalized)
    return {
        "inputs": normalized,
        "risk_score": risk_score,
        "tier": risk_tier_for_score(risk_score),
        "meaning": {
            "csf": "Behavioral/control signal severity normalized to 0-1.",
            "network": "Network anomaly risk normalized to 0-1.",
            "deviceUntrusted": "Device trust penalty for unrecognized or flagged devices normalized to 0-1.",
            "geoFlag": "Geo-location anomaly signal normalized to 0-1.",
        },
    }


def record_risk_event(
    user_id: str,
    *,
    event_id: str | None,
    event_type: str,
    reason: str,
    ip_address: str | None = None,
) -> bool:
    """Record a unique security event for deterministic per-event risk scoring.

    Returns True if the event was newly recorded, False if it was deduplicated.
    """
    _ensure_signals_loaded()
    norm_type = str(event_type or "").strip().lower()
    if norm_type not in risk_policy.EVENT_WEIGHT_DEFAULTS:
        return False
    seen_ids = _seen_event_ids.setdefault(user_id, set())
    seen_sigs = _seen_event_signatures.setdefault(user_id, set())
    sig = (norm_type, str(reason or "").strip(), ip_address.strip() if isinstance(ip_address, str) and ip_address.strip() else None)
    eid = event_id or f"EVT-{len(seen_sigs) + 1}"
    if eid in seen_ids or sig in seen_sigs:
        return False
    seen_ids.add(eid)
    seen_sigs.add(sig)
    entry = {
        "event_id": eid,
        "event_type": norm_type,
        "reason": str(reason or norm_type),
        "ip_address": sig[2],
    }
    _user_events.setdefault(user_id, []).append(entry)
    connection = get_db_connection()
    try:
        connection.execute(
            """INSERT OR IGNORE INTO risk_events
               (user_id, event_id, event_type, reason, ip_address, created_at)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (user_id, eid, norm_type, entry["reason"], sig[2], datetime.now(timezone.utc).isoformat()),
        )
        connection.commit()
    finally:
        connection.close()
    return True


def _score_user_events(user_id: str, policy: dict[str, Any]) -> tuple[list[dict[str, Any]], float]:
    """Compute deterministic, capped, deduplicated per-event points and breakdown."""
    events = _user_events.get(user_id, [])
    if not events:
        return [], 0.0
    event_weights = policy.get("event_weights", risk_policy.EVENT_WEIGHT_DEFAULTS)
    running_by_type: dict[str, float] = {}
    breakdown: list[dict[str, Any]] = []
    total_points = 0.0
    for item in events:
        etype = item["event_type"]
        cfg = event_weights.get(etype, {"points": 0.0, "cap": 0.0})
        unit_pts = float(cfg.get("points", 0.0))
        cap = float(cfg.get("cap", unit_pts))
        used = running_by_type.get(etype, 0.0)
        awarded = round(max(0.0, min(unit_pts, cap - used)), 2)
        running_by_type[etype] = round(used + awarded, 2)
        total_points += awarded
        breakdown.append({
            "event_id": item["event_id"],
            "event_type": etype,
            "points": awarded,
            "max_points": cap,
            "deduplicated": False,
            "reason": item["reason"],
        })
    return breakdown, round(total_points, 2)


def record_signals(
    user_id: str,
    *,
    behavioral_score: float,
    anomaly_score: float,
    classifier_label: str,
    classifier_confidence: float,
    device_id: str | None,
    device_trust_status: str,
    geo_score: float = 0.0,
    ip_address: str | None = None,
    event_id: str | None = None,
    event_type: str | None = None,
    event_reason: str | None = None,
    ml_raw_score: float | None = None,
    ml_is_anomaly: bool | None = None,
) -> dict[str, Any]:
    """Store the latest observed signals and compute their fused risk result."""
    _ensure_signals_loaded()
    signals = {
        "behavioral_score": _clamp(behavioral_score),
        "anomaly_score": _clamp(anomaly_score),
        "classifier_label": str(classifier_label),
        "classifier_confidence": _clamp(classifier_confidence),
        "device_id": device_id,
        "device_trust_status": device_trust_status,
        "geo_score": _clamp(geo_score),
        "ip_address": ip_address.strip() if isinstance(ip_address, str) and ip_address.strip() else None,
        "ml_raw_score": float(ml_raw_score) if ml_raw_score is not None else None,
        "ml_is_anomaly": bool(ml_is_anomaly) if ml_is_anomaly is not None else None,
    }
    _latest_signals[user_id] = signals
    _persist_signals(user_id, signals)
    if event_type:
        record_risk_event(
            user_id,
            event_id=event_id,
            event_type=event_type,
            reason=event_reason or f"{event_type.replace('_', ' ')} detected",
            ip_address=signals["ip_address"],
        )
    return compute_risk(user_id)


_REASON_TEXT = {
    "behavioral": "Behaviour differs from this user's normal pattern",
    "anomaly": "Isolation Forest flagged the activity as statistically unusual",
    "classifier": "A rule-based attack detection matched the activity",
    "device_trust": "The device is not trusted",
    "network": "Suspicious request patterns were seen in the last 15 minutes",
    "geo": "The login location looks unusual",
}


def explain_reasons(contributions: dict[str, float], exposure: dict[str, Any], score: float) -> list[str]:
    """Plain-language top reasons (max 3) for a score, built only from real contributions (F-19)."""
    items = [(value, key) for key, value in contributions.items() if value > 0]
    items.sort(reverse=True)
    reasons = [f"{_REASON_TEXT[key]} (+{value:.1f} points)" for value, key in items[:3]]
    if exposure.get("points", 0) > 0 and len(reasons) < 3:
        reasons.append(f"Denied access to protected asset {exposure['asset_id']} "
                       f"(criticality {exposure['criticality']}) (+{exposure['points']:.1f} points)")
    return reasons or [f"No risk signals above zero; score {score:.1f} reflects a quiet baseline"]


def _fuse_signals(
    *, behavioral: float, anomaly: float, classifier: float, device: float,
    network: float, geo: float, policy: dict[str, Any], adjustment: float = 0.0,
    exposure: float = 0.0, known_bad_ip_points: float = 0.0, event_points: float = 0.0,
) -> tuple[dict[str, float], float, float]:
    weights = policy["weights"]
    contributions = {
        "behavioral": round(behavioral * weights["behavioral"], 2),
        "anomaly": round(anomaly * weights["anomaly"], 2),
        "classifier": round(classifier * weights["classifier"], 2),
        "device_trust": round(device * weights["device_trust"], 2),
        "network": round(network * weights["network"], 2),
        "geo": round(geo * weights["geo"], 2),
    }
    base_score = sum(contributions.values())
    score = round(_clamp(base_score * policy["sensitivity"] + adjustment + exposure + known_bad_ip_points + event_points), 2)
    return contributions, base_score, score


def compute_simulated_risk(
    user_id: str, *, behavioral_score: float, anomaly_score: float,
    classifier_label: str, classifier_confidence: float, network_score: float,
    device_trust_status: str = "unknown",
) -> dict[str, Any]:
    """Score fictional chain inputs against a fixed policy, without reading or changing live state."""
    policy = risk_policy.DEFAULT_POLICY
    behavioral = _clamp(behavioral_score)
    anomaly = _clamp(anomaly_score)
    confidence = _clamp(classifier_confidence)
    classifier = confidence if classifier_label.lower() not in {"benign", "unknown", ""} else 0.0
    if device_trust_status not in DEVICE_PENALTY:
        raise ValueError("Invalid simulated device trust status.")
    device = DEVICE_PENALTY[device_trust_status]
    network = _clamp(network_score)
    contributions, _, score = _fuse_signals(
        behavioral=behavioral, anomaly=anomaly, classifier=classifier, device=device,
        network=network, geo=0.0, policy=policy,
    )
    threshold = RESTRICT_THRESHOLD
    level = "low" if score < 30 else "medium" if score < threshold else "high" if score <= BLOCK_THRESHOLD else "critical"
    return {
        "user_id": user_id, "score": score, "level": level, "device_id": None,
        "thresholds": {"restrict": threshold, "block": BLOCK_THRESHOLD},
        "policy": {"version": policy["version"], "source": "fixed simulation defaults"},
        "breakdown": {
            "behavioral": {"score": behavioral, "contribution": contributions["behavioral"]},
            "isolation_forest": {"score": anomaly, "contribution": contributions["anomaly"]},
            "classifier": {"label": classifier_label, "confidence": confidence, "contribution": contributions["classifier"]},
            "device_trust": {"status": device_trust_status, "penalty": device, "contribution": contributions["device_trust"]},
            "network": {"score": network, "contribution": contributions["network"], "note": "Synthetic chain anomalies only; live network activity is excluded."},
            "geo": {"score": 0.0, "contribution": contributions["geo"]},
        },
        "simulation": True,
    }


def compute_risk(user_id: str) -> dict[str, Any]:
    """Compute score, level, and signal-by-signal contributions for a user."""
    _ensure_signals_loaded()
    signals = _latest_signals.get(user_id, {})
    devices = list_devices(user_id)
    selected_device = next((item for item in devices if item["device_id"] == signals.get("device_id")), None)
    trust_status = selected_device["trust_status"] if selected_device else signals.get("device_trust_status", "unknown")
    # Analyst-confirmed bad device indicators feed the live scoring path.
    # Import lazily to avoid a module cycle between agents and the risk engine.
    known_bad_device = False
    device_id = signals.get("device_id")
    if device_id:
        try:
            from agents.learning import is_known_bad_indicator
            known_bad_device = is_known_bad_indicator("device", str(device_id))
        except Exception:
            # Fail closed on scoring enhancement only: keep the ordinary trust status.
            known_bad_device = False
    if known_bad_device:
        trust_status = "flagged"
    known_bad_ip = False
    ip_address = signals.get("ip_address")
    if ip_address:
        try:
            from agents.learning import is_known_bad_indicator
            known_bad_ip = is_known_bad_indicator("ip", str(ip_address))
        except Exception:
            known_bad_ip = False

    policy = risk_policy.get_policy()
    weights = policy["weights"]
    behavioral = _clamp(signals.get("behavioral_score", 0.0))
    anomaly = _clamp(signals.get("anomaly_score", 0.0))
    label = signals.get("classifier_label", "unknown")
    confidence = _clamp(signals.get("classifier_confidence", 0.0))
    classifier_signal = confidence if label.lower() not in {"benign", "unknown", ""} else 0.0
    device_penalty = DEVICE_PENALTY.get(trust_status, DEVICE_PENALTY["unknown"]) if policy["device_trust_enabled"] else 0.0
    geo_score = _clamp(signals.get("geo_score", 0.0)) if policy["geo_enabled"] else 0.0
    network = network_score_for_user(user_id)
    restrict_threshold = get_restrict_threshold()

    sensitivity = policy["sensitivity"]
    adjustment = risk_policy.user_adjustment(user_id)
    exposure = exposure_points(user_id)
    # A confirmed malicious source IP adds a bounded, explicit 25-point signal.
    # It is additive after weighted fusion so default zero geo/network weights do not hide it.
    known_bad_ip_points = 25.0 if known_bad_ip else 0.0
    event_breakdown, event_points = _score_user_events(user_id, policy)
    if any(item["event_type"] in {"unknown_device", "flagged_device"} for item in event_breakdown):
        device_penalty = 0.0
    contributions, base_score, score = _fuse_signals(
        behavioral=behavioral, anomaly=anomaly, classifier=classifier_signal, device=device_penalty,
        network=network, geo=geo_score, policy=policy, adjustment=adjustment,
        exposure=exposure["points"], known_bad_ip_points=known_bad_ip_points, event_points=event_points,
    )
    level = "low" if score < 30 else "medium" if score < restrict_threshold else "high" if score <= BLOCK_THRESHOLD else "critical"

    return {
        "user_id": user_id,
        "score": score,
        "level": level,
        "formula": "clamp(0, 100, sum(channel_contributions) * sensitivity + analyst_feedback + asset_exposure + known_bad_ip + event_points)",
        "thresholds": {"restrict": restrict_threshold, "block": BLOCK_THRESHOLD},
        "policy": {"version": policy["version"], "sensitivity": sensitivity, "device_trust_enabled": policy["device_trust_enabled"],
                   "geo_enabled": policy["geo_enabled"], "learning_rate": policy["learning_rate"]},
        "adjustments": {"base_score": round(base_score, 2), "sensitivity_multiplier": sensitivity, "analyst_feedback_points": adjustment,
                        "asset_criticality_points": exposure["points"], "asset_criticality_source": exposure["asset_id"],
                        "known_bad_ip_points": known_bad_ip_points, "event_points": event_points},
        "reasons": (
            (["Device is on the analyst-confirmed known-bad indicator list"] if known_bad_device else [])
            + ([f"Source IP {ip_address} is on the analyst-confirmed known-bad list (+25 points)"] if known_bad_ip else [])
            + [f"{item['event_type'].replace('_', ' ').title()}: {item['reason']} (+{item['points']:.1f} pts)" for item in event_breakdown if item["points"] > 0]
            + explain_reasons(contributions, exposure, score)
        )[:5],
        "event_breakdown": event_breakdown,
        "ml_anomaly": {
            "normalized_score": anomaly,
            "raw_score": signals.get("ml_raw_score"),
            "is_anomaly": signals.get("ml_is_anomaly", False),
            "normalization": "min_max_training_range_0_100",
            "separate_from_rule_events": True,
        },
        "simulated_csi": {"isolated": True, "score": None},
        "known_bad_indicators": {"device_flagged": known_bad_device, "ip_flagged": known_bad_ip},
        "computed_at": datetime.now(timezone.utc).isoformat(),
        "breakdown": {
            "behavioral": {"score": behavioral, "weight": weights["behavioral"], "contribution": contributions["behavioral"]},
            "isolation_forest": {"score": anomaly, "weight": weights["anomaly"], "contribution": contributions["anomaly"]},
            "classifier": {"label": label, "confidence": confidence, "risk_score": classifier_signal, "weight": weights["classifier"], "contribution": contributions["classifier"]},
            "device_trust": {"status": trust_status, "penalty": device_penalty, "weight": weights["device_trust"], "contribution": contributions["device_trust"], "enabled": policy["device_trust_enabled"]},
            "network": {"score": network, "weight": weights["network"], "contribution": contributions["network"], "note": "Based on flagged request patterns observed in the last 15 minutes."},
            "geo": {"score": geo_score, "weight": weights["geo"], "contribution": contributions["geo"], "enabled": policy["geo_enabled"], "note": "Uses geo_score from ingested events; weight defaults to 0 until an admin raises it."},
            "physical": {"score": None, "weight": 0.0, "contribution": 0.0, "note": "Physical monitoring signal is not implemented."},
        },
        "device_id": signals.get("device_id"),
        "ip_address": signals.get("ip_address"),
    }


def get_signals(user_id: str) -> dict[str, Any]:
    _ensure_signals_loaded()
    return dict(_latest_signals.get(user_id, {}))


def list_known_users() -> list[str]:
    _ensure_signals_loaded()
    return sorted(_latest_signals)


def reset_risk_state() -> None:
    _ensure_signals_loaded()
    _latest_signals.clear()
    _user_events.clear()
    _seen_event_ids.clear()
    _seen_event_signatures.clear()
    connection = get_db_connection()
    try:
        connection.execute("DELETE FROM risk_signals")
        connection.execute("DELETE FROM risk_events")
        connection.commit()
        risk_policy.reset_feedback()
    finally:
        connection.close()


def clear_user_risk_events(user_id: str) -> None:
    """Clear accumulated discrete risk events for a user (e.g., on verified trusted login)."""
    _ensure_signals_loaded()
    _user_events.pop(user_id, None)
    _seen_event_ids.pop(user_id, None)
    _seen_event_signatures.pop(user_id, None)
    connection = get_db_connection()
    try:
        connection.execute("DELETE FROM risk_events WHERE user_id = ?", (user_id,))
        connection.commit()
    finally:
        connection.close()


def reset_user_risk(user_id: str) -> None:
    _ensure_signals_loaded()
    _latest_signals.pop(user_id, None)
    _user_events.pop(user_id, None)
    _seen_event_ids.pop(user_id, None)
    _seen_event_signatures.pop(user_id, None)
    connection = get_db_connection()
    try:
        connection.execute("DELETE FROM risk_signals WHERE user_id = ?", (user_id,))
        connection.execute("DELETE FROM risk_events WHERE user_id = ?", (user_id,))
        connection.commit()
    finally:
        connection.close()
