"""SQLite-backed device trust registry used by the demo backend."""

from datetime import datetime, timezone
import hashlib
from typing import Any

from models import database as database_module
from models.database import get_db_connection, initialize_database
from models.login_detector import hash_fingerprint
from models.security_events import append_security_event, audit_transaction

_INITIALIZED_DATABASE_PATH: str | None = None


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _ensure_database() -> None:
    global _INITIALIZED_DATABASE_PATH
    active_path = database_module._DB_PATH
    if _INITIALIZED_DATABASE_PATH != active_path:
        initialize_database()
        _INITIALIZED_DATABASE_PATH = active_path


def _label(fingerprint: dict[str, Any]) -> str:
    platform = str(fingerprint.get("platform") or "Unknown platform")
    if platform == "Win32":
        platform = "Windows"
    user_agent = str(fingerprint.get("userAgent") or "")
    browser = "Browser"
    for marker, name in (("Edg/", "Edge"), ("Firefox/", "Firefox"), ("Chrome/", "Chrome"), ("Safari/", "Safari")):
        if marker in user_agent:
            browser = name
            break
    return f"{browser} on {platform}"


def register_login_device(user_id: str, fingerprint: dict[str, Any], *, first_login: bool = False) -> dict[str, Any]:
    """Record a fingerprint on login without automatically trusting new devices."""
    now = _utc_now()
    fingerprint_hash = hash_fingerprint(fingerprint)
    device_id = "dev-" + hashlib.sha256(f"{user_id}:{fingerprint_hash}".encode()).hexdigest()[:16]
    _ensure_database()
    connection = get_db_connection()
    try:
        connection.execute(
            """INSERT INTO devices
               (device_id, user_id, fingerprint_hash, first_seen, last_seen, trust_status,
                label, last_login_first_for_user, quarantined)
               VALUES (?, ?, ?, ?, ?, 'unknown', ?, ?, 0)
               ON CONFLICT(device_id) DO UPDATE SET
                 last_seen = excluded.last_seen,
                 label = excluded.label,
                 last_login_first_for_user = excluded.last_login_first_for_user""",
            (device_id, user_id, fingerprint_hash, now, now, _label(fingerprint), int(first_login)),
        )
        connection.commit()
        row = connection.execute("SELECT * FROM devices WHERE device_id = ?", (device_id,)).fetchone()
        return _decode_device(row)
    finally:
        connection.close()


def register_synthetic_device(user_id: str, device_id: str) -> dict[str, Any]:
    """Register a fictional replay device without modifying an existing device."""
    if not user_id.startswith("demo-") or not device_id.startswith("DEMO-DEVICE-"):
        raise ValueError("Synthetic device and user identifiers must use the demo namespace.")
    _ensure_database()
    now = _utc_now()
    fingerprint_hash = hashlib.sha256(f"synthetic:{user_id}:{device_id}".encode()).hexdigest()
    connection = get_db_connection()
    try:
        connection.execute(
            """INSERT INTO devices
               (device_id, user_id, fingerprint_hash, first_seen, last_seen, trust_status, label, is_synthetic)
               VALUES (?, ?, ?, ?, ?, 'unknown', 'Synthetic demo device', 1)
               ON CONFLICT(device_id) DO NOTHING""",
            (device_id, user_id, fingerprint_hash, now, now),
        )
        row = connection.execute("SELECT * FROM devices WHERE device_id = ?", (device_id,)).fetchone()
        if row["user_id"] != user_id or not row["is_synthetic"]:
            raise ValueError("Demo device identifier conflicts with an existing device.")
        connection.commit()
        return _decode_device(row)
    finally:
        connection.close()


def _decode_device(row: Any) -> dict[str, Any]:
    device = dict(row)
    if device["label"].endswith(" on Win32"):
        device["label"] = device["label"][:-len("Win32")] + "Windows"
    device["last_login_first_for_user"] = bool(device["last_login_first_for_user"])
    device["quarantined"] = bool(device["quarantined"])
    device["is_synthetic"] = bool(device["is_synthetic"])
    return device


def touch_device(device_id: str, user_id: str) -> None:
    """Update activity only for the authenticated owner of an existing device."""
    now = _utc_now()
    _ensure_database()
    connection = get_db_connection()
    try:
        connection.execute(
            "UPDATE devices SET last_seen = ? WHERE device_id = ? AND user_id = ? AND last_seen < ?",
            (now, device_id, user_id, now),
        )
        connection.commit()
    finally:
        connection.close()


def change_device_status(device_id: str, trust_status: str, actor: str, reason: str = "") -> dict[str, Any] | None:
    """Make an administrator decision atomically with its audit entry."""
    if trust_status not in {"unknown", "trusted", "flagged", "revoked"}:
        raise ValueError("Invalid device trust status.")
    if not isinstance(reason, str) or len(reason) > 500:
        raise ValueError("Reason must be a string of at most 500 characters.")
    reason = reason.strip()
    if trust_status == "flagged" and not reason:
        raise ValueError("A reason is required when flagging a device.")
    _ensure_database()
    with audit_transaction() as connection:
        row = connection.execute("SELECT * FROM devices WHERE device_id = ?", (device_id,)).fetchone()
        if row is None:
            return None
        device = _decode_device(row)
        if trust_status != "revoked" and (device["quarantined"] or device["trust_status"] == "revoked"):
            raise ValueError("Quarantined or revoked devices cannot be changed through this control.")
        if device["trust_status"] != trust_status:
            connection.execute("UPDATE devices SET trust_status = ?, quarantined = ? WHERE device_id = ?",
                               (trust_status, int(trust_status == "revoked"), device_id))
            append_security_event(connection, {
                "user_id": device["user_id"],
                "request_path": f"/api/devices/{device_id}/status",
                "http_method": "PUT",
                "event_category": "device_trust_change",
                "risk_indicators": ["device_trust_change"],
                "event_payload": {"actor": f"user:{actor}", "device_id": device_id,
                                  "old_status": device["trust_status"], "new_status": trust_status, "reason": reason},
            })
            device["trust_status"] = trust_status
            device["quarantined"] = trust_status == "revoked"
        return device


def list_devices(user_id: str | None = None) -> list[dict[str, Any]]:
    _ensure_database()
    connection = get_db_connection()
    try:
        if user_id is None:
            rows = connection.execute("SELECT * FROM devices ORDER BY last_seen DESC").fetchall()
        else:
            rows = connection.execute(
                "SELECT * FROM devices WHERE user_id = ? ORDER BY last_seen DESC", (user_id,)
            ).fetchall()
        return [_decode_device(row) for row in rows]
    finally:
        connection.close()


def get_device(device_id: str) -> dict[str, Any] | None:
    _ensure_database()
    connection = get_db_connection()
    try:
        row = connection.execute("SELECT * FROM devices WHERE device_id = ?", (device_id,)).fetchone()
        return _decode_device(row) if row else None
    finally:
        connection.close()


def set_device_status(device_id: str, trust_status: str, *, quarantined: bool | None = None) -> dict[str, Any] | None:
    if trust_status not in {"trusted", "unknown", "flagged", "revoked"}:
        raise ValueError("trust_status must be trusted, unknown, flagged, or revoked")
    device = get_device(device_id)
    if device is None:
        return None
    is_quarantined = (trust_status == "revoked") if quarantined is None and trust_status == "revoked" else (device["quarantined"] if quarantined is None else quarantined)
    connection = get_db_connection()
    try:
        connection.execute(
            "UPDATE devices SET trust_status = ?, quarantined = ? WHERE device_id = ?",
            (trust_status, int(is_quarantined), device_id),
        )
        connection.commit()
        return get_device(device_id)
    finally:
        connection.close()


def reset_devices() -> None:
    _ensure_database()
    connection = get_db_connection()
    try:
        connection.execute("DELETE FROM devices")
        connection.commit()
    finally:
        connection.close()


def reset_user_devices(user_id: str) -> None:
    _ensure_database()
    connection = get_db_connection()
    try:
        connection.execute("DELETE FROM devices WHERE user_id = ?", (user_id,))
        connection.commit()
    finally:
        connection.close()
