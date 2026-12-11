"""Phase 4 essential tests for Persistent Agent Memory, Outcome Evaluation, and Final Integration."""

from __future__ import annotations

from datetime import datetime, timezone
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

_DIR = tempfile.TemporaryDirectory(prefix="trustnet-agentic-v2-p4-")
os.environ["TRUSTNET_DB_PATH"] = str(Path(_DIR.name) / "agentic-p4.db")

from agents import agent_memory, orchestrator, response
from agents.common import reset_agent_state
from models.database import get_db_connection
from models.device_registry import register_login_device, reset_devices
from models.incident_store import maybe_create_risk_incident, reset_incidents
from models.login_detector import reset_all_baselines
from models.network_monitor import reset_network_state
from models.risk_engine import compute_risk, record_signals, reset_risk_state
from models.security_auth import get_user_by_id, list_users, reset_auth_state

FP = {
    "userAgent": "agentic-v2-p4-test",
    "platform": "test-os",
    "language": "en-US",
    "screenResolution": "1280x720",
    "timezone": "UTC",
    "canvasHash": "agentic-v2-p4-dev",
    "webglRenderer": "gpu",
    "hardwareConcurrency": 8,
    "colorDepth": 24,
    "deviceType": "desktop",
}


class AgenticPhase4Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        reset_auth_state()
        list_users()

    def setUp(self):
        os.environ.pop("TRUSTNET_AGENTIC_ENABLED", None)
        os.environ.pop("TRUSTNET_LLM_ENABLED", None)
        reset_all_baselines()
        reset_devices()
        reset_risk_state()
        reset_incidents()
        reset_network_state()
        reset_agent_state()
        conn = get_db_connection()
        try:
            for tbl in ("login_attempts", "agent_memory", "known_bad_indicators"):
                try:
                    conn.execute(f"DELETE FROM {tbl}")
                except sqlite3.OperationalError:
                    pass
            conn.commit()
        finally:
            conn.close()

    def _make_incident(self, user_id: str) -> dict:
        device = register_login_device(user_id, {**FP, "canvasHash": f"dev-{user_id}-{uuid4().hex[:6]}"})
        conn = get_db_connection()
        try:
            for i in range(3):
                conn.execute(
                    "INSERT INTO login_attempts (attempt_id, user_id, timestamp, success, ip, device_id, reason) VALUES (?,?,?,?,?,?,?)",
                    (f"A-{uuid4().hex}", user_id, datetime.now(timezone.utc).isoformat(), 0, f"192.0.2.{i + 1}", device["device_id"], "bad_password"),
                )
            conn.commit()
        finally:
            conn.close()
        record_signals(
            user_id,
            behavioral_score=91,
            anomaly_score=90,
            classifier_label="credential_theft",
            classifier_confidence=94,
            device_id=device["device_id"],
            device_trust_status="unknown",
        )
        risk = compute_risk(user_id)
        inc = maybe_create_risk_incident(risk, evidence=["Phase 4 memory test burst"], force=True)
        assert inc is not None
        return inc

    def test_persistent_agent_memory_and_historical_retrieval_and_evaluation(self):
        inc1 = self._make_incident("p4_user")
        with patch.dict(os.environ, {"TRUSTNET_AGENTIC_ENABLED": "true", "TRUSTNET_LLM_ENABLED": "false"}):
            s1 = orchestrator.process_incident(inc1["id"], trigger="p4_test")
        self.assertTrue(s1["ran"])

        analyst = get_user_by_id("alex_chen")
        verdict_res = orchestrator.submit_verdict(inc1["id"], "true_positive", "Confirmed attack", analyst)
        self.assertFalse(verdict_res["duplicate"])

        eval_report = agent_memory.evaluate_agent_outcomes()
        self.assertEqual(eval_report["total_investigation_runs"], 1)
        self.assertEqual(eval_report["completed_dag_runs"], 1)
        self.assertEqual(eval_report["analyst_validated_count"], 1)
        self.assertEqual(eval_report["validated_true_positives"], 1)

        # Second incident for the same user retrieves historical validated patterns
        inc2 = self._make_incident("p4_user")
        with patch.dict(os.environ, {"TRUSTNET_AGENTIC_ENABLED": "true", "TRUSTNET_LLM_ENABLED": "false"}):
            s2 = orchestrator.process_incident(inc2["id"], trigger="p4_test_2")
        self.assertTrue(s2["ran"])

        view = orchestrator.incident_agent_view(inc2["id"])
        self.assertIsNotNone(view)
        self.assertIn("memory_patterns", view)
        patterns = view["memory_patterns"]["patterns"]
        self.assertGreaterEqual(len(patterns), 2)
        self.assertTrue(all(p["trusted"] for p in patterns))
        self.assertIsNotNone(view["memory_patterns"]["behavior_profile"])

    def test_legacy_mode_disabled_preserves_risk_and_safeguards(self):
        inc = self._make_incident("p4_legacy_user")
        score_before = compute_risk("p4_legacy_user")["score"]
        summary = orchestrator.process_incident(inc["id"], trigger="legacy_p4_test")
        self.assertTrue(summary["ran"])
        self.assertEqual(compute_risk("p4_legacy_user")["score"], score_before)

        view = orchestrator.incident_agent_view(inc["id"])
        self.assertIsNotNone(view)
        self.assertNotIn("dag_trace", view["investigation"])
        self.assertTrue(any(a["status"] == "pending_approval" for a in response.list_actions(inc["id"])))


if __name__ == "__main__":
    unittest.main()
