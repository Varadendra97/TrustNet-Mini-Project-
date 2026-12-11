"""Phase 3 minimal tests for TrustNet AI 2.0 Hybrid RAG and agent/DAG integration."""

from __future__ import annotations

from datetime import datetime, timezone
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

_DIR = tempfile.TemporaryDirectory(prefix="trustnet-agentic-v2-p3-")
os.environ["TRUSTNET_DB_PATH"] = str(Path(_DIR.name) / "agentic-p3.db")

from agents import orchestrator
from agents.common import reset_agent_state
from agents.hybrid_rag import is_dense_rag_enabled, retrieve_context
from models.database import get_db_connection
from models.device_registry import register_login_device, reset_devices
from models.incident_store import get_incident, maybe_create_risk_incident, reset_incidents
from models.login_detector import reset_all_baselines
from models.network_monitor import reset_network_state
from models.risk_engine import compute_risk, record_signals, reset_risk_state
from models.security_auth import list_users, reset_auth_state
from models.security_events import persist_security_event

FP = {
    "userAgent": "agentic-v2-p3-test",
    "platform": "test-os",
    "language": "en-US",
    "screenResolution": "1280x720",
    "timezone": "UTC",
    "canvasHash": "agentic-v2-p3-dev",
    "webglRenderer": "gpu",
    "hardwareConcurrency": 8,
    "colorDepth": 24,
    "deviceType": "desktop",
}


class AgenticPhase3Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        reset_auth_state()
        list_users()

    def setUp(self):
        os.environ.pop("TRUSTNET_AGENTIC_ENABLED", None)
        os.environ.pop("TRUSTNET_LLM_ENABLED", None)
        os.environ.pop("TRUSTNET_RAG_DENSE_ENABLED", None)
        reset_all_baselines()
        reset_devices()
        reset_risk_state()
        reset_incidents()
        reset_network_state()
        reset_agent_state()
        conn = get_db_connection()
        try:
            for tbl in ("login_attempts", "known_bad_indicators"):
                try:
                    conn.execute(f"DELETE FROM {tbl}")
                except sqlite3.OperationalError:
                    pass
            conn.commit()
        finally:
            conn.close()

    def _make_incident(self, user_id: str = "p3_victim") -> dict:
        device = register_login_device(user_id, {**FP, "canvasHash": f"dev-{user_id}"})
        conn = get_db_connection()
        try:
            conn.execute("""CREATE TABLE IF NOT EXISTS known_bad_indicators (
                indicator_type TEXT NOT NULL, indicator_value TEXT NOT NULL, incident_id TEXT NOT NULL,
                created_at TEXT NOT NULL, PRIMARY KEY(indicator_type, indicator_value))""")
            conn.execute(
                "INSERT OR REPLACE INTO known_bad_indicators (indicator_type, indicator_value, incident_id, created_at) VALUES (?,?,?,?)",
                ("ip", "198.51.100.77", "INC-HIST-9", datetime.now(timezone.utc).isoformat()),
            )
            for i in range(3):
                conn.execute(
                    "INSERT INTO login_attempts (attempt_id, user_id, timestamp, success, ip, device_id, reason) VALUES (?,?,?,?,?,?,?)",
                    (f"A-{uuid4().hex}", user_id, datetime.now(timezone.utc).isoformat(), 0, "198.51.100.77", device["device_id"], "bad_password"),
                )
            conn.commit()
        finally:
            conn.close()
        persist_security_event({
            "user_id": user_id,
            "ip_address": "198.51.100.77",
            "request_path": "/api/admin-db/export",
            "http_method": "GET",
            "status_code": 403,
            "event_category": "api_access",
            "risk_indicators": ["brute_force", "sensitive_export"],
        })
        record_signals(
            user_id,
            behavioral_score=90,
            anomaly_score=92,
            classifier_label="credential_theft",
            classifier_confidence=95,
            device_id=device["device_id"],
            device_trust_status="unknown",
        )
        risk = compute_risk(user_id)
        incident = maybe_create_risk_incident(
            risk,
            evidence=["Repeated failed logins from 198.51.100.77", "Attempted admin-db export"],
            force=True,
        )
        assert incident is not None
        return incident

    def test_hybrid_rag_fts5_bm25_and_optional_dense_and_provenance(self):
        self.assertFalse(is_dense_rag_enabled())
        incident = self._make_incident("p3_rag_user")

        bm25_res = retrieve_context(incident, query="198.51.100.77 brute_force export", limit=8)
        self.assertTrue(bm25_res["read_only"])
        self.assertEqual(bm25_res["retrieval_method"], "fts5_bm25")
        self.assertFalse(bm25_res["dense_enabled"])
        self.assertGreaterEqual(len(bm25_res["results"]), 3)
        source_types = {r["source_type"] for r in bm25_res["results"]}
        self.assertIn("playbook", source_types)
        self.assertIn("known_bad_indicator", source_types)
        self.assertIn("security_event", source_types)
        for item in bm25_res["results"]:
            self.assertTrue(item["source_ref"])
            self.assertTrue(item["provenance"])
            self.assertIn("timestamp", item)

        dense_res = retrieve_context(incident, query="198.51.100.77 brute_force export", limit=5, dense_enabled=True)
        self.assertEqual(dense_res["retrieval_method"], "hybrid_fts5_dense")
        self.assertTrue(dense_res["dense_enabled"])
        self.assertIsNotNone(dense_res["results"][0]["dense_score"])

    def test_hybrid_rag_dag_and_agent_integration_with_fallback(self):
        incident = self._make_incident("p3_dag_user")
        score_before = compute_risk("p3_dag_user")["score"]

        with patch.dict(os.environ, {"TRUSTNET_AGENTIC_ENABLED": "true", "TRUSTNET_LLM_ENABLED": "false"}):
            summary = orchestrator.process_incident(incident["id"], trigger="phase3_test")
        self.assertTrue(summary["ran"])
        stored = get_incident(incident["id"])
        reports = stored["investigator_findings"]["agent_reports"]
        self.assertIn("rag", reports)
        self.assertEqual(reports["rag"]["retrieval_method"], "fts5_bm25")
        self.assertGreaterEqual(len(reports["threat_intel"]["rag_context"]), 1)
        self.assertGreaterEqual(len(reports["risk_analysis"]["rag_references"]), 1)
        self.assertEqual(compute_risk("p3_dag_user")["score"], score_before)

        # Verify deterministic fallback when retrieval raises inside threat_intel_agent / rag_retrieval
        with patch("agents.threat_intel_agent.retrieve_context", side_effect=RuntimeError("rag down")), \
             patch("agents.dag_planner.retrieve_context", side_effect=RuntimeError("rag down")), \
             patch.dict(os.environ, {"TRUSTNET_AGENTIC_ENABLED": "true", "TRUSTNET_LLM_ENABLED": "false"}):
            summary2 = orchestrator.process_incident(incident["id"], trigger="phase3_fallback_test", force=True)
        self.assertTrue(summary2["ran"])
        self.assertEqual(compute_risk("p3_dag_user")["score"], score_before)


if __name__ == "__main__":
    unittest.main()
