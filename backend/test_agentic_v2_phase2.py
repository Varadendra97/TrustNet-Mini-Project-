"""Phase 2 tests for TrustNet AI 2.0 Specialized Agents and DAG integration."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

_DIR = tempfile.TemporaryDirectory(prefix="trustnet-agentic-v2-p2-")
os.environ["TRUSTNET_DB_PATH"] = str(Path(_DIR.name) / "agentic-p2.db")

from agents import dag_planner, orchestrator, response
from agents.common import reset_agent_state, update_settings
from agents.identity_agent import analyze_identity
from agents.llm_client import LLMClient, LLMConfig
from agents.risk_analysis_agent import analyze_risk
from agents.threat_intel_agent import analyze_threat_intel
from models.account_restrictions import create_restriction
from models.database import get_db_connection
from models.device_registry import register_login_device, reset_devices
from models.incident_store import get_incident, maybe_create_risk_incident, reset_incidents
from models.login_detector import get_or_create_baseline, reset_all_baselines
from models.mfa import require_mfa_for_user
from models.network_monitor import reset_network_state
from models.network_topology import seed_protected_assets
from models.risk_engine import compute_risk, record_signals, reset_risk_state
from models.security_auth import create_user, get_user_by_id, list_users, reset_auth_state

FP = {
    "userAgent": "agentic-v2-p2-test",
    "platform": "test-os",
    "language": "en-US",
    "screenResolution": "1280x720",
    "timezone": "UTC",
    "canvasHash": "agentic-v2-p2-dev",
    "webglRenderer": "gpu",
    "hardwareConcurrency": 8,
    "colorDepth": 24,
    "deviceType": "desktop",
}


class AgenticPhase2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        reset_auth_state()
        list_users()
        if get_user_by_id("p2_viewer") is None:
            create_user("p2_viewer@trustnet.local", "ViewerPassw0rd!!", "viewer", user_id="p2_viewer")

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
            for tbl in ("login_attempts", "mfa_state", "known_bad_indicators"):
                try:
                    conn.execute(f"DELETE FROM {tbl}")
                except sqlite3.OperationalError:
                    pass
            conn.commit()
        finally:
            conn.close()

    def _make_incident(self, user_id: str = "p2_victim", failed_logins: int = 4) -> tuple[dict, dict]:
        device = register_login_device(user_id, {**FP, "canvasHash": f"dev-{user_id}"})
        if failed_logins:
            conn = get_db_connection()
            try:
                for i in range(failed_logins):
                    conn.execute(
                        "INSERT INTO login_attempts (attempt_id, user_id, timestamp, success, ip, device_id, reason) VALUES (?,?,?,?,?,?,?)",
                        (f"A-{uuid4().hex}", user_id, datetime.now(timezone.utc).isoformat(), 0, f"203.0.113.{i + 10}", device["device_id"], "bad_password"),
                    )
                conn.commit()
            finally:
                conn.close()
        record_signals(
            user_id,
            behavioral_score=88,
            anomaly_score=90,
            classifier_label="credential_theft",
            classifier_confidence=93,
            device_id=device["device_id"],
            device_trust_status="unknown",
        )
        risk = compute_risk(user_id)
        incident = maybe_create_risk_incident(
            risk,
            evidence=["Failed login burst from 203.0.113.10"],
            force=True,
        )
        assert incident is not None
        return incident, device

    def test_identity_agent_reads_csf_dis_mfa_and_restrictions(self):
        get_or_create_baseline("p2_viewer", FP, {"city": "Pune", "country": "IN"}, 10)
        incident, _device = self._make_incident("p2_viewer", failed_logins=3)
        require_mfa_for_user("p2_viewer")
        user_obj = get_user_by_id("p2_viewer")
        create_restriction(user_obj, minutes=10, incident_id=incident["id"], action_id=None, actor="test")

        report = analyze_identity(incident)
        self.assertEqual(report["agent"], "identity")
        self.assertTrue(report["read_only"])
        self.assertEqual(report["auth_history"]["failed_attempts"], 3)
        self.assertTrue(report["csf_baseline"]["present"])
        self.assertTrue(report["device_posture"]["registered"])
        self.assertTrue(report["mfa"]["step_up_required"])
        self.assertEqual(report["account_restrictions"]["active_count"], 1)
        self.assertIn("repeated_failed_logins", report["signals"])
        self.assertIn("mfa_step_up_pending", report["signals"])
        self.assertIn("account_restricted", report["signals"])

    def test_threat_intel_agent_matches_known_bad_indicators_locally(self):
        incident, device = self._make_incident("p2_ti_user", failed_logins=3)
        conn = get_db_connection()
        try:
            conn.execute("""CREATE TABLE IF NOT EXISTS known_bad_indicators (
                indicator_type TEXT NOT NULL, indicator_value TEXT NOT NULL, incident_id TEXT NOT NULL,
                created_at TEXT NOT NULL, PRIMARY KEY(indicator_type, indicator_value))""")
            conn.execute(
                "INSERT INTO known_bad_indicators (indicator_type, indicator_value, incident_id, created_at) VALUES (?,?,?,?)",
                ("ip", "203.0.113.10", "INC-OLD-1", datetime.now(timezone.utc).isoformat()),
            )
            conn.execute(
                "INSERT INTO known_bad_indicators (indicator_type, indicator_value, incident_id, created_at) VALUES (?,?,?,?)",
                ("device", device["device_id"], "INC-OLD-2", datetime.now(timezone.utc).isoformat()),
            )
            conn.commit()
        finally:
            conn.close()

        report = analyze_threat_intel(incident)
        self.assertEqual(report["agent"], "threat_intel")
        self.assertTrue(report["read_only"])
        self.assertFalse(report["external_feeds_enabled"])
        self.assertEqual(report["matched_ioc_count"], 2)
        self.assertIn("known_bad_ip_reuse", report["threat_categories"])
        self.assertIn("known_bad_device_reuse", report["threat_categories"])

    def test_risk_analysis_agent_uses_rpg_and_preserves_authoritative_score(self):
        seed_protected_assets()
        incident, _device = self._make_incident("sumukh", failed_logins=3)
        score_before = compute_risk("sumukh")["score"]

        report = analyze_risk(
            incident,
            upstream_outputs={
                "deterministic_rules": {"fired_rules": ["credential_attack", "untrusted_device"]},
                "identity_analysis": {"signals": ["repeated_failed_logins"]},
                "threat_intel_analysis": {"matched_ioc_count": 1},
            },
        )
        self.assertEqual(report["agent"], "risk_analysis")
        self.assertTrue(report["read_only"])
        self.assertTrue(report["authoritative_risk_unchanged"])
        self.assertGreaterEqual(report["blast_radius"]["asset_count"], 1)
        self.assertEqual(compute_risk("sumukh")["score"], score_before)

    def test_phase2_dag_parallel_specialized_agents_and_safeguards(self):
        incident, _device = self._make_incident("p2_dag_user", failed_logins=4)
        score_before = compute_risk("p2_dag_user")["score"]

        # Verify default DAG structure has 3 parallel root agents -> risk_analysis -> correlate_findings
        nodes = dag_planner.default_investigation_dag(incident)
        self.assertTrue(
            {"deterministic_rules", "identity_analysis", "threat_intel_analysis"}.issubset(
                {n.id for n in nodes if not n.depends_on}
            )
        )
        _norm, depth = dag_planner.validate_dag(nodes)
        self.assertEqual(depth, 3)

        # Enable agentic mode (LLM off -> deterministic DAG) and test kill switch / HITL preservation
        update_settings({"autonomy_mode": "auto_contain", "kill_switch": True, "auto_min_confidence": 0.5})
        with patch.dict(os.environ, {"TRUSTNET_AGENTIC_ENABLED": "true", "TRUSTNET_LLM_ENABLED": "false"}):
            summary = orchestrator.process_incident(incident["id"], trigger="phase2_test")

        self.assertTrue(summary["ran"])
        stored = get_incident(incident["id"])
        findings = stored["investigator_findings"]
        self.assertEqual(findings["dag_trace"]["status"], "completed")
        self.assertEqual(findings["dag_trace"]["max_depth"], 3)
        self.assertIn("agent_reports", findings)
        self.assertTrue({"identity", "threat_intel", "risk_analysis"}.issubset(findings["agent_reports"].keys()))
        self.assertEqual(compute_risk("p2_dag_user")["score"], score_before)

        # Kill switch + HITL safeguards remain authoritative
        actions = response.list_actions(incident["id"])
        self.assertTrue(any(a["status"] == "pending_approval" for a in actions))

        # Verify LLM advisory planning can schedule specialized tasks and validate strictly
        llm_client = LLMClient(
            LLMConfig(enabled=True, provider="openai", api_key="k", model="m"),
            transport=lambda _cfg, _sys, _usr: (
                json.dumps({
                    "rationale": "Run rules and threat intel, then correlate",
                    "nodes": [
                        {"id": "rules", "task": "deterministic_rules", "depends_on": []},
                        {"id": "ti", "task": "threat_intel_analysis", "depends_on": []},
                        {"id": "risk", "task": "risk_analysis", "depends_on": ["rules", "ti"]},
                    ],
                }),
                {},
            ),
        )
        planned_nodes, planned_depth, meta = dag_planner.plan_investigation_dag(incident, llm_client=llm_client)
        self.assertEqual(meta["plan_source"], "llm")
        self.assertEqual(planned_depth, 2)
        self.assertEqual(len(planned_nodes), 3)


if __name__ == "__main__":
    unittest.main()
