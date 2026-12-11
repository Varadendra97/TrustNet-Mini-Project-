"""Phase 1 tests for TrustNet AI 2.0 Agentic Orchestrator, DAG Planner, and LLM Client."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from uuid import uuid4

_DIR = tempfile.TemporaryDirectory(prefix="trustnet-agentic-v2-p1-")
os.environ["TRUSTNET_DB_PATH"] = str(Path(_DIR.name) / "agentic-p1.db")

from agents import dag_planner, orchestrator, response
from agents.common import reset_agent_state
from agents.dag_planner import (
    DAGNode,
    DAGValidationError,
    execute_dag,
    is_agentic_enabled,
    plan_investigation_dag,
    validate_dag,
)
from agents.llm_client import LLMClient, LLMConfig, is_llm_enabled
from models.database import get_db_connection
from models.device_registry import register_login_device, reset_devices
from models.incident_store import get_incident, maybe_create_risk_incident, reset_incidents
from models.login_detector import reset_all_baselines
from models.network_monitor import reset_network_state
from models.risk_engine import compute_risk, record_signals, reset_risk_state
from models.security_auth import create_user, get_user_by_id, list_users, reset_auth_state

FP = {
    "userAgent": "agentic-v2-test",
    "platform": "test-os",
    "language": "en-US",
    "screenResolution": "1280x720",
    "timezone": "UTC",
    "canvasHash": "agentic-v2-dev",
    "webglRenderer": "gpu",
    "hardwareConcurrency": 8,
    "colorDepth": 24,
    "deviceType": "desktop",
}


class AgenticPhase1Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        reset_auth_state()
        list_users()
        if get_user_by_id("viewer_v2") is None:
            create_user("viewer_v2@trustnet.local", "ViewerPassw0rd!!", "viewer", user_id="viewer_v2")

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
            conn.execute("DELETE FROM login_attempts")
            conn.commit()
        finally:
            conn.close()

    def _make_incident(self, user_id: str = "victim_v2", failed_logins: int = 4) -> dict:
        device = register_login_device(user_id, {**FP, "canvasHash": f"dev-{user_id}"})
        if failed_logins:
            from datetime import datetime, timezone

            conn = get_db_connection()
            try:
                for i in range(failed_logins):
                    conn.execute(
                        "INSERT INTO login_attempts (attempt_id, user_id, timestamp, success, ip, device_id, reason) VALUES (?,?,?,?,?,?,?)",
                        (f"A-{uuid4().hex}", user_id, datetime.now(timezone.utc).isoformat(), 0, f"10.0.1.{i + 1}", device["device_id"], "bad_password"),
                    )
                conn.commit()
            finally:
                conn.close()
        record_signals(
            user_id,
            behavioral_score=92,
            anomaly_score=91,
            classifier_label="credential_theft",
            classifier_confidence=94,
            device_id=device["device_id"],
            device_trust_status="unknown",
        )
        risk = compute_risk(user_id)
        incident = maybe_create_risk_incident(
            risk,
            evidence=["Test failed login burst"],
            force=True,
        )
        assert incident is not None
        return incident

    def test_feature_flags_disabled_by_default_and_preserve_legacy_flow(self):
        self.assertFalse(is_agentic_enabled())
        self.assertFalse(is_llm_enabled())
        incident = self._make_incident("legacy_user")
        summary = orchestrator.process_incident(incident["id"], trigger="test")
        self.assertIsNotNone(summary)
        self.assertTrue(summary["ran"])
        stored = get_incident(incident["id"])
        self.assertIsNotNone(stored["investigator_findings"])
        self.assertNotIn("dag_trace", stored["investigator_findings"])

    def test_dag_validation_rejects_cycles_unknown_tasks_and_limits(self):
        with self.assertRaises(DAGValidationError):
            validate_dag([
                {"id": "a", "task": "evidence_timeline", "depends_on": ["b"]},
                {"id": "b", "task": "device_posture", "depends_on": ["a"]},
            ])
        with self.assertRaises(DAGValidationError):
            validate_dag([{"id": "a", "task": "evidence_timeline", "depends_on": ["a"]}])
        with self.assertRaises(DAGValidationError):
            validate_dag([{"id": "a", "task": "execute_shell_command", "depends_on": []}])
        with self.assertRaises(DAGValidationError):
            validate_dag([{"id": "a", "task": "evidence_timeline", "depends_on": ["missing"]}])
        with self.assertRaises(DAGValidationError):
            validate_dag([{"id": f"n{i}", "task": "evidence_timeline", "depends_on": []} for i in range(13)], max_nodes=12)
        with self.assertRaises(DAGValidationError):
            validate_dag([
                {"id": "n1", "task": "evidence_timeline", "depends_on": []},
                {"id": "n2", "task": "device_posture", "depends_on": ["n1"]},
                {"id": "n3", "task": "risk_context", "depends_on": ["n2"]},
            ], max_depth=2)

    def test_parallel_read_only_execution_and_dependencies(self):
        incident = self._make_incident("parallel_user")
        order: list[str] = []
        order_lock = threading.Lock()

        def slow_task(name: str):
            def _fn(_inc, _deps, _params):
                time.sleep(0.15)
                with order_lock:
                    order.append(name)
                return {"ok": True, "name": name}
            return _fn

        def synth(_inc, deps, _params):
            with order_lock:
                order.append("synth")
            return {"advisory_summary": f"saw={sorted(deps.keys())}"}

        registry = {
            "t1": slow_task("t1"),
            "t2": slow_task("t2"),
            "t3": slow_task("t3"),
            "correlate_findings": synth,
        }
        nodes = [
            DAGNode(id="t1", task="t1"),
            DAGNode(id="t2", task="t2"),
            DAGNode(id="t3", task="t3"),
            DAGNode(id="synth", task="correlate_findings", depends_on=("t1", "t2", "t3")),
        ]
        t0 = time.perf_counter()
        result = execute_dag(incident, nodes, task_registry=registry, max_workers=3)
        elapsed = time.perf_counter() - t0
        self.assertEqual(result["trace"]["status"], "completed")
        self.assertEqual(order[-1], "synth")
        # 3 x 0.15s tasks in parallel must finish well under 0.40s
        self.assertLess(elapsed, 0.40)

    def test_llm_client_fallback_when_unavailable_or_invalid_json(self):
        # Unavailable (disabled by default)
        client = LLMClient(LLMConfig(enabled=False, provider="openai", api_key=""))
        res = client.generate_json("hello", {"required": ["ok"]}, fallback_fn=lambda: {"ok": True})
        self.assertTrue(res.fallback_used)
        self.assertEqual(res.data, {"ok": True})

        # Invalid JSON from transport triggers fallback
        bad_client = LLMClient(
            LLMConfig(enabled=True, provider="openai", api_key="k", model="m"),
            transport=lambda _cfg, _sys, _usr: ("not json at all", {}),
        )
        res2 = bad_client.generate_json("hello", {"required": ["nodes"]}, fallback_fn=lambda: {"nodes": []})
        self.assertFalse(res2.ok)
        self.assertTrue(res2.fallback_used)
        self.assertEqual(res2.data, {"nodes": []})

        # Valid JSON from transport succeeds
        good_client = LLMClient(
            LLMConfig(enabled=True, provider="openai", api_key="k", model="m"),
            transport=lambda _cfg, _sys, _usr: (
                json.dumps({
                    "rationale": "Run rules and timeline in parallel",
                    "nodes": [
                        {"id": "rules", "task": "deterministic_rules", "depends_on": []},
                        {"id": "timeline", "task": "evidence_timeline", "depends_on": []},
                        {"id": "corr", "task": "correlate_findings", "depends_on": ["rules", "timeline"]},
                    ],
                }),
                {"prompt_tokens": 10, "completion_tokens": 20},
            ),
        )
        incident = self._make_incident("llm_user")
        nodes, depth, meta = plan_investigation_dag(incident, llm_client=good_client)
        self.assertEqual(meta["plan_source"], "llm")
        self.assertEqual(depth, 2)
        self.assertEqual(len(nodes), 3)

        # Cyclic LLM plan is rejected and falls back deterministically
        cyclic_client = LLMClient(
            LLMConfig(enabled=True, provider="openai", api_key="k", model="m"),
            transport=lambda _cfg, _sys, _usr: (
                json.dumps({
                    "rationale": "Bad cyclic plan",
                    "nodes": [
                        {"id": "a", "task": "deterministic_rules", "depends_on": ["b"]},
                        {"id": "b", "task": "evidence_timeline", "depends_on": ["a"]},
                    ],
                }),
                {},
            ),
        )
        nodes_fb, _depth_fb, meta_fb = plan_investigation_dag(incident, llm_client=cyclic_client)
        self.assertEqual(meta_fb["plan_source"], "deterministic")
        self.assertIn("Cycle detected", meta_fb["llm_fallback_reason"])
        self.assertGreaterEqual(len(nodes_fb), 4)

    def test_task_timeout_and_failure_isolation(self):
        incident = self._make_incident("timeout_user")

        def fail_task(_inc, _deps, _params):
            raise RuntimeError("boom")

        def slow_task(_inc, _deps, _params):
            time.sleep(0.5)
            return {"ok": True}

        def fast_task(_inc, _deps, _params):
            return {"ok": True}

        registry = {"fail": fail_task, "slow": slow_task, "fast": fast_task}
        nodes = [
            DAGNode(id="n_fail", task="fail"),
            DAGNode(id="n_slow", task="slow"),
            DAGNode(id="n_fast", task="fast"),
        ]
        result = execute_dag(incident, nodes, task_registry=registry, task_timeout_seconds=0.1, dag_timeout_seconds=1.0)
        self.assertEqual(result["trace"]["status"], "partial")
        by_id = {n["id"]: n for n in result["trace"]["nodes"]}
        self.assertEqual(by_id["n_fail"]["status"], "failed")
        self.assertEqual(by_id["n_slow"]["status"], "timed_out")
        self.assertEqual(by_id["n_fast"]["status"], "completed")

    def test_concurrent_incidents_hitl_and_risk_consistency(self):
        inc1 = self._make_incident("concurrent_u1", failed_logins=5)
        inc2 = self._make_incident("concurrent_u2", failed_logins=5)
        risk_before_1 = compute_risk("concurrent_u1")["score"]
        risk_before_2 = compute_risk("concurrent_u2")["score"]

        with patch.dict(os.environ, {"TRUSTNET_AGENTIC_ENABLED": "true", "TRUSTNET_LLM_ENABLED": "false"}):
            with ThreadPoolExecutor(max_workers=2) as pool:
                f1 = pool.submit(orchestrator.process_incident, inc1["id"], "concurrent_test")
                f2 = pool.submit(orchestrator.process_incident, inc2["id"], "concurrent_test")
                s1 = f1.result(timeout=10)
                s2 = f2.result(timeout=10)

        self.assertTrue(s1["ran"] and s2["ran"])
        stored1 = get_incident(inc1["id"])
        stored2 = get_incident(inc2["id"])
        self.assertIn("dag_trace", stored1["investigator_findings"])
        self.assertIn("dag_trace", stored2["investigator_findings"])
        self.assertEqual(stored1["investigator_findings"]["dag_trace"]["status"], "completed")
        self.assertEqual(stored2["investigator_findings"]["dag_trace"]["status"], "completed")

        # Risk scores remain strictly deterministic and unaltered by agentic DAG
        self.assertEqual(compute_risk("concurrent_u1")["score"], risk_before_1)
        self.assertEqual(compute_risk("concurrent_u2")["score"], risk_before_2)

        # HITL approval & anti-self-approval remain authoritative
        actions = response.list_actions(inc1["id"])
        pending = [a for a in actions if a["status"] == "pending_approval"]
        self.assertTrue(pending)
        admin = get_user_by_id("sumukh")
        with self.assertRaises(response.ResponseError):
            response.approve(pending[0]["id"], {"id": "concurrent_u1", "role": "admin"})
        approved = response.approve(pending[0]["id"], admin)
        self.assertEqual(approved["status"], "executed")


if __name__ == "__main__":
    unittest.main()
