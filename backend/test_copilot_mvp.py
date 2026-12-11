"""Essential tests for TrustNet AI Copilot MVP."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

_DIR = tempfile.TemporaryDirectory(prefix="trustnet-copilot-mvp-")
os.environ["TRUSTNET_DB_PATH"] = str(Path(_DIR.name) / "copilot-mvp.db")

from fastapi.testclient import TestClient

import main
from agents import copilot, learning, response
from agents.common import reset_agent_state
from agents.llm_client import LLMClient, LLMConfig
from models.database import get_db_connection
from models.device_registry import register_login_device, reset_devices
from models.incident_store import maybe_create_risk_incident, reset_incidents
from models.login_detector import reset_all_baselines
from models.network_monitor import reset_network_state
from models.network_topology import seed_protected_assets
from models.risk_engine import compute_risk, record_signals, reset_risk_state
from models.security_auth import create_user, get_user_by_id, issue_access_token, list_users, reset_auth_state

FP = {
    "userAgent": "copilot-test",
    "platform": "test-os",
    "language": "en-US",
    "screenResolution": "1280x720",
    "timezone": "UTC",
    "canvasHash": "copilot-dev",
    "webglRenderer": "gpu",
    "hardwareConcurrency": 8,
    "colorDepth": 24,
    "deviceType": "desktop",
}


class CopilotMVPTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ctx = TestClient(main.app)
        cls.client = cls.ctx.__enter__()
        reset_auth_state()
        list_users()
        if get_user_by_id("cop_viewer") is None:
            create_user("cop_viewer@trustnet.local", "ViewerPassw0rd!!", "viewer", user_id="cop_viewer")
        cls.admin_hdr = {"Authorization": f"Bearer {issue_access_token(get_user_by_id('sumukh'))}"}
        cls.viewer_hdr = {"Authorization": f"Bearer {issue_access_token(get_user_by_id('cop_viewer'))}"}

    @classmethod
    def tearDownClass(cls):
        cls.ctx.__exit__(None, None, None)

    def setUp(self):
        os.environ.pop("TRUSTNET_LLM_ENABLED", None)
        os.environ.pop("TRUSTNET_OLLAMA_ENABLED", None)
        copilot.reset_copilot_sessions()
        reset_all_baselines()
        reset_devices()
        reset_risk_state()
        reset_incidents()
        reset_network_state()
        reset_agent_state()
        seed_protected_assets()

    def _seed_incident(self, user_id: str = "sumukh") -> dict:
        device = register_login_device(user_id, {**FP, "canvasHash": f"dev-{user_id}-{uuid4().hex[:6]}"})
        conn = get_db_connection()
        try:
            conn.execute("""CREATE TABLE IF NOT EXISTS known_bad_indicators (
                indicator_type TEXT NOT NULL, indicator_value TEXT NOT NULL, incident_id TEXT NOT NULL,
                created_at TEXT NOT NULL, PRIMARY KEY(indicator_type, indicator_value))""")
            conn.execute(
                "INSERT OR REPLACE INTO known_bad_indicators (indicator_type, indicator_value, incident_id, created_at) VALUES (?,?,?,?)",
                ("ip", "203.0.113.55", "INC-OLD-99", datetime.now(timezone.utc).isoformat()),
            )
            for _ in range(3):
                conn.execute(
                    "INSERT INTO login_attempts (attempt_id, user_id, timestamp, success, ip, device_id, reason) VALUES (?,?,?,?,?,?,?)",
                    (f"A-{uuid4().hex}", user_id, datetime.now(timezone.utc).isoformat(), 0, "203.0.113.55", device["device_id"], "bad_password"),
                )
            conn.commit()
        finally:
            conn.close()
        record_signals(
            user_id,
            behavioral_score=91,
            anomaly_score=92,
            classifier_label="credential_theft",
            classifier_confidence=95,
            device_id=device["device_id"],
            device_trust_status="unknown",
        )
        inc = maybe_create_risk_incident(
            compute_risk(user_id),
            evidence=["Brute force from 203.0.113.55"],
            force=True,
        )
        assert inc is not None
        return inc

    def test_copilot_auth_isolation_read_only_and_followup_dag_rag_memory(self):
        # Unauthenticated request rejected
        self.assertEqual(self.client.post("/api/copilot/chat", json={"message": "hello"}).status_code, 401)

        # Historical validated incident for sumukh
        old_inc = self._seed_incident("sumukh")
        learning.record_feedback({
            "id": "FDB-HIST-1",
            "incident_id": old_inc["id"],
            "verdict": "true_positive",
            "notes": "Confirmed",
            "analyst_id": "alex_chen",
            "rules_fired": ["credential_attack"],
            "investigator_confidence": 0.8,
            "created_at": datetime.now(timezone.utc).isoformat(),
        })

        inc = self._seed_incident("sumukh")
        risk_before = compute_risk("sumukh")["score"]

        # Turn 1: investigate specific incident + IOC check
        r1 = self.client.post(
            "/api/copilot/chat",
            headers=self.admin_hdr,
            json={"message": f"Investigate {inc['incident_label']} and check IOCs"},
        )
        self.assertEqual(r1.status_code, 200, r1.text)
        b1 = r1.json()
        self.assertTrue(b1["read_only"])
        self.assertTrue(b1["advisory_only"])
        self.assertFalse(b1["llm_used"])
        self.assertEqual(b1["resolved_incident_id"], inc["id"])
        self.assertGreaterEqual(len(b1["agent_activity"]), 5)
        self.assertGreaterEqual(len(b1["sources"]), 1)
        self.assertIn("203.0.113.55", b1["answer"])

        # Turn 2: list all active incidents accurately (create a second active incident + one resolved)
        inc2 = self._seed_incident("alex_chen")
        inc3 = self._seed_incident("cop_viewer")
        conn = get_db_connection()
        try:
            conn.execute("UPDATE incidents SET status = 'resolved' WHERE id = ?", (inc3["id"],))
            conn.commit()
        finally:
            conn.close()
        r_list = self.client.post(
            "/api/copilot/chat",
            headers=self.admin_hdr,
            json={"conversation_id": b1["conversation_id"], "message": "give all active incidents"},
        )
        self.assertEqual(r_list.status_code, 200, r_list.text)
        ans_list = r_list.json()["answer"]
        self.assertIn(inc["id"], ans_list)
        self.assertIn(inc2["id"], ans_list)
        self.assertNotIn(inc3["id"], ans_list)

        # Turn 2a: user-specific query filters strictly to that user's incidents
        r_user = self.client.post(
            "/api/copilot/chat",
            headers=self.admin_hdr,
            json={"conversation_id": b1["conversation_id"], "message": "for user alex_chen tell incidents"},
        )
        self.assertEqual(r_user.status_code, 200, r_user.text)
        user_ans = r_user.json()["answer"]
        self.assertIn(inc2["id"], user_ans)
        self.assertNotIn(inc["id"], user_ans)

        # Turn 2b: focused risk explanation question must explain formula & weights, not dump incidents
        r_risk = self.client.post(
            "/api/copilot/chat",
            headers=self.admin_hdr,
            json={"conversation_id": b1["conversation_id"], "message": "Explain how the final risk score was calculated"},
        )
        self.assertEqual(r_risk.status_code, 200, r_risk.text)
        risk_ans = r_risk.json()["answer"]
        self.assertIn("Risk Score Calculation", risk_ans)
        self.assertIn("Channel Breakdown", risk_ans)
        self.assertIn("Formula:", risk_ans)
        self.assertNotIn("Found 2 active incident(s)", risk_ans)

        # Turn 3: follow-up using conversation_id (blast radius + history)
        r2 = self.client.post(
            "/api/copilot/chat",
            headers=self.admin_hdr,
            json={"conversation_id": b1["conversation_id"], "message": f"Show blast radius and historical patterns for {inc['incident_label']}"},
        )
        self.assertEqual(r2.status_code, 200, r2.text)
        b2 = r2.json()
        self.assertEqual(b2["resolved_incident_id"], inc["id"])
        self.assertIn("RPG blast radius", b2["answer"])
        self.assertIn("Historical incident patterns", b2["answer"])

        # Strictly read-only: risk score and response actions remain untouched
        self.assertEqual(compute_risk("sumukh")["score"], risk_before)
        self.assertEqual(response.list_actions(inc["id"]), [])

        # Cross-user session isolation enforced
        self.assertEqual(
            self.client.get(f"/api/copilot/history/{b1['conversation_id']}", headers=self.viewer_hdr).status_code,
            403,
        )
        self.assertEqual(
            self.client.post(
                "/api/copilot/chat",
                headers=self.viewer_hdr,
                json={"conversation_id": b1["conversation_id"], "message": "hi"},
            ).status_code,
            403,
        )

    def test_copilot_llm_advisory_and_invalid_fallback(self):
        inc = self._seed_incident("sumukh")
        admin = get_user_by_id("sumukh")

        # Verify default Copilot LLM config uses Ollama gemma3:1b and is disabled by default
        default_cfg = LLMConfig.for_copilot()
        self.assertFalse(default_cfg.enabled)
        self.assertEqual(default_cfg.provider, "ollama")
        self.assertEqual(default_cfg.model, "gemma3:1b")
        self.assertEqual(default_cfg.base_url, "http://127.0.0.1:11434")

        with patch.dict(
            os.environ,
            {
                "TRUSTNET_OLLAMA_ENABLED": "true",
                "TRUSTNET_OLLAMA_MODEL": "gemma3:1b",
                "TRUSTNET_OLLAMA_URL": "http://127.0.0.1:11434",
            },
        ):
            enabled_cfg = LLMConfig.for_copilot()
            self.assertTrue(enabled_cfg.enabled)
            self.assertEqual(enabled_cfg.provider, "ollama")
            self.assertEqual(enabled_cfg.model, "gemma3:1b")
            self.assertEqual(enabled_cfg.base_url, "http://127.0.0.1:11434")

        with patch.dict(os.environ, {"TRUSTNET_OLLAMA_ENABLED": "true", "TRUSTNET_OLLAMA_MODEL": "custom-model:2b"}):
            self.assertEqual(LLMConfig.for_copilot().model, "custom-model:2b")

        seen_prompts: list[str] = []

        def ollama_transport(_cfg, _sys, usr):
            seen_prompts.append(usr)
            return (
                json.dumps({
                    "answer": f"Ollama grounded summary for {inc['id']}.",
                    "key_findings": ["Matched IOC 203.0.113.55", "Untrusted device"],
                    "follow_ups": ["Review pending HITL actions"],
                }),
                {"prompt_tokens": 120, "completion_tokens": 30},
            )

        good_llm = LLMClient(
            LLMConfig(enabled=True, provider="ollama", model="gemma3:1b", base_url="http://127.0.0.1:11434"),
            transport=ollama_transport,
        )
        res = copilot.chat(f"Summarize {inc['id']}", user=admin, llm_client=good_llm)
        self.assertTrue(res["llm_used"])
        self.assertEqual(res["llm_provider"], "ollama")
        self.assertEqual(res["llm_model"], "gemma3:1b")
        self.assertTrue(res["read_only"])
        self.assertIn("Ollama grounded summary", res["answer"])
        self.assertIn("agent_outputs", seen_prompts[-1])
        self.assertIn("risk_engine", seen_prompts[-1])

        # Follow-up passes conversation_history to Ollama
        res_fu = copilot.chat(
            "Explain the risk score",
            user=admin,
            conversation_id=res["conversation_id"],
            llm_client=good_llm,
        )
        self.assertTrue(res_fu["llm_used"])
        self.assertIn("Summarize", seen_prompts[-1])

        # Unreachable Ollama falls back cleanly to deterministic chatbot
        def down_transport(_cfg, _sys, _usr):
            raise ConnectionError("Ollama daemon not running")

        down_llm = LLMClient(
            LLMConfig(enabled=True, provider="ollama", model="gemma3:1b", base_url="http://127.0.0.1:11434"),
            transport=down_transport,
        )
        res_fb = copilot.chat(f"Summarize {inc['id']}", user=admin, llm_client=down_llm)
        self.assertFalse(res_fb["llm_used"])
        self.assertEqual(res_fb["llm_provider"], "none")
        self.assertTrue(res_fb["read_only"])
        self.assertIn(inc["incident_label"], res_fb["answer"])


if __name__ == "__main__":
    unittest.main()
