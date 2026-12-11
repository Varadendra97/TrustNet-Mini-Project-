"""Repeat a full synthetic chain without modifying live security records."""
import copy
import asyncio
import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

import main
from models import database
from models.device_registry import get_device, register_login_device
from models.incident_store import list_incidents, maybe_create_risk_incident
from models.network_monitor import record_request
from models.risk_engine import record_signals


class AttackChainRepeatabilityTests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix="trustnet-chain-test-")
        cls.original_db = database._DB_PATH
        database._DB_PATH = str(Path(cls.temp.name) / "chain.db")
        database.initialize_database()
        with contextlib.redirect_stdout(io.StringIO()):
            main.initialize_models()

    @classmethod
    def tearDownClass(cls):
        database._DB_PATH = cls.original_db
        cls.temp.cleanup()

    async def test_three_complete_runs_preserve_live_state_and_match(self):
        asyncio.get_running_loop().set_debug(False)
        device = register_login_device("real-user", {"userAgent": "test", "platform": "test"}, first_login=True)
        live_risk = record_signals(
            "Alex Chen", behavioral_score=100, anomaly_score=100,
            classifier_label="stolen_credentials", classifier_confidence=100,
            device_id=None, device_trust_status="unknown",
        )
        incident = maybe_create_risk_incident(live_risk, evidence=["Existing real incident"])
        self.assertIsNotNone(incident)
        before_incidents = list_incidents()
        before_threat = copy.deepcopy(main.live_threat_state)

        phases = copy.deepcopy(main.attack_chain_module.PHASES)
        for phase in phases:
            for step in phase["steps"]:
                step["delay"] = 0.001

        results = []
        with contextlib.redirect_stdout(io.StringIO()), \
             patch.object(main.attack_chain_module, "PHASES", phases), \
             patch.object(main.ws_manager, "broadcast_to_admins", new_callable=AsyncMock):
            for run in range(3):
                for _ in range(61):
                    record_request(
                        ip=f"192.0.2.{run + 1}", user_id="Alex Chen",
                        endpoint="/api/protected-assets/admin", method="GET",
                        status_code=403, response_time_ms=1,
                    )
                self.assertEqual((await main.start_attack_chain())["status"], "started")
                self.assertEqual((await main.start_attack_chain())["status"], "already_running")
                await main._attack_chain_task
                status = await main.attack_chain_status()
                self.assertIsNone(status["error"])
                self.assertFalse(status["running"])
                latest = status["latest"]
                self.assertEqual(latest["phase_number"], 6)
                self.assertEqual(latest["current_step_global"], latest["total_steps"])
                self.assertTrue(latest["simulation"])
                results.append((latest["fused_risk"]["score"], status["incident_count"]))

        self.assertEqual(results, [results[0]] * 3)
        self.assertGreater(results[0][1], 0)
        self.assertEqual(list_incidents(), before_incidents)
        self.assertEqual(get_device(device["device_id"]), device)
        self.assertEqual(main.live_threat_state, before_threat)
        print(f"Three isolated runs: fused risk {results[0][0]}, simulated incidents {results[0][1]}")

    async def test_stop_before_task_starts_does_not_run_chain(self):
        with patch.object(main.ws_manager, "broadcast_to_admins", new_callable=AsyncMock):
            self.assertEqual((await main.start_attack_chain())["status"], "started")
            self.assertEqual((await main.stop_attack_chain())["status"], "stopped")
            status = await main.attack_chain_status()
            self.assertFalse(status["running"])
            self.assertIsNone(status["latest"])


if __name__ == "__main__":
    unittest.main()
