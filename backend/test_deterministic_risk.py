"""Deterministic, evidence-based, and explainable risk scoring regression tests."""

import os
from pathlib import Path
import tempfile
import unittest
import numpy as np
from fastapi.testclient import TestClient

_TMP = tempfile.TemporaryDirectory(prefix="trustnet-det-risk-")
os.environ["TRUSTNET_DB_PATH"] = str(Path(_TMP.name) / "det_risk.db")

import main
from models import risk_engine
from models.device_registry import reset_devices
from models.incident_store import list_incidents, reset_incidents
from models.login_detector import get_or_create_baseline, reset_all_baselines
from models.network_monitor import reset_network_state
from models.optimized_models import OptimizedAnomalyDetector
from models.risk_engine import compute_risk, record_risk_event, record_signals, reset_risk_state
from models.security_auth import list_users, reset_auth_state


DESKTOP_FP = {
    "userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/126.0.0.0",
    "platform": "Win32",
    "screenResolution": "1920x1080",
    "timezone": "Asia/Kolkata",
    "canvasHash": "desktop-canvas-1",
    "webglRenderer": "ANGLE (NVIDIA)",
    "hardwareConcurrency": 8,
    "colorDepth": 24,
    "deviceType": "desktop",
    "language": "en-US",
}

MOBILE_FP = {
    "userAgent": "Mozilla/5.0 (Linux; Android 14; Pixel 8) Mobile Safari/537.36",
    "platform": "Linux armv8l",
    "screenResolution": "412x915",
    "timezone": "Asia/Kolkata",
    "canvasHash": "mobile-canvas-9",
    "webglRenderer": "Adreno",
    "hardwareConcurrency": 8,
    "colorDepth": 24,
    "deviceType": "mobile",
    "language": "en-US",
}


class DeterministicRiskTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._ctx = TestClient(main.app)
        cls.client = cls._ctx.__enter__()
        reset_auth_state()
        list_users()

    @classmethod
    def tearDownClass(cls):
        cls._ctx.__exit__(None, None, None)

    def setUp(self):
        reset_all_baselines()
        reset_devices()
        reset_risk_state()
        reset_incidents()
        reset_network_state()
        main.reset_live_threat()

    def test_one_failed_login_is_deterministic_neutral_ml_and_creates_incident(self):
        res = self.client.post("/api/auth/login", json={
            "username": "sumukh",
            "password": "wrong-password-1",
            "fingerprint": DESKTOP_FP,
            "fingerprint_id": "fp-desk-1",
        })
        self.assertEqual(res.status_code, 401)
        body = res.json()
        risk = body["fused_risk"]
        # One failed login without unknown device = 15.0 pts; ML channels remain 0.0
        self.assertEqual(risk["score"], 15.0)
        self.assertEqual(risk["level"], "low")
        self.assertEqual(risk["breakdown"]["behavioral"]["score"], 0.0)
        self.assertEqual(risk["breakdown"]["isolation_forest"]["score"], 0.0)
        self.assertEqual(risk["breakdown"]["classifier"]["confidence"], 0.0)
        self.assertEqual(len(risk["event_breakdown"]), 1)
        self.assertEqual(risk["event_breakdown"][0]["event_type"], "failed_login")
        self.assertEqual(risk["event_breakdown"][0]["points"], 15.0)
        # Incident must still be created even at low score 15.0
        self.assertIsNotNone(body["incident"])
        self.assertGreaterEqual(len(list_incidents()), 1)

    def test_repeated_failed_logins_respect_cap(self):
        for idx in range(4):
            res = self.client.post("/api/auth/login", json={
                "username": "sumukh",
                "password": f"wrong-pass-{idx}",
                "fingerprint": DESKTOP_FP,
                "fingerprint_id": "fp-desk-1",
            })
            self.assertEqual(res.status_code, 401)
        risk = compute_risk("sumukh")
        # failed_login cap is 30.0 (15.0 * 2 = 30.0; 3rd/4th attempts award 0.0)
        self.assertEqual(risk["score"], 30.0)
        self.assertEqual(risk["adjustments"]["event_points"], 30.0)

    def test_duplicate_delivery_of_same_login_event_does_not_inflate_score(self):
        base = record_signals(
            "bob",
            behavioral_score=0.0,
            anomaly_score=0.0,
            classifier_label="unknown",
            classifier_confidence=0.0,
            device_id=None,
            device_trust_status="trusted",
            ip_address="10.0.0.9",
            event_id="EVT-DUP-1",
            event_type="failed_login",
            event_reason="Bad password",
        )
        self.assertFalse(record_risk_event("bob", event_id="EVT-DUP-1", event_type="failed_login", reason="Bad password", ip_address="10.0.0.9"))
        self.assertFalse(record_risk_event("bob", event_id="EVT-DUP-2", event_type="failed_login", reason="Bad password", ip_address="10.0.0.9"))
        after = compute_risk("bob")
        self.assertEqual(base["score"], after["score"])
        self.assertEqual(len(after["event_breakdown"]), 1)

    def test_failed_login_from_unknown_device_no_double_counting(self):
        # Establish desktop baseline for sumukh
        get_or_create_baseline("sumukh", DESKTOP_FP, {"city": "Local", "country": "Local", "lat": 0.0, "lon": 0.0}, 10)
        res = self.client.post("/api/auth/login", json={
            "username": "sumukh",
            "password": "wrong-password-mobile",
            "fingerprint": MOBILE_FP,
            "fingerprint_id": "fp-mob-1",
            "mobile_attacker": True,
        })
        self.assertEqual(res.status_code, 401)
        risk = res.json()["fused_risk"]
        # 15.0 (failed_login) + 20.0 (unknown_device) = 35.0; device_trust channel is 0.0 (no double counting)
        self.assertEqual(risk["score"], 35.0)
        self.assertEqual(risk["breakdown"]["device_trust"]["contribution"], 0.0)
        event_types = [item["event_type"] for item in risk["event_breakdown"]]
        self.assertIn("failed_login", event_types)
        self.assertIn("unknown_device", event_types)

    def test_genuine_behavioral_anomaly_and_ml_not_executed_separation(self):
        # ML not executed -> ml_raw_score is None, anomaly_score is 0.0
        no_ml = record_signals(
            "carol",
            behavioral_score=0.0,
            anomaly_score=0.0,
            classifier_label="unknown",
            classifier_confidence=0.0,
            device_id=None,
            device_trust_status="trusted",
            event_id="EVT-C1",
            event_type="behavioral_anomaly",
            event_reason="Off-hours access",
        )
        self.assertIsNone(no_ml["ml_anomaly"]["raw_score"])
        self.assertEqual(no_ml["ml_anomaly"]["normalized_score"], 0.0)
        self.assertEqual(no_ml["score"], 20.0)

        # Genuine behavioral + ML signal
        with_ml = record_signals(
            "dave",
            behavioral_score=70.0,
            anomaly_score=50.0,
            classifier_label="insider_threat",
            classifier_confidence=80.0,
            device_id=None,
            device_trust_status="trusted",
            ml_raw_score=0.52,
            ml_is_anomaly=True,
        )
        # 70*0.3 + 50*0.2 + 80*0.1 = 21 + 10 + 8 = 39.0
        self.assertEqual(with_ml["score"], 39.0)
        self.assertEqual(with_ml["ml_anomaly"]["raw_score"], 0.52)
        self.assertTrue(with_ml["ml_anomaly"]["is_anomaly"])

    def test_backend_restart_persists_risk_events_and_breakdown(self):
        before = record_signals(
            "erin",
            behavioral_score=0.0,
            anomaly_score=0.0,
            classifier_label="unknown",
            classifier_confidence=0.0,
            device_id=None,
            device_trust_status="trusted",
            ip_address="10.0.0.22",
            event_id="EVT-PERSIST-1",
            event_type="failed_login",
            event_reason="Invalid password",
        )
        # Simulate backend restart by clearing in-memory caches and forcing DB reload
        risk_engine._latest_signals.clear()
        risk_engine._user_events.clear()
        risk_engine._seen_event_ids.clear()
        risk_engine._seen_event_signatures.clear()
        risk_engine._SIGNALS_DATABASE_PATH = None

        after = compute_risk("erin")
        self.assertEqual(before["score"], after["score"])
        self.assertEqual(before["event_breakdown"], after["event_breakdown"])

    def test_isolation_forest_normalization_is_reproducible(self):
        det = OptimizedAnomalyDetector()
        X, y = det.generate_training_data(500)
        det.train(X, ["f1", "f2", "f3", "f4", "f5"], y)
        sample = np.array([[4.5, 150.0, 200.0, 50.0, 10.0]])
        _, s1 = det.predict(sample)
        _, s2 = det.predict(sample)
        n1 = det.normalize_score(float(s1[0]))
        n2 = det.normalize_score(float(s2[0]))
        self.assertEqual(n1, n2)
        self.assertGreaterEqual(n1, 0.0)
        self.assertLessEqual(n1, 100.0)


if __name__ == "__main__":
    unittest.main()
