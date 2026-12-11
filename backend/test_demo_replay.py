"""Tests for translating harmless scenario definitions into bounded replay inputs."""
import unittest
from datetime import datetime, timezone
from unittest.mock import patch

from demo_scenarios import SCENARIOS, build_replay_plan
from agents.investigator import classify_attack_type
from models.risk_engine import compute_simulated_risk


class DemoReplayPlanTests(unittest.TestCase):
    def test_every_catalogue_scenario_has_a_replay_plan(self):
        for scenario in SCENARIOS:
            with self.subTest(scenario=scenario["id"]):
                plan = build_replay_plan(scenario["id"])
                self.assertTrue(plan["synthetic_only"])
                self.assertEqual(plan["scenario"]["id"], scenario["id"])
                self.assertTrue(plan["user_id"].startswith("demo-"))
                self.assertTrue(plan["device_id"].startswith("DEMO-DEVICE-"))
                self.assertTrue(0 <= plan["behavioral_score"] <= 100)
                self.assertTrue(0 <= plan["anomaly_score"] <= 100)
                self.assertTrue(0 <= plan["classifier_confidence"] <= 100)
                self.assertTrue(plan["evidence"])

    def test_benign_baseline_stays_low_risk(self):
        plan = build_replay_plan("benign_baseline")
        self.assertLess(plan["behavioral_score"], 30)
        self.assertLess(plan["anomaly_score"], 30)
        self.assertEqual(plan["classifier_label"], "unknown")
        self.assertEqual(plan["device_trust_status"], "trusted")

    def test_scripted_scores_span_requested_bands(self):
        scores = {}
        for scenario in SCENARIOS:
            plan = build_replay_plan(scenario["id"])
            risk = compute_simulated_risk(
                plan["user_id"], behavioral_score=plan["behavioral_score"], anomaly_score=plan["anomaly_score"],
                classifier_label=plan["classifier_label"], classifier_confidence=plan["classifier_confidence"],
                device_trust_status=plan["device_trust_status"], network_score=plan["network_score"],
            )
            scores[scenario["id"]] = risk["score"]
        self.assertLessEqual(scores["benign_baseline"], 30)
        self.assertTrue(31 <= scores["after_hours_sensitive_access"] <= 60)
        self.assertTrue(61 <= scores["stolen_credentials"] < scores["brute_force"] <= 85)
        self.assertGreaterEqual(scores["data_exfiltration"], 86)

    def test_sensitive_classification_does_not_depend_on_replay_clock(self):
        with patch.dict("os.environ", {"TRUSTNET_BUSINESS_TIMEZONE": "Asia/Kolkata"}):
            for scenario_id, expected in (("after_hours_sensitive_access", "after_hours_insider"), ("data_exfiltration", "data_exfiltration")):
                for hour in (0, 6, 12, 18, 23):
                    plan = build_replay_plan(scenario_id, now=datetime(2026, 12, 3, hour, tzinfo=timezone.utc))
                    event = {"timestamp": plan["evidence_timestamp"], "request_path": "/api/protected-assets/file-export-log"}
                    result = classify_attack_type({"evidence": plan["evidence"]}, [], [], [event])
                    self.assertEqual(result["type"], expected)

    def test_malicious_scenarios_have_evidence_and_non_unknown_label(self):
        for scenario in SCENARIOS:
            if scenario["id"] == "benign_baseline":
                continue
            with self.subTest(scenario=scenario["id"]):
                plan = build_replay_plan(scenario["id"])
                self.assertNotEqual(plan["classifier_label"], "unknown")
                self.assertGreater(plan["classifier_confidence"], 0)
                self.assertTrue(any(scenario["title"] in item for item in plan["evidence"]))

    def test_unknown_scenario_is_rejected(self):
        with self.assertRaises(KeyError):
            build_replay_plan("external-target")


if __name__ == "__main__":
    unittest.main()
