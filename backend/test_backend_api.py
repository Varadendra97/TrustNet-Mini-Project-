"""Focused API contract tests for the TrustNet demo backend."""

import asyncio
import importlib
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from datetime import datetime
from threading import Event
from unittest.mock import patch
from unittest.mock import patch

from fastapi.testclient import TestClient
import httpx
import jwt

_TEST_DATABASE_DIR = tempfile.TemporaryDirectory(prefix="trustnet-tests-")
os.environ["TRUSTNET_DB_PATH"] = str(Path(_TEST_DATABASE_DIR.name) / "trustnet-test.db")
os.environ["TRUSTNET_AUDIT_CHECKPOINT_FILE"] = str(Path(_TEST_DATABASE_DIR.name) / "audit-checkpoints.jsonl")

import main
import models.device_registry as device_registry
import models.incident_store as incident_store
import models.database as database
import models.login_detector as login_detector
import models.network_monitor as network_monitor
import models.risk_engine as risk_engine
import models.security_auth as security_auth
from models.device_registry import get_device, register_login_device, reset_devices
from models.incident_store import reset_incidents
from models.login_detector import reset_all_baselines
from models.risk_engine import record_signals, reset_risk_state
from models.security_auth import create_user, get_user_by_id, issue_access_token, list_users, reset_auth_state
from models.network_monitor import list_network_events, network_score_for_user, record_auth_failure, record_request, reset_network_state
from models.database import get_db_connection
from models.refresh_tokens import issue_refresh_token
from models.security_events import persist_security_event, validate_security_event, verify_audit_chain
from models.risk_engine import calculate_centralized_risk, get_restrict_threshold, risk_tier_for_score


class BackendApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.addClassCleanup(setattr, database, "_DB_PATH", database._DB_PATH)
        database._DB_PATH = str(Path(_TEST_DATABASE_DIR.name) / "trustnet-test.db")
        cls.client_context = TestClient(main.app)
        cls.client = cls.client_context.__enter__()
        reset_auth_state()
        list_users()
        admin = get_user_by_id("sumukh")
        cls.admin_token = issue_access_token(admin)
        cls.client.headers.update({"Authorization": f"Bearer {cls.admin_token}"})

    @classmethod
    def tearDownClass(cls):
        cls.client_context.__exit__(None, None, None)

    def setUp(self):
        reset_all_baselines()
        reset_devices()
        reset_risk_state()
        reset_incidents()
        reset_network_state()
        main.reset_live_threat()

    def make_lifecycle_incident(self, user_id="lifecycle-user", replay_id=None, evidence=None):
        return incident_store.maybe_create_risk_incident(
            {
                "score": 90,
                "user_id": user_id,
                "thresholds": {"restrict": 61},
                "level": "critical",
                "breakdown": {},
                "reasons": [],
            },
            replay_id=replay_id,
            evidence=evidence or [],
        )

    def test_incident_lifecycle_is_atomic_idempotent_and_feeds_real_learning(self):
        incident = self.make_lifecycle_incident()
        payload = {
            "action": "resolve",
            "expected_version": 1,
            "resolution_note": "Confirmed credential misuse.",
            "disposition": "true_positive",
        }
        headers = {"Idempotency-Key": "lifecycle-resolve-001"}
        first = self.client.post(f"/api/incidents/{incident['id']}/transition", json=payload, headers=headers)
        self.assertEqual(first.status_code, 200, first.text)
        self.assertEqual(first.json()["incident"]["status"], "resolved")
        self.assertEqual(first.json()["incident"]["version"], 2)
        self.assertEqual(first.json()["transition"]["learning_verdict"], "true_positive")

        conn = get_db_connection()
        try:
            audit_count = conn.execute(
                "SELECT COUNT(*) FROM security_events WHERE event_category='incident_lifecycle'"
            ).fetchone()[0]
            feedback_count = conn.execute(
                "SELECT COUNT(*) FROM analyst_feedback WHERE incident_id=?", (incident["id"],)
            ).fetchone()[0]
        finally:
            conn.close()
        retry = self.client.post(f"/api/incidents/{incident['id']}/transition", json=payload, headers=headers)
        self.assertEqual(retry.status_code, 200, retry.text)
        self.assertEqual(retry.json(), first.json())
        conn = get_db_connection()
        try:
            self.assertEqual(conn.execute(
                "SELECT COUNT(*) FROM security_events WHERE event_category='incident_lifecycle'"
            ).fetchone()[0], audit_count)
            self.assertEqual(conn.execute(
                "SELECT COUNT(*) FROM analyst_feedback WHERE incident_id=?", (incident["id"],)
            ).fetchone()[0], feedback_count)
        finally:
            conn.close()
        timeline = self.client.get(f"/api/incidents/{incident['id']}/lifecycle")
        self.assertEqual(timeline.status_code, 200, timeline.text)
        self.assertEqual(len(timeline.json()["transitions"]), 1)
        self.assertTrue(verify_audit_chain()["valid"])

    def test_incident_lifecycle_reports_version_conflicts_and_blocks_pending_approval(self):
        incident = self.make_lifecycle_incident(user_id="lifecycle-conflict")
        escalation = self.client.post(
            f"/api/incidents/{incident['id']}/transition",
            json={"action": "escalate", "expected_version": 1, "reason": "Needs tier two review.", "target": "tier2"},
            headers={"Idempotency-Key": "lifecycle-escalate-001"},
        )
        self.assertEqual(escalation.status_code, 200, escalation.text)
        self.assertEqual(escalation.json()["incident"]["status"], "escalated")

        stale = self.client.post(
            f"/api/incidents/{incident['id']}/transition",
            json={"action": "resolve", "expected_version": 1, "resolution_note": "Resolved.", "disposition": "benign_activity"},
            headers={"Idempotency-Key": "lifecycle-stale-001"},
        )
        self.assertEqual(stale.status_code, 409, stale.text)
        self.assertEqual(stale.json()["detail"]["latest"], {
            "id": incident["id"], "status": "escalated", "version": 2,
        })
        invalid = self.client.post(
            f"/api/incidents/{incident['id']}/transition",
            json={"action": "escalate", "expected_version": 2, "reason": "Escalate again.", "target": "tier2"},
            headers={"Idempotency-Key": "lifecycle-invalid-001"},
        )
        self.assertEqual(invalid.status_code, 409, invalid.text)
        self.assertEqual(invalid.json()["detail"]["allowed_transitions"], ["resolve", "dismiss"])

        conn = get_db_connection()
        try:
            conn.execute(
                """INSERT INTO response_actions
                   (id, incident_id, action, mode, status, created_at, updated_at, expires_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                ("pending-lifecycle-action", incident["id"], "require_mfa", "human", "pending_approval",
                 "2026-01-01T00:00:00+00:00", "2026-01-01T00:00:00+00:00", None),
            )
            conn.commit()
        finally:
            conn.close()
        blocked = self.client.post(
            f"/api/incidents/{incident['id']}/transition",
            json={"action": "dismiss", "expected_version": 2, "reason": "Dismiss.", "disposition": "not_actionable"},
            headers={"Idempotency-Key": "lifecycle-pending-001"},
        )
        self.assertEqual(blocked.status_code, 409, blocked.text)
        self.assertEqual(blocked.json()["detail"]["code"], "pending_response_approval")

    def test_incident_lifecycle_maps_dispositions_and_skips_nonlearning_labels(self):
        false_positive_incident = self.make_lifecycle_incident(user_id="lifecycle-benign")
        benign = self.client.post(
            f"/api/incidents/{false_positive_incident['id']}/transition",
            json={"action": "resolve", "expected_version": 1, "resolution_note": "Authorized work.", "disposition": "benign_activity"},
            headers={"Idempotency-Key": "lifecycle-benign-001"},
        )
        self.assertEqual(benign.status_code, 200, benign.text)
        self.assertEqual(benign.json()["transition"]["learning_verdict"], "false_positive")

        duplicate_incident = self.make_lifecycle_incident(user_id="lifecycle-duplicate")
        duplicate = self.client.post(
            f"/api/incidents/{duplicate_incident['id']}/transition",
            json={"action": "dismiss", "expected_version": 1, "reason": "Duplicate of an existing case.", "disposition": "duplicate"},
            headers={"Idempotency-Key": "lifecycle-duplicate-001"},
        )
        self.assertEqual(duplicate.status_code, 200, duplicate.text)
        self.assertIsNone(duplicate.json()["transition"]["learning_verdict"])
        self.assertTrue(duplicate.json()["transition"]["learning_excluded"])

        conn = get_db_connection()
        try:
            benign_feedback = conn.execute(
                "SELECT verdict FROM analyst_feedback WHERE incident_id=?", (false_positive_incident["id"],)
            ).fetchone()
            duplicate_feedback = conn.execute(
                "SELECT COUNT(*) FROM analyst_feedback WHERE incident_id=?", (duplicate_incident["id"],)
            ).fetchone()[0]
        finally:
            conn.close()
        self.assertEqual(benign_feedback["verdict"], "false_positive")
        self.assertEqual(duplicate_feedback, 0)

    def test_failed_lifecycle_audit_rolls_back_incident_and_feedback(self):
        incident = self.make_lifecycle_incident(user_id="lifecycle-audit-failure")
        with patch.object(incident_store, "append_security_event", side_effect=RuntimeError("audit write failed")):
            with self.assertRaisesRegex(RuntimeError, "audit write failed"):
                incident_store.transition_incident_atomic(
                    incident["id"], "resolve",
                    payload={"resolution_note": "Close.", "disposition": "true_positive"},
                    actor="user:sumukh", expected_version=1, idempotency_key="lifecycle-audit-failure",
                )
        self.assertEqual(incident_store.get_incident(incident["id"])["status"], "open")
        self.assertEqual(incident_store.get_incident(incident["id"])["version"], 1)
        conn = get_db_connection()
        try:
            self.assertEqual(conn.execute(
                "SELECT COUNT(*) FROM incident_lifecycle WHERE incident_id=?", (incident["id"],)
            ).fetchone()[0], 0)
            self.assertEqual(conn.execute(
                "SELECT COUNT(*) FROM analyst_feedback WHERE incident_id=?", (incident["id"],)
            ).fetchone()[0], 0)
        finally:
            conn.close()

    def test_simulated_lifecycle_verdict_is_recorded_but_excluded_from_learning(self):
        incident = self.make_lifecycle_incident(
            user_id="demo-stolen_credentials",
            replay_id="replay-simulated-lifecycle",
            evidence=["Synthetic scenario: stolen credentials"],
        )
        response = self.client.post(
            f"/api/incidents/{incident['id']}/transition",
            json={"action": "resolve", "expected_version": 1, "resolution_note": "Replay was reviewed.", "disposition": "true_positive"},
            headers={"Idempotency-Key": "lifecycle-simulated-001"},
        )
        self.assertEqual(response.status_code, 200, response.text)
        self.assertTrue(response.json()["transition"]["learning_excluded"])
        self.assertIsNone(response.json()["transition"]["learning_verdict"])
        conn = get_db_connection()
        try:
            self.assertEqual(conn.execute(
                "SELECT COUNT(*) FROM analyst_feedback WHERE incident_id=?", (incident["id"],)
            ).fetchone()[0], 0)
        finally:
            conn.close()

    def test_incident_lifecycle_reopen_is_admin_only_and_requires_fields(self):
        incident = self.make_lifecycle_incident(user_id="lifecycle-reopen")
        missing = self.client.post(
            f"/api/incidents/{incident['id']}/transition",
            json={"action": "resolve", "expected_version": 1, "disposition": "true_positive"},
            headers={"Idempotency-Key": "lifecycle-missing-001"},
        )
        self.assertEqual(missing.status_code, 422, missing.text)
        resolved = self.client.post(
            f"/api/incidents/{incident['id']}/transition",
            json={"action": "resolve", "expected_version": 1, "resolution_note": "Closed.", "disposition": "benign_activity"},
            headers={"Idempotency-Key": "lifecycle-resolve-002"},
        )
        self.assertEqual(resolved.status_code, 200, resolved.text)
        analyst = create_user("lifecycle-analyst@example.test", "SafeTestPassword123!", "analyst")
        analyst_headers = {"Authorization": f"Bearer {issue_access_token(analyst)}", "Idempotency-Key": "lifecycle-reopen-analyst"}
        viewer = create_user("lifecycle-viewer@example.test", "SafeTestPassword123!", "viewer")
        viewer_response = self.client.post(
            f"/api/incidents/{incident['id']}/transition",
            json={"action": "reopen", "expected_version": 2, "reason": "Viewer cannot reopen."},
            headers={"Authorization": f"Bearer {issue_access_token(viewer)}", "Idempotency-Key": "lifecycle-reopen-viewer"},
        )
        self.assertEqual(viewer_response.status_code, 403, viewer_response.text)
        denied = self.client.post(
            f"/api/incidents/{incident['id']}/transition",
            json={"action": "reopen", "expected_version": 2, "reason": "New evidence."},
            headers=analyst_headers,
        )
        self.assertEqual(denied.status_code, 403, denied.text)
        reopened = self.client.post(
            f"/api/incidents/{incident['id']}/transition",
            json={"action": "reopen", "expected_version": 2, "reason": "New evidence."},
            headers={"Idempotency-Key": "lifecycle-reopen-admin"},
        )
        self.assertEqual(reopened.status_code, 200, reopened.text)
        self.assertEqual(reopened.json()["incident"]["status"], "investigating")
        self.assertEqual(reopened.json()["incident"]["version"], 3)


    def test_refresh_cookie_rotates_and_reuse_revokes_family(self):
        from http.cookies import SimpleCookie
        raw, _family = issue_refresh_token("sumukh")
        first = self.client.post("/api/auth/refresh", cookies={"trustnet_refresh": raw})
        self.assertEqual(first.status_code, 200, first.text)
        self.assertTrue(first.json().get("access_token"))
        cookie = SimpleCookie()
        cookie.load(first.headers.get("set-cookie", ""))
        rotated_cookie = cookie["trustnet_refresh"].value
        self.assertTrue(rotated_cookie)
        self.assertNotEqual(rotated_cookie, raw)
        # Replaying the old token must revoke the whole token family.
        replay = self.client.post("/api/auth/refresh", cookies={"trustnet_refresh": raw})
        self.assertEqual(replay.status_code, 401)
        self.assertEqual(replay.json()["detail"]["code"], "REFRESH_REUSE_DETECTED")
        after_reuse = self.client.post("/api/auth/refresh", cookies={"trustnet_refresh": rotated_cookie})
        self.assertEqual(after_reuse.status_code, 401)

    def test_health_reports_ready_after_model_startup(self):
        # Other test modules set the checkpoint key in the shared process, so control it explicitly here.
        saved = os.environ.pop("TRUSTNET_AUDIT_CHECKPOINT_KEY", None)
        saved_jwt_secret = os.environ.get("TRUSTNET_JWT_SECRET")
        health_secret_marker = "health-secret-marker-not-for-response"
        os.environ["TRUSTNET_JWT_SECRET"] = health_secret_marker
        try:
            body = self.client.get("/api/health").json()
            self.assertEqual(body["status"], "degraded")  # no checkpoint key: a safeguard is missing
            self.assertEqual(body["checks"]["database"], "ok")
            self.assertEqual(body["checks"]["models"], "ready")
            self.assertEqual(body["checks"]["audit_checkpoints"], "unconfigured")
            self.assertNotIn(health_secret_marker, json.dumps(body))
            os.environ["TRUSTNET_AUDIT_CHECKPOINT_KEY"] = "health-test-key-0123456789abcdef-not-a-secret"
            body = self.client.get("/api/health").json()
            self.assertEqual(body["checks"]["audit_checkpoints"], "configured")
            # Still "degraded" only if the model registry reported a fallback note; otherwise healthy.
            expected = "degraded" if body["model"].get("degraded_note") else "healthy"
            self.assertEqual(body["status"], expected, body)
        finally:
            os.environ.pop("TRUSTNET_AUDIT_CHECKPOINT_KEY", None)
            if saved is not None:
                os.environ["TRUSTNET_AUDIT_CHECKPOINT_KEY"] = saved
            if saved_jwt_secret is None:
                os.environ.pop("TRUSTNET_JWT_SECRET", None)
            else:
                os.environ["TRUSTNET_JWT_SECRET"] = saved_jwt_secret

    def test_demo_reset_is_disabled_unless_explicitly_enabled(self):
        previous = os.environ.pop("DEMO_MODE", None)
        try:
            response = self.client.post("/api/demo/reset")
            self.assertEqual(response.status_code, 404)
        finally:
            if previous is not None:
                os.environ["DEMO_MODE"] = previous

    def test_demo_reset_requires_admin_permission(self):
        previous = os.environ.get("DEMO_MODE")
        os.environ["DEMO_MODE"] = "true"
        try:
            viewer = create_user("viewer-reset-test@example.test", "SafeTestPassword123!", "viewer")
            viewer_token = issue_access_token(viewer)
            response = self.client.post("/api/demo/reset", headers={"Authorization": f"Bearer {viewer_token}"})
            self.assertEqual(response.status_code, 403)
        finally:
            if previous is None:
                os.environ.pop("DEMO_MODE", None)
            else:
                os.environ["DEMO_MODE"] = previous

    def test_demo_scenario_replay_is_disabled_without_demo_mode(self):
        previous = os.environ.pop("DEMO_MODE", None)
        try:
            response = self.client.post("/api/demo/scenarios/brute_force/replay")
            self.assertEqual(response.status_code, 404)
        finally:
            if previous is not None:
                os.environ["DEMO_MODE"] = previous

    def test_demo_scenario_replay_requires_admin_permission(self):
        previous = os.environ.get("DEMO_MODE")
        os.environ["DEMO_MODE"] = "true"
        try:
            viewer = create_user("scenario-viewer-test@example.test", "SafeTestPassword123!", "viewer")
            viewer_token = issue_access_token(viewer)
            response = self.client.post(
                "/api/demo/scenarios/brute_force/replay",
                headers={"Authorization": f"Bearer {viewer_token}"},
            )
            self.assertEqual(response.status_code, 403)
        finally:
            if previous is None:
                os.environ.pop("DEMO_MODE", None)
            else:
                os.environ["DEMO_MODE"] = previous

    def test_benign_scenario_records_telemetry_without_opening_incident(self):
        previous = os.environ.get("DEMO_MODE")
        os.environ["DEMO_MODE"] = "true"
        try:
            response = self.client.post("/api/demo/scenarios/benign_baseline/replay")
            self.assertEqual(response.status_code, 200, response.text)
            payload = response.json()
            self.assertTrue(payload["synthetic_only"])
            self.assertEqual(payload["scenario_id"], "benign_baseline")
            self.assertIsNone(payload["incident"])
            self.assertLess(payload["risk"]["score"], payload["risk"]["thresholds"]["restrict"])
        finally:
            if previous is None:
                os.environ.pop("DEMO_MODE", None)
            else:
                os.environ["DEMO_MODE"] = previous

    def test_risk_get_is_read_only_and_recompute_is_explicit(self):
        record_signals(
            "read-only-risk-user",
            behavioral_score=100,
            anomaly_score=100,
            classifier_label="credential_theft",
            classifier_confidence=100,
            device_id=None,
            device_trust_status="unknown",
        )
        read = self.client.get("/api/risk/read-only-risk-user")
        self.assertEqual(read.status_code, 200, read.text)
        self.assertIsNone(read.json()["incident"])
        self.assertFalse(any(
            incident["user_id"] == "read-only-risk-user"
            for incident in self.client.get("/api/incidents").json()["incidents"]
        ))

        recomputed = self.client.post("/api/risk/read-only-risk-user/recompute")
        self.assertEqual(recomputed.status_code, 200, recomputed.text)
        self.assertIsNotNone(recomputed.json()["incident"])

    def test_replay_does_not_block_topology_dashboard_risk_or_incident_reads(self):
        managed_environment = ("DEMO_MODE", "TRUSTNET_ENV", "TRUSTNET_RATE_LIMIT_ENABLED", "TRUSTNET_SMTP_HOST", "TRUSTNET_EXPORT_ENABLED")
        previous = {key: os.environ.get(key) for key in managed_environment}
        os.environ["DEMO_MODE"] = "true"
        os.environ["TRUSTNET_ENV"] = "development"
        os.environ["TRUSTNET_RATE_LIMIT_ENABLED"] = "0"
        os.environ["TRUSTNET_SMTP_HOST"] = ""
        os.environ["TRUSTNET_EXPORT_ENABLED"] = "0"
        started = Event()
        prepare_replay = main._prepare_demo_replay
        fresh_admin_token = issue_access_token(get_user_by_id("sumukh"))

        def mark_started(scenario_id, now):
            started.set()
            return prepare_replay(scenario_id, now)

        paths = (
            "/api/network/topology?include_simulated=false",
            "/api/dashboard/summary?include_simulated=false",
            "/api/risk/sumukh",
            "/api/incidents",
        )

        async def exercise_concurrently():
            transport = httpx.ASGITransport(app=main.app)
            async with httpx.AsyncClient(
                transport=transport,
                base_url="http://testserver",
                headers={"Authorization": f"Bearer {fresh_admin_token}"},
            ) as client:
                replay = asyncio.create_task(
                    client.post("/api/demo/scenarios/stolen_credentials/replay")
                )
                self.assertTrue(await asyncio.to_thread(started.wait, 2))
                measurements = []
                while not replay.done() or not measurements:
                    for path in paths:
                        started_at = time.perf_counter()
                        response = await client.get(path)
                        elapsed = time.perf_counter() - started_at
                        measurements.append((path, response.status_code, elapsed))
                        self.assertEqual(response.status_code, 200, f"{path}: {response.text}")
                        self.assertLess(elapsed, 1.5, f"{path} took {elapsed:.3f}s during replay")
                replay_response = await replay
                self.assertEqual(replay_response.status_code, 200, replay_response.text)
                return measurements

        try:
            with patch.object(main, "_prepare_demo_replay", side_effect=mark_started):
                measurements = asyncio.run(exercise_concurrently())
                self.assertTrue(measurements)
        finally:
            for key, value in previous.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value

    def test_brute_force_replay_creates_incident_linked_to_synthetic_event(self):
        previous = os.environ.get("DEMO_MODE")
        os.environ["DEMO_MODE"] = "true"
        try:
            response = self.client.post("/api/demo/scenarios/brute_force/replay")
            self.assertEqual(response.status_code, 200, response.text)
            payload = response.json()
            self.assertTrue(payload["synthetic_only"])
            self.assertGreaterEqual(payload["risk"]["score"], payload["risk"]["thresholds"]["restrict"])
            self.assertIsNotNone(payload["incident"])
            self.assertIn(payload["synthetic_event"]["id"], payload["incident"]["event_ids"])
        finally:
            if previous is None:
                os.environ.pop("DEMO_MODE", None)
            else:
                os.environ["DEMO_MODE"] = previous

    def test_replays_isolate_evidence_without_deleting_audit_history(self):
        conn = get_db_connection()
        try:
            conn.execute(
                "INSERT INTO login_attempts (attempt_id,user_id,timestamp,success,ip,device_id,reason) VALUES (?,?,?,?,?,?,?)",
                ("unrelated-real-attempt", "sumukh", "2026-01-01T00:00:00+00:00", 0, "127.0.0.1", None, "test"),
            )
            conn.commit()
        finally:
            conn.close()
        with patch.dict(os.environ, {"DEMO_MODE": "true"}):
            first_response = self.client.post("/api/demo/scenarios/stolen_credentials/replay")
            second_response = self.client.post("/api/demo/scenarios/stolen_credentials/replay")
            self.assertEqual(first_response.status_code, 200, first_response.text)
            self.assertEqual(second_response.status_code, 200, second_response.text)
            first, second = first_response.json(), second_response.json()
            self.assertNotEqual(first["incident"]["id"], second["incident"]["id"])
            self.assertNotEqual(first["incident"]["replay_id"], second["incident"]["replay_id"])
            self.assertEqual(first["incident"]["evidence"], second["incident"]["evidence"])
            for replay in (first, second):
                self.assertEqual(replay["investigation"]["attack_type"]["evidence_summary"]["failed_logins"], 3)
                self.assertEqual(replay["investigation"]["attack_type"]["evidence_summary"]["successful_logins"], 1)
            conn = get_db_connection()
            try:
                conn.execute("UPDATE incidents SET updated_at=? WHERE id=?", ("2099-01-01T00:00:00+00:00", first["incident"]["id"]))
                conn.commit()
            finally:
                conn.close()
            reinvestigated = self.client.post(f"/api/incidents/{first['incident']['id']}/investigate")
            self.assertEqual(reinvestigated.status_code, 200, reinvestigated.text)
            self.assertEqual(reinvestigated.json()["view"]["investigation"]["attack_type"]["evidence_summary"]["failed_logins"], 3)
            conn = get_db_connection()
            try:
                for event_id in first["linked_event_ids"] + second["linked_event_ids"]:
                    self.assertIsNotNone(conn.execute("SELECT id FROM security_events WHERE id=?", (event_id,)).fetchone())
                self.assertIsNotNone(conn.execute("SELECT attempt_id FROM login_attempts WHERE attempt_id=?", ("unrelated-real-attempt",)).fetchone())
            finally:
                conn.close()
            self.assertTrue(verify_audit_chain()["valid"])

    def test_incident_approval_does_not_invent_an_unrequested_action(self):
        with patch.dict(os.environ, {"DEMO_MODE": "true"}):
            replay = self.client.post("/api/demo/scenarios/stolen_credentials/replay").json()
            incident = replay["incident"]
            result = self.client.post(f"/api/incidents/{incident['id']}/approve")
            self.assertEqual(result.status_code, 409, result.text)
            self.assertEqual(incident_store.get_incident(incident["id"])["response_action"], "mfa_step_up_required")

    def test_brute_force_replay_approval_executes_and_is_audited(self):
        from agents.response import list_actions
        with patch.dict(os.environ, {"DEMO_MODE": "true"}):
            replay = self.client.post("/api/demo/scenarios/brute_force/replay")
            self.assertEqual(replay.status_code, 200, replay.text)
            incident = replay.json()["incident"]
            device = get_device(incident["device_id"])
            self.assertTrue(device["is_synthetic"])
            self.assertFalse(device["quarantined"])
            action = next(a for a in list_actions(incident["id"]) if a["action"] == "quarantine_device")
            self.assertEqual(action["status"], "pending_approval")
            approved = self.client.post(f"/api/incidents/{incident['id']}/responses/{action['id']}/approve")
            self.assertEqual(approved.status_code, 200, approved.text)
            self.assertEqual(approved.json()["response"]["status"], "executed")
            self.assertTrue(get_device(device["device_id"])["quarantined"])
            conn = get_db_connection()
            try:
                paths = [row[0] for row in conn.execute(
                    "SELECT s.request_path FROM security_events s JOIN audit_entries a ON a.event_id=s.id "
                    "WHERE s.event_category='agent_action' AND s.event_payload LIKE ? ORDER BY a.sequence",
                    (f'%{action["id"]}%',),
                )]
            finally:
                conn.close()
            self.assertEqual(paths, [
                "/agents/response/approval_requested",
                "/agents/response/approval_granted",
                "/agents/response/executed",
            ])
            self.assertTrue(verify_audit_chain()["valid"])

    def test_brute_force_replay_rejection_does_not_quarantine(self):
        from agents.response import list_actions
        with patch.dict(os.environ, {"DEMO_MODE": "true"}):
            replay = self.client.post("/api/demo/scenarios/brute_force/replay")
            self.assertEqual(replay.status_code, 200, replay.text)
            incident = replay.json()["incident"]
            action = next(a for a in list_actions(incident["id"]) if a["action"] == "quarantine_device")
            rejected = self.client.post(
                f"/api/incidents/{incident['id']}/responses/{action['id']}/reject", json={"reason": "demo rejection"},
            )
            self.assertEqual(rejected.status_code, 200, rejected.text)
            self.assertEqual(rejected.json()["response"]["status"], "rejected")
            self.assertFalse(get_device(incident["device_id"])["quarantined"])
            again = self.client.post(f"/api/incidents/{incident['id']}/responses/{action['id']}/approve")
            self.assertEqual(again.status_code, 409)

    def test_brute_force_replay_does_not_take_over_existing_device(self):
        from demo_scenarios import build_replay_plan
        from models.device_registry import register_synthetic_device
        plan = build_replay_plan("brute_force")
        conn = get_db_connection()
        try:
            conn.execute(
                "INSERT INTO devices (device_id,user_id,fingerprint_hash,first_seen,last_seen,trust_status,label) "
                "VALUES (?,?,?,?,?,?,?)",
                (plan["device_id"], "another-user", "existing", "2026-01-01", "2026-01-01", "trusted", "Existing device"),
            )
            conn.commit()
        finally:
            conn.close()
        with self.assertRaises(ValueError):
            register_synthetic_device(plan["user_id"], plan["device_id"])
        device = get_device(plan["device_id"])
        self.assertEqual(device["user_id"], "another-user")
        self.assertEqual(device["trust_status"], "trusted")
        self.assertFalse(device["is_synthetic"])

    def test_replaying_does_not_reset_a_quarantined_demo_device(self):
        from agents.response import list_actions
        with patch.dict(os.environ, {"DEMO_MODE": "true"}):
            first = self.client.post("/api/demo/scenarios/brute_force/replay").json()
            incident = first["incident"]
            action = next(a for a in list_actions(incident["id"]) if a["action"] == "quarantine_device")
            approved = self.client.post(f"/api/incidents/{incident['id']}/responses/{action['id']}/approve")
            self.assertEqual(approved.status_code, 200, approved.text)
            replay = self.client.post("/api/demo/scenarios/brute_force/replay")
            self.assertEqual(replay.status_code, 200, replay.text)
            self.assertTrue(get_device(incident["device_id"])["quarantined"])

    def test_malicious_scenarios_produce_expected_deterministic_attack_types(self):
        previous = os.environ.get("DEMO_MODE")
        os.environ["DEMO_MODE"] = "true"
        expected = {
            "brute_force": "brute_force",
            "stolen_credentials": "stolen_credentials",
            "data_exfiltration": "data_exfiltration",
        }
        try:
            for scenario_id, attack_type in expected.items():
                response = self.client.post(f"/api/demo/scenarios/{scenario_id}/replay")
                self.assertEqual(response.status_code, 200, f"{scenario_id}: {response.text}")
                payload = response.json()
                self.assertIsNotNone(payload["incident"], scenario_id)
                self.assertEqual(payload["investigation"]["attack_type"]["type"], attack_type, scenario_id)
                self.assertTrue(payload["scenario_evidence_event"]["event_payload"]["synthetic"])
                self.assertGreaterEqual(len(payload["linked_event_ids"]), 2)
                if scenario_id == "data_exfiltration":
                    self.assertTrue(payload["synthetic_only"])
                    self.assertEqual(payload["source_id"], "user:demo-data_exfiltration")
                    include_simulated = self.client.get("/api/network/topology?include_simulated=true").json()
                    live_only = self.client.get("/api/network/topology?include_simulated=false").json()
                    exfiltration_path = next(
                        path for path in include_simulated["propagation"]["paths"]
                        if path["source_id"] == "user:demo-data_exfiltration"
                        and path["asset_id"] == "asset:asset-people-api"
                    )
                    self.assertGreater(exfiltration_path["contribution"], 0)
                    overlay = next(
                        item for item in include_simulated["propagation"]["simulated_overlays"]
                        if item["source_id"] == payload["source_id"]
                    )
                    expected_edges = {
                        (hop["from"], hop["to"])
                        for path in overlay["paths"] for hop in path["hops"]
                    }
                    self.assertEqual(
                        {(item["from"], item["to"]) for item in overlay["ordered_edges"]},
                        expected_edges,
                    )
                    self.assertEqual(
                        [item["order"] for item in overlay["ordered_edges"]],
                        list(range(len(overlay["ordered_edges"]))),
                    )
                    live_node_ids = {node["id"] for node in live_only["nodes"]}
                    self.assertNotIn("user:demo-data_exfiltration", live_node_ids)
                    self.assertFalse(any(
                        node_id.startswith("device:DEMO-DEVICE-DATA_EXFILTRATION")
                        for node_id in live_node_ids
                    ))
                if scenario_id == "stolen_credentials":
                    self.assertEqual(payload["incident"]["response_action"], "mfa_step_up_required")
                    conn = get_db_connection()
                    try:
                        mfa_row = conn.execute("SELECT required_until FROM mfa_state WHERE user_id=? AND device_id='account'", ("demo-stolen_credentials",)).fetchone()
                    finally:
                        conn.close()
                    self.assertIsNotNone(mfa_row, "Stolen-credential demo should trigger the MFA response action")
            after_hours = self.client.post("/api/demo/scenarios/after_hours_sensitive_access/replay")
            self.assertEqual(after_hours.status_code, 200, after_hours.text)
            self.assertTrue(31 <= after_hours.json()["risk"]["score"] <= 60)
            self.assertIsNone(after_hours.json()["incident"])
        finally:
            if previous is None:
                os.environ.pop("DEMO_MODE", None)
            else:
                os.environ["DEMO_MODE"] = previous

    def test_demo_reset_preserves_users_and_audit_history(self):
        previous = os.environ.get("DEMO_MODE")
        os.environ["DEMO_MODE"] = "true"
        try:
            before_users = len(list_users())
            before_audit = self.client.get("/api/audit/verify").json()
            response = self.client.post("/api/demo/reset")
            self.assertEqual(response.status_code, 200, response.text)
            payload = response.json()
            self.assertEqual(payload["status"], "reset")
            self.assertIn("users", payload["preserved"])
            self.assertIn("audit_entries", payload["preserved"])
            self.assertEqual(len(list_users()), before_users)
            after_audit = self.client.get("/api/audit/verify").json()
            self.assertTrue(after_audit.get("valid", False), after_audit)
            self.assertGreaterEqual(after_audit.get("checked", 0), before_audit.get("checked", 0))
        finally:
            if previous is None:
                os.environ.pop("DEMO_MODE", None)
            else:
                os.environ["DEMO_MODE"] = previous

    def test_risk_score_increases_for_large_behavior_deviations(self):
        normal = {
            "normal_login_time": 9, "actual_login_time": 9,
            "normal_session_duration": 4, "actual_session_duration": 4,
            "normal_data_volume": 100, "actual_data_volume": 100,
            "normal_api_calls": 40, "actual_api_calls": 40,
            "normal_geo_distance": 0, "actual_geo_distance": 0,
        }
        attack = {**normal, "actual_login_time": 23, "actual_data_volume": 900,
                  "actual_api_calls": 300, "actual_geo_distance": 9000}
        normal_response = self.client.post("/api/risk-score", json={
            "user_id": "user-test", "behavior_metrics": normal, "anomaly_score": 0.05,
        })
        attack_response = self.client.post("/api/risk-score", json={
            "user_id": "user-test", "behavior_metrics": attack, "anomaly_score": 0.9,
        })
        self.assertEqual(normal_response.status_code, 200)
        self.assertEqual(attack_response.status_code, 200)
        self.assertGreater(attack_response.json()["overall_score"], normal_response.json()["overall_score"])
        self.assertLessEqual(attack_response.json()["overall_score"], 100)

    def test_anomaly_endpoint_accepts_training_feature_shape_and_rejects_wrong_shape(self):
        valid_records = [{
            "session_duration": 4.5,
            "data_volume": 150.0,
            "api_calls": 200.0,
            "geo_distance": 50.0,
            "login_hour": 10.0,
        }, {
            "session_duration": 0.2,
            "data_volume": 850.0,
            "api_calls": 450.0,
            "geo_distance": 200.0,
            "login_hour": 23.0,
        }]
        valid_response = self.client.post("/api/anomaly-detection", json={"records": valid_records})
        self.assertEqual(valid_response.status_code, 200)
        self.assertEqual(len(valid_response.json()["results"]), 2)

        wrong_shape = self.client.post("/api/anomaly-detection", json={"records": [{"duration": 3.0}]})
        self.assertEqual(wrong_shape.status_code, 422)

        inconsistent = self.client.post("/api/anomaly-detection", json={"records": [
            valid_records[0], {**valid_records[1], "extra_feature": 1.0},
        ]})
        self.assertEqual(inconsistent.status_code, 422)

    def test_retraining_rejects_data_that_would_break_live_predictions(self):
        response = self.client.post("/api/train-anomaly-detector", json={
            "data": [[1.0, 2.0, 3.0]], "features": ["a", "b", "c"],
        })
        self.assertEqual(response.status_code, 422)

        rows = [[float(i % 8) + j for j in range(5)] for i in range(60)]
        trained = self.client.post("/api/train-anomaly-detector", json={
            "data": rows,
            "features": ["session_duration", "data_volume", "api_calls", "geo_distance", "login_hour"],
        })
        self.assertEqual(trained.status_code, 200, trained.text)
        self.assertEqual(trained.json()["status"], "success")

    def test_network_propagation_response_has_all_nodes(self):
        payload = {
            "nodes": [
                {"id": "a", "label": "Endpoint", "type": "device", "x": 0, "y": 0,
                 "compromised": True, "propagationRisk": 80},
                {"id": "b", "label": "Server", "type": "server", "x": 1, "y": 1,
                 "compromised": False, "propagationRisk": 20},
            ],
            "edges": [{"from": "a", "to": "b", "active": True, "attackPath": True}],
        }
        response = self.client.post("/api/propagation-analysis", json=payload)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.json()["all_nodes"]), 2)
        self.assertGreater(response.json()["total_network_risk"], 0)
        self.assertGreater(response.json()["all_nodes"][0]["propagation_risk"], 0)
        self.assertEqual(
            response.json()["critical_count"],
            sum(node["criticality"] in {"critical", "high"} for node in response.json()["all_nodes"]),
        )

        empty_graph = self.client.post("/api/propagation-analysis", json={"nodes": [], "edges": []})
        self.assertEqual(empty_graph.status_code, 200)
        self.assertEqual(empty_graph.json()["all_nodes"], [])

        invalid_link = self.client.post("/api/propagation-analysis", json={
            "nodes": payload["nodes"],
            "edges": [{"from": "a", "to": "missing", "active": True, "attackPath": True}],
        })
        self.assertEqual(invalid_link.status_code, 422)

    def test_network_topology_uses_registered_devices_and_protected_assets(self):
        device = register_login_device("sumukh", {
            "userAgent": "topology-test", "platform": "test-os", "screenResolution": "1280x720",
            "timezone": "UTC", "canvasHash": "topology-hash", "webglRenderer": "gpu",
            "hardwareConcurrency": 8, "colorDepth": 24, "deviceType": "desktop", "language": "en-US",
        })
        response = self.client.get("/api/network/topology")
        self.assertEqual(response.status_code, 200)
        topology = response.json()
        node_ids = {node["id"] for node in topology["nodes"]}
        self.assertIn("user:sumukh", node_ids)
        self.assertIn(f"device:{device['device_id']}", node_ids)
        self.assertIn("asset:asset-identity-vault", node_ids)
        self.assertTrue(any(
            edge["from"] == f"device:{device['device_id']}" and edge["to"] == "asset:asset-identity-vault"
            for edge in topology["edges"]
        ))
        self.assertEqual(topology["policy_default"], "deny")

    def test_protected_asset_routes_enforce_seeded_role_policy(self):
        viewer = create_user("asset-viewer@trustnet.local", "a-long-viewer-password", "viewer")
        viewer_token = issue_access_token(viewer)
        viewer_headers = {"Authorization": f"Bearer {viewer_token}"}
        allowed = self.client.get("/api/protected-assets/asset-people-api", headers=viewer_headers)
        self.assertEqual(allowed.status_code, 200)
        self.assertEqual(allowed.json()["access"], "allowed")
        denied = self.client.get("/api/protected-assets/asset-identity-vault", headers=viewer_headers)
        self.assertEqual(denied.status_code, 403)
        admin = self.client.get("/api/protected-assets/asset-identity-vault")
        self.assertEqual(admin.status_code, 200)
        missing = self.client.get("/api/protected-assets/not-configured")
        self.assertEqual(missing.status_code, 404)

    def test_login_baseline_rejects_different_device_then_can_be_reset(self):
        fingerprint = {
            "userAgent": "test-agent", "platform": "test-os", "language": "en-US",
            "screenResolution": "1280x720", "timezone": "UTC", "canvasHash": "canvas-a",
            "webglRenderer": "gpu-a", "hardwareConcurrency": 8, "colorDepth": 24,
            "deviceType": "desktop",
        }
        credentials = {"username": "sumukh", "password": "sumukh@123", "fingerprint": fingerprint,
                       "fingerprint_id": "test-fingerprint-a"}
        first = self.client.post("/api/login", json=credentials)
        self.assertEqual(first.status_code, 200)
        self.assertEqual(first.json()["login_status"], "allowed")
        self.assertEqual(first.json()["prediction"]["prediction"], "BENIGN")
        self.assertFalse(first.json()["ml_result"]["isolation_forest_anomaly"])
        topology = self.client.get("/api/network/topology?include_simulated=false").json()
        scored_user = next(node for node in topology["nodes"] if node["id"] == "user:sumukh")
        self.assertIsNotNone(scored_user["sourceRisk"])

        changed = {**fingerprint, "canvasHash": "canvas-b", "webglRenderer": "gpu-b"}
        second = self.client.post("/api/login", json={**credentials, "fingerprint": changed})
        self.assertEqual(second.status_code, 200)
        self.assertEqual(second.json()["login_status"], "denied")

        devices = self.client.get("/api/devices/sumukh").json()["devices"]
        changed_device = next(item for item in devices if item["fingerprint_hash"] != first.json()["device"]["fingerprint_hash"])
        trusted = self.client.post(f"/api/devices/{changed_device['device_id']}/trust")
        self.assertEqual(trusted.status_code, 200)
        trusted_login = self.client.post("/api/login", json={**credentials, "fingerprint": changed})
        self.assertEqual(trusted_login.status_code, 200)
        self.assertEqual(trusted_login.json()["login_status"], "allowed")

        reset = self.client.post("/api/baselines/reset", json={"username": "sumukh"})
        self.assertEqual(reset.status_code, 200)
        self.assertEqual(reset.json()["status"], "reset")
        self.assertEqual(self.client.get("/api/baselines").json()["count"], 0)

    def test_device_registry_requires_manual_trust_and_updates_risk(self):
        fingerprint = {
            "userAgent": "test-agent", "platform": "test-os", "language": "en-US",
            "screenResolution": "1280x720", "timezone": "UTC", "canvasHash": "canvas-registry",
            "webglRenderer": "gpu-registry", "hardwareConcurrency": 8, "colorDepth": 24,
            "deviceType": "desktop",
        }
        login = self.client.post("/api/login", json={
            "username": "sumukh", "password": "sumukh@123", "fingerprint": fingerprint,
        })
        self.assertEqual(login.status_code, 200)
        self.assertEqual(login.json()["device"]["trust_status"], "unknown")
        self.assertEqual(self.client.get("/api/devices/sumukh").json()["count"], 1)

        device_id = login.json()["device"]["device_id"]
        trusted = self.client.post(f"/api/devices/{device_id}/trust")
        self.assertEqual(trusted.status_code, 200)
        self.assertEqual(trusted.json()["device"]["trust_status"], "trusted")
        risk = self.client.get("/api/risk/sumukh")
        self.assertEqual(risk.status_code, 200)
        self.assertEqual(risk.json()["breakdown"]["device_trust"]["status"], "trusted")

    def test_high_risk_auto_creates_incident_and_approval_quarantines_device(self):
        fingerprint = {
            "userAgent": "risk-test", "platform": "test-os", "language": "en-US",
            "screenResolution": "1280x720", "timezone": "UTC", "canvasHash": "risk-device",
            "webglRenderer": "risk-gpu", "hardwareConcurrency": 8, "colorDepth": 24,
            "deviceType": "desktop",
        }
        enrolled = self.client.post("/api/login", json={
            "username": "sumukh", "password": "sumukh@123", "fingerprint": fingerprint,
        }).json()
        device_id = enrolled["device"]["device_id"]
        device_token = enrolled["access_token"]
        record_signals(
            "sumukh", behavioral_score=95, anomaly_score=95,
            classifier_label="credential_theft", classifier_confidence=99,
            device_id=device_id, device_trust_status="unknown",
        )
        risk_response = self.client.post("/api/risk/sumukh/recompute")
        self.assertEqual(risk_response.status_code, 200)
        self.assertGreaterEqual(risk_response.json()["score"], 50)

        incident = self.client.get("/api/incidents").json()["incidents"][0]
        self.assertEqual(incident["status"], "open")
        # Security fix: the incident targets 'sumukh', so sumukh must NOT be able to approve it (403).
        self_approval = self.client.post(f"/api/incidents/{incident['id']}/approve")
        self.assertEqual(self_approval.status_code, 403)
        self.assertFalse(get_device(device_id)["quarantined"])
        # A different, authorized analyst may approve.
        analyst_headers = {"Authorization": f"Bearer {issue_access_token(get_user_by_id('alex_chen'))}"}
        approved = self.client.post(f"/api/incidents/{incident['id']}/approve", headers=analyst_headers)
        self.assertEqual(approved.status_code, 200)
        self.assertEqual(approved.json()["device"]["trust_status"], "flagged")
        self.assertTrue(approved.json()["device"]["quarantined"])
        importlib.reload(device_registry)
        persisted_device = device_registry.get_device(device_id)
        self.assertEqual(persisted_device["trust_status"], "flagged")
        self.assertTrue(persisted_device["quarantined"])
        blocked_session = self.client.get("/api/auth/me", headers={
            "Authorization": f"Bearer {device_token}",
        })
        self.assertEqual(blocked_session.status_code, 403)

        # The incident targets 'sumukh', so sumukh must not be able to dismiss it either (self-decision is blocked).
        self_dismiss = self.client.post(
            f"/api/incidents/{incident['id']}/transition",
            json={"action": "dismiss", "expected_version": approved.json()["incident"]["version"],
                  "reason": "Self-decision test.", "disposition": "false_positive"},
            headers={"Idempotency-Key": "self-dismiss-high-risk"},
        )
        self.assertEqual(self_dismiss.status_code, 403)
        dismissed = self.client.post(
            f"/api/incidents/{incident['id']}/transition",
            json={"action": "dismiss", "expected_version": approved.json()["incident"]["version"],
                  "reason": "Reviewed by another analyst.", "disposition": "false_positive"},
            headers={**analyst_headers, "Idempotency-Key": "reviewer-dismiss-high-risk"},
        )
        self.assertEqual(dismissed.status_code, 200)
        self.assertEqual(dismissed.json()["incident"]["status"], "dismissed")

        summary = self.client.get("/api/dashboard/summary").json()
        self.assertEqual(summary["device_counts"]["flagged"], 1)
        self.assertGreaterEqual(len(summary["recent_incidents"]), 1)

    def test_device_registry_manual_trust_and_risk_breakdown(self):
        device = register_login_device("operator-1", {
            "userAgent": "registry-test", "platform": "test-os", "screenResolution": "1280x720",
            "timezone": "UTC", "canvasHash": "hash-1", "webglRenderer": "gpu-1",
            "hardwareConcurrency": 8, "colorDepth": 24, "deviceType": "desktop", "language": "en-US",
        }, first_login=True)
        record_signals(
            "operator-1", behavioral_score=10, anomaly_score=5, classifier_label="benign",
            classifier_confidence=99, device_id=device["device_id"], device_trust_status="unknown",
        )

        listed = self.client.get("/api/devices/operator-1")
        self.assertEqual(listed.status_code, 200)
        self.assertEqual(listed.json()["devices"][0]["trust_status"], "unknown")

        risk_before = self.client.get("/api/risk/operator-1").json()
        self.assertEqual(risk_before["breakdown"]["network"]["score"], 0.0)
        self.assertEqual(risk_before["breakdown"]["physical"]["score"], None)
        self.assertEqual(risk_before["breakdown"]["device_trust"]["status"], "unknown")

        trusted = self.client.post(f"/api/devices/{device['device_id']}/trust")
        self.assertEqual(trusted.status_code, 200)
        self.assertEqual(trusted.json()["device"]["trust_status"], "trusted")
        risk_after = self.client.get("/api/risk/operator-1").json()
        self.assertLess(risk_after["score"], risk_before["score"])

    def test_device_status_transitions_are_admin_only_audited_and_reversible(self):
        device = register_login_device("status-test", {"userAgent": "Chrome/120", "platform": "Win32"})
        self.assertEqual(device["label"], "Chrome on Windows")
        record_signals("status-test", behavioral_score=10, anomaly_score=5, classifier_label="benign",
                       classifier_confidence=0, device_id=device["device_id"], device_trust_status="unknown")
        path = f"/api/devices/{device['device_id']}/status"
        analyst = issue_access_token(get_user_by_id("alex_chen"))
        self.assertEqual(self.client.put(path, json={"status": "trusted"},
                                         headers={"Authorization": f"Bearer {analyst}"}).status_code, 403)
        trusted = self.client.put(path, json={"status": "trusted"})
        self.assertEqual(trusted.status_code, 200, trusted.text)
        unknown = self.client.put(path, json={"status": "unknown"})
        self.assertEqual(unknown.status_code, 200, unknown.text)
        self.assertGreater(unknown.json()["risk"]["score"], trusted.json()["risk"]["score"])
        self.assertEqual(self.client.put(path, json={"status": "flagged", "reason": "  "}).status_code, 422)
        flagged = self.client.put(path, json={"status": "flagged", "reason": "suspicious device"})
        self.assertEqual(flagged.status_code, 200, flagged.text)
        again = self.client.put(path, json={"status": "trusted"})
        self.assertEqual(again.status_code, 200, again.text)
        conn = get_db_connection()
        try:
            rows = conn.execute("SELECT event_payload FROM security_events WHERE event_category='device_trust_change' "
                                "AND user_id=? ORDER BY rowid", ("status-test",)).fetchall()
            payloads = [json.loads(row["event_payload"]) for row in rows]
        finally:
            conn.close()
        self.assertEqual([(p["old_status"], p["new_status"]) for p in payloads],
                         [("unknown", "trusted"), ("trusted", "unknown"), ("unknown", "flagged"), ("flagged", "trusted")])
        self.assertTrue(all(p["actor"] == "user:sumukh" and p["device_id"] == device["device_id"] for p in payloads))
        self.assertEqual(payloads[2]["reason"], "suspicious device")
        self.assertTrue(verify_audit_chain()["valid"])

    def test_containment_cannot_be_bypassed_and_failed_audit_rolls_back(self):
        device = register_login_device("locked-status-test", {"userAgent": "Chrome/120", "platform": "Win32"})
        with patch.object(device_registry, "append_security_event", side_effect=RuntimeError("audit failure")):
            with self.assertRaisesRegex(RuntimeError, "audit failure"):
                device_registry.change_device_status(device["device_id"], "trusted", "sumukh")
        self.assertEqual(get_device(device["device_id"])["trust_status"], "unknown")
        device_registry.set_device_status(device["device_id"], "flagged", quarantined=True)
        denied = self.client.put(f"/api/devices/{device['device_id']}/status", json={"status": "trusted"})
        self.assertEqual(denied.status_code, 422)
        self.assertTrue(get_device(device["device_id"])["quarantined"])

    def test_activity_updates_last_seen_without_counting_dashboard_polling(self):
        fingerprint = {"userAgent": "Chrome/120", "platform": "Win32", "screenResolution": "1280x720",
                       "timezone": "UTC", "canvasHash": "seen-test", "webglRenderer": "gpu",
                       "hardwareConcurrency": 8, "colorDepth": 24}
        device = register_login_device("sumukh", fingerprint)
        with patch.object(device_registry, "_utc_now", return_value="2099-01-01T00:00:00+00:00"):
            self.assertEqual(register_login_device("sumukh", fingerprint)["last_seen"], "2099-01-01T00:00:00+00:00")
        conn = get_db_connection()
        try:
            conn.execute("UPDATE devices SET last_seen='2000-01-01T00:00:00+00:00' WHERE device_id=?", (device["device_id"],))
            conn.commit()
        finally:
            conn.close()
        token = issue_access_token(get_user_by_id("sumukh"), device_id=device["device_id"])
        headers = {"Authorization": f"Bearer {token}"}
        self.assertEqual(self.client.get("/api/auth/me", headers=headers).status_code, 200)
        self.assertEqual(get_device(device["device_id"])["last_seen"], "2000-01-01T00:00:00+00:00")
        self.assertEqual(self.client.get("/api/users", headers=headers).status_code, 200)
        self.assertGreater(get_device(device["device_id"])["last_seen"], "2000-01-01T00:00:00+00:00")

    def test_summary_excludes_known_mixed_users_and_includes_them_on_request(self):
        user = "mixed-overview-test"
        create_user("mixed-overview-test@example.test", "SafeTestPassword123!", "viewer", user_id=user)
        device = register_login_device(user, {"userAgent": "Chrome/120", "platform": "Win32"})
        record_signals(user, behavioral_score=80, anomaly_score=90, classifier_label="credential_theft",
                       classifier_confidence=90, device_id=device["device_id"], device_trust_status="unknown")
        persist_security_event({"user_id": user, "request_path": "/ingest", "http_method": "POST",
                                "event_category": "ingested_event", "event_payload": {"source": "synthetic"}})
        persist_security_event({"user_id": user, "request_path": "/api/demo/replay/mixed-overview-test",
                                "http_method": "GET", "event_category": "request_activity",
                                "risk_indicators": ["synthetic_demo"], "event_payload": {"synthetic": True}})
        incident_store.maybe_create_risk_incident(risk_engine.compute_risk(user), evidence=["Mixed test"])
        live = self.client.get("/api/dashboard/summary").json()
        combined = self.client.get("/api/dashboard/summary?include_simulated=true").json()
        self.assertEqual(live["overall_risk"]["users_scored"] + 1, combined["overall_risk"]["users_scored"])
        self.assertGreaterEqual(live["excluded_mixed_users"], 1)
        self.assertGreater(combined["overall_risk"]["maximum"], live["overall_risk"]["maximum"])
        self.assertEqual(live["active_incident_count"] + 1, combined["active_incident_count"])
        self.assertEqual(live["device_counts"]["total"] + 1, combined["device_counts"]["total"])
        self.assertGreater(combined["network_anomalies"], live["network_anomalies"])
        self.assertTrue(combined["recent_incidents"][0]["has_simulated_data"])
        live_devices = self.client.get("/api/devices?include_simulated=false").json()["devices"]
        all_devices = self.client.get("/api/devices?include_simulated=true").json()["devices"]
        self.assertNotIn(device["device_id"], [item["device_id"] for item in live_devices])
        self.assertTrue(next(item for item in all_devices if item["device_id"] == device["device_id"])["has_simulated_data"])
        live_topology = self.client.get("/api/network/topology?include_simulated=false").json()
        combined_topology = self.client.get("/api/network/topology?include_simulated=true").json()
        self.assertNotIn(f"user:{user}", {item["id"] for item in live_topology["nodes"]})
        self.assertIn(f"user:{user}", {item["id"] for item in combined_topology["nodes"]})

    def test_topology_exposes_fused_source_risk_and_incident_provenance(self):
        device = register_login_device("sumukh", {"userAgent": "Chrome/120", "platform": "Win32"})
        record_signals("sumukh", behavioral_score=95, anomaly_score=95, classifier_label="credential_theft",
                       classifier_confidence=95, device_id=device["device_id"], device_trust_status="unknown")
        risk = risk_engine.compute_risk("sumukh")
        incident_store.maybe_create_risk_incident(risk, evidence=["test incident"])
        nodes = {item["id"]: item for item in self.client.get("/api/network/topology").json()["nodes"]}
        user = nodes["user:sumukh"]
        linked_device = nodes[f"device:{device['device_id']}"]
        self.assertEqual(user["sourceRisk"], risk["score"])
        self.assertEqual(linked_device["sourceRisk"], risk["score"])
        self.assertTrue(user["incidentLinked"])
        self.assertTrue(linked_device["incidentLinked"])
        self.assertIsNone(nodes["user:alex_chen"]["sourceRisk"])
        self.assertFalse(nodes["user:alex_chen"]["incidentLinked"])

    def test_synthetic_device_owner_is_excluded_from_live_risk(self):
        user_id = "demo-device-only"
        create_user("device-only@example.test", "SafeTestPassword123!", "viewer", user_id=user_id)
        device = device_registry.register_synthetic_device(user_id, "DEMO-DEVICE-only")
        record_signals(user_id, behavioral_score=60, anomaly_score=60, classifier_label="benign",
                       classifier_confidence=0, device_id=device["device_id"], device_trust_status="unknown")
        live = self.client.get("/api/dashboard/summary").json()
        all_data = self.client.get("/api/dashboard/summary?include_simulated=true").json()
        self.assertEqual(live["overall_risk"]["users_scored"], 0)
        self.assertEqual(all_data["overall_risk"]["users_scored"], 1)
        nodes = {item["id"]: item for item in self.client.get("/api/network/topology").json()["nodes"]}
        self.assertTrue(nodes[f"user:{user_id}"]["isSynthetic"])

    def test_incident_lifecycle_endpoints_change_persisted_state(self):
        device = register_login_device("incident-user", {
            "userAgent": "incident-test", "platform": "test-os", "screenResolution": "1280x720",
            "timezone": "UTC", "canvasHash": "hash-2", "webglRenderer": "gpu-2",
            "hardwareConcurrency": 4, "colorDepth": 24, "deviceType": "desktop", "language": "en-US",
        })
        record_signals(
            "incident-user", behavioral_score=100, anomaly_score=100,
            classifier_label="credential_theft", classifier_confidence=100,
            device_id=device["device_id"], device_trust_status="unknown",
        )
        risk = self.client.post("/api/risk/incident-user/recompute").json()
        incident = risk["incident"]
        self.assertIsNotNone(incident)
        self.assertEqual(self.client.get(f"/api/incidents/{incident['id']}").status_code, 200)

        from agents import response
        action = response.new_action(incident, {
            "action": "quarantine_device", "target": device["device_id"], "rationale": "test proposal",
        })
        response.request_approval(action, incident, actor="agent:response")
        approved = self.client.post(f"/api/incidents/{incident['id']}/approve")
        self.assertEqual(approved.status_code, 200)
        self.assertTrue(approved.json()["device"]["quarantined"])
        self.assertEqual(approved.json()["incident"]["status"], "investigating")

        dismissed = self.client.post(
            f"/api/incidents/{incident['id']}/transition",
            json={"action": "dismiss", "expected_version": approved.json()["incident"]["version"],
                  "reason": "Replay test complete.", "disposition": "simulated_or_test"},
            headers={"Idempotency-Key": "lifecycle-endpoint-dismiss"},
        )
        self.assertEqual(dismissed.status_code, 200)
        self.assertEqual(dismissed.json()["incident"]["status"], "dismissed")

        resolve_incident = self.make_lifecycle_incident(user_id="resolve-user")
        resolved = self.client.post(
            f"/api/incidents/{resolve_incident['id']}/transition",
            json={"action": "resolve", "expected_version": 1,
                  "resolution_note": "Incident reviewed.", "disposition": "benign_activity"},
            headers={"Idempotency-Key": "lifecycle-endpoint-resolve"},
        )
        self.assertEqual(resolved.status_code, 200)
        self.assertEqual(resolved.json()["incident"]["status"], "resolved")

        summary = self.client.get("/api/dashboard/summary").json()
        self.assertEqual(summary["device_counts"]["flagged"], 1)
        self.assertEqual(summary["active_incident_count"], 0)

    def test_incident_data_survives_store_reload(self):
        event = persist_security_event({
            "user_id": "durable-incident-user",
            "request_path": "/api/investigation/test",
            "http_method": "GET",
            "event_category": "investigation",
        })
        incident = incident_store.maybe_create_risk_incident({
            "score": 85,
            "level": "critical",
            "user_id": "durable-incident-user",
            "device_id": "durable-device",
            "breakdown": {"behavioral": {"score": 70}},
        }, evidence=["unrecognized device"], event_ids=[event["id"]])
        self.assertIsNotNone(incident)

        importlib.reload(incident_store)
        restored = incident_store.get_incident(incident["id"])
        self.assertEqual(restored["evidence"], ["unrecognized device"])
        self.assertEqual(restored["risk_breakdown"], {"behavioral": {"score": 70}})
        self.assertEqual(restored["event_ids"], [event["id"]])
        self.assertEqual(incident_store.get_incident_events(incident["id"])[0]["id"], event["id"])
        response = self.client.get(f"/api/incidents/{incident['id']}/events")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["events"][0]["id"], event["id"])

    def test_risk_signals_and_baselines_survive_cache_reload(self):
        fingerprint = {
            "userAgent": "persistent-agent", "platform": "test-os", "language": "en-US",
            "screenResolution": "1280x720", "timezone": "UTC", "canvasHash": "persistent-canvas",
            "webglRenderer": "persistent-gpu", "hardwareConcurrency": 8, "colorDepth": 24,
            "deviceType": "desktop",
        }
        geo = {"city": "Demo City", "country": "ZZ", "lat": 12.0, "lon": 34.0}
        original_baseline = login_detector.get_or_create_baseline("durable-risk-user", fingerprint, geo, 11)
        original_risk = risk_engine.record_signals(
            "durable-risk-user", behavioral_score=65, anomaly_score=40,
            classifier_label="credential_theft", classifier_confidence=80,
            device_id=None, device_trust_status="trusted",
        )

        login_detector.user_baselines.clear()
        login_detector._BASELINES_DATABASE_PATH = None
        risk_engine._latest_signals.clear()
        risk_engine._SIGNALS_DATABASE_PATH = None

        restored_baseline = login_detector.get_or_create_baseline(
            "durable-risk-user", {**fingerprint, "canvasHash": "different"}, geo, 23,
        )
        restored_risk = risk_engine.compute_risk("durable-risk-user")
        self.assertEqual(restored_baseline["created_at"], original_baseline["created_at"])
        self.assertEqual(restored_baseline["fingerprint"], fingerprint)
        self.assertEqual(restored_risk["score"], original_risk["score"])

    def test_batch_risk_analysis_returns_each_submitted_user(self):
        response = self.client.post("/api/batch-risk-analysis", json=[
            {"id": "user-a", "actual_data_volume": 100},
            {"id": "user-b", "actual_data_volume": 900},
        ])
        self.assertEqual(response.status_code, 200)
        results = response.json()["user_risk_scores"]
        self.assertEqual([item["user_id"] for item in results], ["user-a", "user-b"])
        self.assertGreater(results[1]["overall_score"], results[0]["overall_score"])

    def test_threat_injection_validates_payload_and_runs_models(self):
        invalid = self.client.post("/api/inject-threat", json={"behavior_metrics": {}})
        self.assertEqual(invalid.status_code, 422)

        metrics = {
            "normal_login_time": 9.2, "actual_login_time": 23.8,
            "normal_session_duration": 4.5, "actual_session_duration": 0.2,
            "normal_data_volume": 120, "actual_data_volume": 850,
            "normal_api_calls": 45, "actual_api_calls": 500,
            "normal_geo_distance": 0, "actual_geo_distance": 9847,
        }
        claimed_attacker_ip = "203.0.113.42"
        valid = self.client.post("/api/inject-threat", headers={"X-Forwarded-For": "198.51.100.77"}, json={
            "phase": "exfiltration", "behavior_metrics": metrics, "anomaly_score": 0.92,
            "attacker_ip": claimed_attacker_ip,
            "anomalies": ["simulated exfiltration"], "compromised_nodes": ["n1", "n4"],
        })
        self.assertEqual(valid.status_code, 200)
        self.assertEqual(valid.json()["status"], "injected")
        live_threat = valid.json()["live_threat"]
        self.assertTrue(live_threat["active"])
        self.assertTrue(live_threat["simulation"])
        # Claimed scenario IP is display metadata; scoring uses the transport peer.
        self.assertEqual(live_threat["attacker_ip"], claimed_attacker_ip)
        self.assertEqual(live_threat["observed_source_ip"], "testclient")
        self.assertNotEqual(live_threat["observed_source_ip"], "198.51.100.77")

    def test_attack_chain_start_status_stop(self):
        started = self.client.post("/api/attack-chain/start")
        self.assertEqual(started.status_code, 200)
        self.assertIn(started.json()["status"], {"started", "already_running"})

        stopped = self.client.post("/api/attack-chain/stop")
        self.assertEqual(stopped.status_code, 200)
        self.assertEqual(stopped.json()["status"], "stopped")
        self.assertFalse(self.client.get("/api/attack-chain/status").json()["running"])

    def test_invalid_login_does_not_create_baseline(self):
        response = self.client.post("/api/login", json={
            "username": "unknown-user", "password": "wrong", "fingerprint": {
                "userAgent": "test-agent", "platform": "test-os", "language": "en-US",
                "screenResolution": "1280x720", "timezone": "UTC", "canvasHash": "canvas-a",
                "webglRenderer": "gpu-a", "hardwareConcurrency": 8, "colorDepth": 24,
                "deviceType": "desktop",
            },
        })
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.json()["login_status"], "denied")
        self.assertEqual(self.client.get("/api/baselines").json()["count"], 0)

    def test_successful_login_is_persisted_as_live_authentication_event(self):
        fingerprint = {
            "userAgent": "test-agent", "platform": "test-os", "language": "en-US",
            "screenResolution": "1280x720", "timezone": "UTC", "canvasHash": "auth-event-canvas",
            "webglRenderer": "auth-event-gpu", "hardwareConcurrency": 8, "colorDepth": 24,
            "deviceType": "desktop",
        }
        response = self.client.post("/api/auth/login", json={
            "username": "sumukh", "password": "sumukh@123", "fingerprint": fingerprint,
        })
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["login_status"], "allowed")

        events = self.client.get("/api/auth/events").json()["events"]
        event = next(item for item in events if item["id"] == response.json()["authentication_event_id"])
        self.assertEqual(event["event_type"], "authentication_attempt")
        self.assertEqual(event["outcome"], "SUCCESS")
        self.assertEqual(event["username"], "sumukh")
        self.assertEqual(event["event_source"], "LIVE")
        self.assertIsNone(event["reason"])
        self.assertEqual(datetime.fromisoformat(event["timestamp"]).utcoffset().total_seconds(), 0)

    def test_failed_login_event_is_persisted_and_does_not_contain_password(self):
        response = self.client.post("/api/auth/login", json={
            "username": "unknown-live-user", "password": "do-not-store-this",
        })
        self.assertEqual(response.status_code, 401)

        events = self.client.get("/api/auth/events").json()["events"]
        event = next(item for item in events if item["id"] == response.json()["authentication_event_id"])
        self.assertEqual(event["outcome"], "FAILURE")
        self.assertEqual(event["username"], "unknown-live-user")
        self.assertEqual(event["reason"], "invalid_credentials")
        self.assertEqual(event["status_code"], 401)
        self.assertEqual(event["event_source"], "LIVE")
        self.assertNotIn("password", event)

    def test_malformed_login_request_is_recorded_without_request_body(self):
        before = {item["id"] for item in self.client.get("/api/auth/events").json()["events"]}
        response = self.client.post("/api/auth/login", json=[])
        self.assertEqual(response.status_code, 422)

        after = self.client.get("/api/auth/events").json()["events"]
        event = next(item for item in after if item["id"] not in before)
        self.assertEqual(event["outcome"], "FAILURE")
        self.assertEqual(event["username"], "invalid_input")
        self.assertEqual(event["reason"], "invalid_request")
        self.assertEqual(event["status_code"], 422)

    def test_authentication_event_view_excludes_demo_and_seeded_records(self):
        demo_event = persist_security_event({
            "id": "TEST-SYNTHETIC-AUTH-EVENT",
            "user_id": "demo-user",
            "ip_address": "192.0.2.25",
            "request_path": "/api/auth/login",
            "http_method": "POST",
            "status_code": 401,
            "event_category": "authentication_attempt",
            "event_payload": {
                "event_type": "authentication_attempt",
                "event_source": "DEMO",
                "outcome": "FAILURE",
                "username": "demo-user",
                "reason": "invalid_credentials",
            },
        })
        self.assertEqual(demo_event["id"], "TEST-SYNTHETIC-AUTH-EVENT")
        response = self.client.get("/api/auth/events")
        self.assertEqual(response.status_code, 200)
        self.assertNotIn("TEST-SYNTHETIC-AUTH-EVENT", {item["id"] for item in response.json()["events"]})

    def test_authentication_event_endpoint_and_ordinary_login_authorization(self):
        anonymous_events = self.client.get("/api/auth/events", headers={"Authorization": ""})
        self.assertEqual(anonymous_events.status_code, 401)

        viewer = create_user("auth-event-viewer@trustnet.local", "a-long-viewer-password", "viewer")
        viewer_headers = {"Authorization": f"Bearer {issue_access_token(viewer)}"}
        self.assertEqual(self.client.get("/api/auth/events", headers=viewer_headers).status_code, 200)

    def test_login_requests_are_recorded_as_live_attempts_without_test_facility(self):
        payload = {
            "username": "ordinary-invalid-user",
            "password": "invalid-test-credential",
        }
        responses = [self.client.post("/api/auth/login", json=payload) for _ in range(3)]
        self.assertTrue(all(response.status_code == 401 for response in responses))
        fourth = self.client.post("/api/auth/login", json=payload)
        self.assertEqual(fourth.status_code, 401)

        events = self.client.get("/api/auth/events").json()["events"]
        test_events = [item for item in events if item["id"] == responses[0].json()["authentication_event_id"]]
        self.assertEqual(len(test_events), 1)
        self.assertEqual(test_events[0]["outcome"], "FAILURE")
        self.assertEqual(test_events[0]["event_source"], "LIVE")
        self.assertEqual(test_events[0]["username"], "ordinary-invalid-user")
        self.assertNotEqual(len({response.json()["authentication_event_id"] for response in responses}), 1)

    def test_demo_account_setup_restriction_release_and_authentication_events(self):
        from models.account_restrictions import list_restrictions, release_restriction
        from models.security_auth import update_user_account

        existing = get_user_by_id("trustnet-demo")
        if existing is not None:
            for restriction in list_restrictions("trustnet-demo"):
                if restriction["status"] == "active":
                    release_restriction(restriction["id"], "test:cleanup")
            update_user_account("trustnet-demo", password="DedicatedDemoPass123!")
        else:
            initialized = self.client.post(
                "/api/demo/account/setup",
                json={"password": "DedicatedDemoPass123!"},
            )
            self.assertEqual(initialized.status_code, 201, initialized.text)
            self.assertEqual(initialized.json()["account"]["id"], "trustnet-demo")

        fingerprint = {
            "userAgent": "TrustNet test browser", "platform": "test-platform",
            "screenResolution": "1280x800", "timezone": "UTC", "canvasHash": "test-canvas",
            "webglRenderer": "test-renderer", "hardwareConcurrency": 4,
            "colorDepth": 24, "deviceType": "desktop", "language": "en-US",
        }
        success = self.client.post("/api/auth/login", json={
            "username": "trustnet-demo", "password": "DedicatedDemoPass123!",
            "fingerprint": fingerprint, "fingerprint_id": "demo-test-device",
        })
        self.assertEqual(success.status_code, 200, success.text)
        success_event = next(
            event for event in self.client.get("/api/auth/events").json()["events"]
            if event["id"] == success.json()["authentication_event_id"]
        )
        self.assertEqual(success_event["outcome"], "SUCCESS")
        self.assertEqual(success_event["timestamp"], success.json()["authentication_event_timestamp"])

        viewer = create_user("demo-control-viewer@trustnet.local", "ViewerControlPass123!", "viewer")
        viewer_headers = {"Authorization": f"Bearer {issue_access_token(viewer)}"}
        self.assertEqual(self.client.get("/api/demo/account", headers=viewer_headers).status_code, 403)
        self.assertEqual(self.client.post("/api/demo/account/restrict", headers=viewer_headers).status_code, 403)
        self.assertEqual(self.client.post("/api/demo/account/release", headers=viewer_headers).status_code, 403)

        restricted = self.client.post("/api/demo/account/restrict")
        self.assertEqual(restricted.status_code, 200, restricted.text)
        restriction = restricted.json()["restriction"]
        self.assertEqual(restriction["user_id"], "trustnet-demo")
        self.assertEqual(restriction["status"], "active")
        self.assertEqual(self.client.get("/api/demo/account").json()["restriction"]["id"], restriction["id"])

        denied = self.client.post("/api/auth/login", json={
            "username": "trustnet-demo", "password": "DedicatedDemoPass123!",
            "fingerprint": fingerprint, "fingerprint_id": "demo-test-device",
        })
        self.assertEqual(denied.status_code, 401)
        self.assertEqual(denied.json()["login_attempt_reason"], "account_restricted")
        self.assertEqual(denied.json()["message"], "Account is restricted by an administrator.")
        denied_event = next(
            event for event in self.client.get("/api/auth/events").json()["events"]
            if event["id"] == denied.json()["authentication_event_id"]
        )
        self.assertEqual(denied_event["outcome"], "FAILURE")
        self.assertEqual(denied_event["reason"], "account_restricted")
        self.assertEqual(denied_event["timestamp"], denied.json()["authentication_event_timestamp"])

        analyst = create_user("demo-control-analyst@trustnet.local", "AnalystControlPass123!", "analyst")
        analyst_headers = {"Authorization": f"Bearer {issue_access_token(analyst)}"}
        self.assertEqual(
            self.client.post(
                f"/api/account-restrictions/{restriction['id']}/release",
                headers=analyst_headers,
            ).status_code,
            403,
        )

        released = self.client.post("/api/demo/account/release")
        self.assertEqual(released.status_code, 200, released.text)
        self.assertEqual(released.json()["restriction"]["status"], "released")
        status = self.client.get("/api/demo/account").json()
        self.assertIsNone(status["restriction"])
        self.assertEqual(status["restriction_history"][0]["released_by"], "user:sumukh")
        self.assertEqual(status["restriction_history"][0]["status"], "released")

        after_release = self.client.post("/api/auth/login", json={
            "username": "trustnet-demo", "password": "DedicatedDemoPass123!",
            "fingerprint": fingerprint, "fingerprint_id": "demo-test-device",
        })
        self.assertEqual(after_release.status_code, 200, after_release.text)

    def test_authentication_event_is_delivered_over_admin_websocket(self):
        ticket = security_auth.create_websocket_ticket("sumukh")
        with self.client.websocket_connect(f"/ws/admin?ticket={ticket}") as websocket:
            response = self.client.post("/api/auth/login", json={
                "username": "websocket-event-probe", "password": "wrong",
            })
            self.assertEqual(response.status_code, 401)
            message = websocket.receive_json()
            self.assertEqual(message["type"], "authentication_event")
            self.assertEqual(message["event"]["id"], response.json()["authentication_event_id"])
            self.assertEqual(message["event"]["outcome"], "FAILURE")

    def test_forwarded_ip_is_used_only_when_transport_peer_is_trusted_proxy(self):
        from starlette.requests import Request

        request = Request({
            "type": "http",
            "headers": [(b"x-forwarded-for", b"198.51.100.42, 10.0.0.2")],
            "client": ("10.0.0.3", 8000),
        })
        with patch.dict(os.environ, {"TRUSTNET_TRUSTED_PROXIES": ""}):
            self.assertEqual(main._client_ip(request), "10.0.0.3")
        with patch.dict(os.environ, {"TRUSTNET_TRUSTED_PROXIES": "10.0.0.0/24"}):
            self.assertEqual(main._client_ip(request), "198.51.100.42")

    def test_invalid_password_is_not_attributed_to_registered_device(self):
        fingerprint = {
            "userAgent": "owner-agent", "platform": "test-os", "language": "en-US",
            "screenResolution": "1280x720", "timezone": "UTC", "canvasHash": "owner-canvas",
            "webglRenderer": "owner-gpu", "hardwareConcurrency": 8, "colorDepth": 24,
            "deviceType": "desktop",
        }
        enrolled = self.client.post("/api/login", json={
            "username": "sumukh", "password": "sumukh@123", "fingerprint": fingerprint,
        })
        self.assertEqual(enrolled.status_code, 200)
        device_id = enrolled.json()["device"]["device_id"]

        failed = self.client.post("/api/login", json={
            "username": "sumukh", "password": "wrong", "fingerprint": fingerprint,
        })
        self.assertEqual(failed.status_code, 401)
        self.assertEqual(self.client.get("/api/risk/sumukh").json()["device_id"], None)
        device = self.client.get("/api/devices/sumukh").json()["devices"][0]
        self.assertEqual(device["device_id"], device_id)
        self.assertFalse(device["quarantined"])
        self.assertEqual(device["trust_status"], "unknown")

    def test_rbac_blocks_anonymous_and_limits_viewer_permissions(self):
        anonymous = self.client.get("/api/dashboard/summary", headers={"Authorization": ""})
        self.assertEqual(anonymous.status_code, 401)

        viewer = create_user("viewer-test@trustnet.local", "a-long-viewer-password", "viewer")
        viewer_token = issue_access_token(viewer)
        headers = {"Authorization": f"Bearer {viewer_token}"}
        summary_response = self.client.get("/api/dashboard/summary", headers=headers)
        self.assertEqual(summary_response.status_code, 200)
        summary = summary_response.json()
        for field in ("systemRisk", "avgUserRisk", "openIncidents", "anomalies", "trustedDevices", "devicesToReview", "networkAnomalies", "mlStatus", "dataSource"):
            self.assertIn(field, summary)
        self.assertEqual(summary["dataSource"], "runtime")
        self.assertGreaterEqual(summary["systemRisk"], 0)
        self.assertLessEqual(summary["systemRisk"], 100)
        self.assertEqual(self.client.post("/api/baselines/reset", json={}, headers=headers).status_code, 403)
        self.assertEqual(self.client.post("/api/auth/register", json={
            "email": "blocked-create@trustnet.local", "password": "another-long-password", "role": "analyst",
        }, headers=headers).status_code, 403)

    def test_admin_registers_hashed_account_and_logout_revokes_jwt(self):
        registered = self.client.post("/api/auth/register", json={
            "email": "new-analyst@trustnet.local", "password": "correct-horse-battery", "role": "analyst",
        })
        self.assertEqual(registered.status_code, 200, registered.text)
        self.assertEqual(registered.json()["user"]["role"], "analyst")
        self.assertNotIn("password_hash", registered.json()["user"])

        login = self.client.post("/api/auth/login", json={
            "email": "new-analyst@trustnet.local", "password": "correct-horse-battery", "fingerprint": {
                "userAgent": "registered-agent", "platform": "test-os", "language": "en-US",
                "screenResolution": "1280x720", "timezone": "UTC", "canvasHash": "registered-canvas",
                "webglRenderer": "registered-gpu", "hardwareConcurrency": 8, "colorDepth": 24,
                "deviceType": "desktop",
            },
        })
        self.assertEqual(login.status_code, 200, login.text)
        self.assertEqual(login.json()["login_status"], "allowed")
        analyst_headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
        current = self.client.get("/api/auth/me", headers=analyst_headers).json()
        self.assertEqual(current["user"]["role"], "analyst")
        self.assertNotIn("manage_users", current["permissions"])
        history = self.client.get(f"/api/users/{registered.json()['user']['id']}/login-history")
        self.assertEqual(history.status_code, 200)
        self.assertTrue(any(item["success"] for item in history.json()["attempts"]))

        malformed_fingerprint = self.client.post("/api/auth/login", json={
            "username": "sumukh", "password": "sumukh@123", "fingerprint": {},
        })
        self.assertEqual(malformed_fingerprint.status_code, 422)
        admin_history = self.client.get("/api/users/sumukh/login-history")
        self.assertTrue(any(item["reason"] == "invalid_fingerprint" for item in admin_history.json()["attempts"]))

        headers = {"Authorization": f"Bearer {self.admin_token}"}
        logged_out = self.client.post("/api/auth/logout", headers=headers)
        self.assertEqual(logged_out.status_code, 200)
        self.assertEqual(self.client.get("/api/dashboard/summary", headers=headers).status_code, 401)
        self.admin_token = issue_access_token(get_user_by_id("sumukh"))
        self.client.headers.update({"Authorization": f"Bearer {self.admin_token}"})

    def test_auth_state_survives_cache_reload(self):
        email = "persistent-user@trustnet.local"
        password = "a-very-long-persistent-password"
        user = security_auth.create_user(email, password, "viewer", user_id="persistent-user")
        for _ in range(5):
            failed_user, reason, _ = security_auth.authenticate(email, "wrong-password", ip="192.0.2.80")
            self.assertIsNone(failed_user)
            self.assertEqual(reason, "invalid_credentials")
        token = security_auth.issue_access_token(user)
        security_auth.revoke_access_token(security_auth.decode_access_token(token))

        security_auth._AUTH_DATABASE_PATH = None
        security_auth._ensure_auth_state_loaded()
        restored = security_auth.find_user(email)
        self.assertEqual(restored["id"], "persistent-user")
        self.assertEqual(len(security_auth.login_history("persistent-user")), 5)
        with self.assertRaises(jwt.InvalidTokenError):
            security_auth.decode_access_token(token)
        locked_user, reason, _ = security_auth.authenticate(email, password, ip="192.0.2.80")
        self.assertIsNone(locked_user)
        self.assertEqual(reason, "account_locked")

    def test_login_attempt_history_and_temporary_lockout(self):
        for _ in range(5):
            attempt = self.client.post("/api/auth/login", json={
                "username": "lockout-probe", "password": "wrong", "fingerprint": {
                    "userAgent": "test-agent", "platform": "test-os", "language": "en-US",
                    "screenResolution": "1280x720", "timezone": "UTC", "canvasHash": "canvas-a",
                    "webglRenderer": "gpu-a", "hardwareConcurrency": 8, "colorDepth": 24,
                    "deviceType": "desktop",
                },
            })
            self.assertEqual(attempt.status_code, 401)
        locked = self.client.post("/api/auth/login", json={
            "username": "lockout-probe", "password": "wrong", "fingerprint": {
                "userAgent": "test-agent", "platform": "test-os", "language": "en-US",
                "screenResolution": "1280x720", "timezone": "UTC", "canvasHash": "canvas-a",
                "webglRenderer": "gpu-a", "hardwareConcurrency": 8, "colorDepth": 24,
                "deviceType": "desktop",
            },
        })
        self.assertEqual(locked.status_code, 401)
        self.assertEqual(locked.json()["login_attempt_reason"], "account_locked")
        history = self.client.get("/api/users/lockout-probe/login-history")
        self.assertEqual(history.status_code, 200)
        self.assertGreaterEqual(len(history.json()["attempts"]), 6)
        self.assertTrue(all(item["success"] is False for item in history.json()["attempts"]))

    def test_unknown_username_failures_do_not_lock_real_account(self):
        for _ in range(5):
            self.client.post("/api/auth/login", json={
                "username": "sumukh-typo", "password": "wrong", "fingerprint": {},
            })
        correct_password_wrong_fingerprint = self.client.post("/api/auth/login", json={
            "username": "sumukh", "password": "sumukh@123", "fingerprint": {},
        })
        self.assertEqual(correct_password_wrong_fingerprint.status_code, 422)
        self.assertTrue(any(
            item["reason"] == "invalid_fingerprint"
            for item in self.client.get("/api/users/sumukh/login-history").json()["attempts"]
        ))

    def test_network_events_are_logged_and_anomaly_flags_feed_risk(self):
        # Health is routine dashboard polling and must not inflate user request counts.
        before_ids = {item["id"] for item in list_network_events(limit=1000)}
        self.client.get("/api/health")
        after_events = list_network_events(limit=1000)
        new_health_events = [item for item in after_events
                             if item["endpoint"] == "/api/health" and item["id"] not in before_ids]
        self.assertEqual(new_health_events, [], "Dashboard health polling should be excluded from request telemetry")

        first, flags = record_request(
            ip="203.0.113.10", user_id="network-user", endpoint="/api/auth/login",
            method="POST", status_code=200, response_time_ms=12.5,
        )
        self.assertEqual(flags, [])
        self.assertEqual(first["status_code"], 200)
        for _ in range(9):
            _, flags = record_request(
                ip="203.0.113.10", user_id="network-user", endpoint="/api/auth/login",
                method="POST", status_code=200, response_time_ms=10,
            )
        self.assertIn("repeated_requests", flags[-1]["anomaly_types"])
        self.assertGreater(network_score_for_user("network-user"), 0)

        response = self.client.get("/api/network/events?ip=203.0.113.10&limit=20")
        self.assertEqual(response.status_code, 200)
        self.assertGreaterEqual(response.json()["count"], 10)
        anomalies = self.client.get("/api/network/anomalies?user_id=network-user")
        self.assertEqual(anomalies.status_code, 200)
        self.assertTrue(any("repeated_requests" in item["anomaly_types"] for item in anomalies.json()["anomalies"]))

    def test_network_volume_uses_all_requests_and_does_not_count_its_own_polling(self):
        with patch("models.network_monitor._now", return_value=datetime.now().astimezone()):
            for _ in range(10):
                record_request(
                    ip="192.0.2.77", user_id="volume-user", endpoint="/api/auth/login",
                    method="POST", status_code=200, response_time_ms=8,
                )
            before = network_monitor.request_volume()["requests_last_minute"]
            response = self.client.get("/api/network/volume?ip=192.0.2.77&user_id=volume-user")
            self.assertEqual(response.status_code, 200, response.text)
            body = response.json()
            self.assertEqual(body["requests_last_minute"], 10)
            self.assertEqual(sum(bucket["count"] for bucket in body["buckets"]), 10)
            self.assertEqual(len(body["buckets"]), 12)
            self.assertTrue(body["buckets"][-1]["partial"])
            self.client.get("/api/network/volume")
            self.assertEqual(network_monitor.request_volume()["requests_last_minute"], before)
            self.assertEqual(self.client.get("/api/network/volume", headers={"Authorization": ""}).status_code, 401)

    def test_network_volume_rejects_invalid_windows(self):
        for query in (
            "bucket_minutes=0", "bucket_minutes=61", "window_minutes=0",
            "window_minutes=1441", "window_minutes=4&bucket_minutes=5", "bucket_minutes=no",
        ):
            with self.subTest(query=query):
                self.assertEqual(self.client.get(f"/api/network/volume?{query}").status_code, 422)

    def test_network_activity_and_recent_detector_window_survive_cache_reload(self):
        for _ in range(10):
            event, _ = record_request(
                ip="192.0.2.99", user_id="durable-network-user", endpoint="/api/auth/login",
                method="POST", status_code=200, response_time_ms=8,
            )
        self.assertIn("repeated_requests", event["anomaly_types"])
        original_score = network_score_for_user("durable-network-user")

        network_monitor._EVENTS.clear()
        network_monitor._ACTIVITY_DATABASE_PATH = None
        restored = list_network_events(user_id="durable-network-user", limit=20)
        restored_score = network_score_for_user("durable-network-user")
        self.assertTrue(any("repeated_requests" in item["anomaly_types"] for item in restored))
        self.assertEqual(restored_score, original_score)

    def test_credential_stuffing_pattern_raises_network_score_for_affected_users(self):
        record_signals(
            "target-0", behavioral_score=10, anomaly_score=0,
            classifier_label="benign", classifier_confidence=0,
            device_id=None, device_trust_status="trusted",
        )
        event = None
        for index in range(5):
            event = record_auth_failure("198.51.100.7", f"target-{index}")
        self.assertIsNotNone(event)
        self.assertEqual(event["anomaly_types"], ["credential_stuffing_pattern"])
        self.assertGreater(network_score_for_user("target-0"), 0)
        affected = self.client.get("/api/network/anomalies?user_id=target-0")
        self.assertTrue(any("credential_stuffing_pattern" in item["anomaly_types"] for item in affected.json()["anomalies"]))

    def test_security_event_validation_and_persistence(self):
        event = {
            "user_id": "event-user",
            "ip_address": "203.0.113.42",
            "device_fingerprint_hash": "abc123",
            "request_path": "/api/login",
            "http_method": "POST",
            "status_code": 200,
            "session_id": "sess-100",
            "event_category": "authentication",
            "risk_indicators": ["geo_mismatch", "new_device"],
        }
        original_db_path = database._DB_PATH
        with tempfile.TemporaryDirectory() as temp_dir:
            database._DB_PATH = str(Path(temp_dir) / "audit-test.db")
            try:
                database.initialize_database()
                valid = validate_security_event(event)
                self.assertTrue(valid["valid"])
                saved = persist_security_event(valid["event"])
                self.assertIsNotNone(saved)
                self.assertEqual(saved["user_id"], "event-user")
                self.assertEqual(saved["event_category"], "authentication")
                self.assertTrue(verify_audit_chain()["valid"])

                connection = get_db_connection()
                try:
                    original_event_payload = connection.execute(
                        "SELECT event_payload FROM security_events WHERE id = ?", (saved["id"],)
                    ).fetchone()["event_payload"]
                    connection.execute(
                        "UPDATE security_events SET event_payload = '{\"tampered\":true}' WHERE id = ?",
                        (saved["id"],),
                    )
                    connection.commit()
                finally:
                    connection.close()
                self.assertFalse(verify_audit_chain()["valid"])

                connection = get_db_connection()
                try:
                    connection.execute(
                        "UPDATE security_events SET event_payload = ? WHERE id = ?",
                        (original_event_payload, saved["id"]),
                    )
                    connection.execute("DROP TRIGGER audit_entries_no_update")
                    connection.execute(
                        "UPDATE audit_entries SET payload_json = '{}' WHERE event_id = ?", (saved["id"],)
                    )
                    connection.execute(
                        """CREATE TRIGGER audit_entries_no_update BEFORE UPDATE ON audit_entries
                           BEGIN SELECT RAISE(ABORT, 'audit entries are append-only'); END"""
                    )
                    connection.commit()
                finally:
                    connection.close()
                self.assertFalse(verify_audit_chain()["valid"])
            finally:
                database._DB_PATH = original_db_path

        verified = self.client.get("/api/audit/verify")
        self.assertEqual(verified.status_code, 200)
        self.assertTrue(verified.json()["valid"])

        with self.assertRaises(ValueError):
            validate_security_event({"request_path": "", "http_method": "PATCH"})

    def test_centralized_risk_formula_and_csf_score_route(self):
        score = calculate_centralized_risk({
            "csf": 0.9,
            "network": 0.7,
            "deviceUntrusted": 0.8,
            "geoFlag": 0.2,
        })
        self.assertGreaterEqual(score, 0)
        self.assertLessEqual(score, 100)
        self.assertTrue(score > 70)

        response = self.client.post("/api/csf/score", json={
            "user_id": "csf-user",
            "features": {"csf": 0.9, "network": 0.7, "deviceUntrusted": 0.8, "geoFlag": 0.2},
        })
        self.assertEqual(response.status_code, 200)
        self.assertIn("risk_score", response.json())
        self.assertIn("tier", response.json())

    def test_restrict_threshold_creates_incident_at_boundary(self):
        self.assertEqual(risk_tier_for_score(60.99), "MFA")
        self.assertEqual(risk_tier_for_score(61.0), "Restrict")
        risk = {
            "level": "high", "user_id": "threshold-user", "device_id": None,
            "breakdown": {}, "thresholds": {"restrict": 61.0},
        }
        self.assertIsNone(incident_store.maybe_create_risk_incident({**risk, "score": 60.99}))
        incident = incident_store.maybe_create_risk_incident({**risk, "score": 61.0})
        self.assertIsNotNone(incident)
        self.assertEqual(incident["risk_score"], 61.0)

    def test_admin_can_persist_restrict_threshold_and_viewer_cannot_change_it(self):
        updated = self.client.put("/api/policies/restrict-threshold", json={"restrict_threshold": 65})
        self.assertEqual(updated.status_code, 200)
        self.assertEqual(updated.json()["restrict_threshold"], 65.0)
        self.assertEqual(risk_tier_for_score(64.99), "MFA")
        self.assertEqual(risk_tier_for_score(65), "Restrict")

        risk_engine._POLICY_DATABASE_PATH = None
        self.assertEqual(get_restrict_threshold(), 65.0)

        viewer = create_user("policy-viewer@trustnet.local", "a-long-viewer-password", "viewer")
        viewer_headers = {"Authorization": f"Bearer {issue_access_token(viewer)}"}
        denied = self.client.put(
            "/api/policies/restrict-threshold", json={"restrict_threshold": 55}, headers=viewer_headers,
        )
        self.assertEqual(denied.status_code, 403)
        invalid = self.client.put("/api/policies/restrict-threshold", json={"restrict_threshold": 90})
        self.assertEqual(invalid.status_code, 422)
        self.assertEqual(self.client.put(
            "/api/policies/restrict-threshold", json={"restrict_threshold": 61},
        ).status_code, 200)

    def test_mfa_step_up_blocks_then_allows_after_one_time_code(self):
        from models.mfa import clear_mfa_state
        from models.security_auth import create_user, issue_access_token, get_user_by_id
        target = get_user_by_id("mfa-test-viewer")
        if target is None:
            create_user("mfa-test-viewer@trustnet.local", "StrongDemoPassw0rd!", "viewer", user_id="mfa-test-viewer")
            target = get_user_by_id("mfa-test-viewer")
        token = issue_access_token(target)
        headers = {"Authorization": f"Bearer {token}"}
        clear_mfa_state("mfa-test-viewer")
        admin_token = issue_access_token(get_user_by_id("sumukh"))
        required = self.client.post("/api/users/mfa-test-viewer/mfa/require", headers={"Authorization": f"Bearer {admin_token}"})
        self.assertEqual(required.status_code, 200, required.text)
        blocked = self.client.get("/api/dashboard/summary", headers=headers)
        self.assertEqual(blocked.status_code, 403)
        self.assertEqual(blocked.json()["detail"]["code"], "MFA_REQUIRED")
        previous_demo = os.environ.get("DEMO_MODE")
        os.environ["DEMO_MODE"] = "1"
        try:
            challenge = self.client.post("/api/mfa/challenge", headers=headers)
            self.assertEqual(challenge.status_code, 200, challenge.text)
            code = challenge.json().get("demo_code")
            self.assertRegex(code or "", r"^\d{6}$")
            verified = self.client.post("/api/mfa/verify", headers=headers, json={"code": code})
            self.assertEqual(verified.status_code, 200, verified.text)
            allowed = self.client.get("/api/dashboard/summary", headers=headers)
            self.assertEqual(allowed.status_code, 200, allowed.text)
            replay = self.client.post("/api/mfa/verify", headers=headers, json={"code": code})
            self.assertEqual(replay.status_code, 403)
        finally:
            if previous_demo is None:
                os.environ.pop("DEMO_MODE", None)
            else:
                os.environ["DEMO_MODE"] = previous_demo
            clear_mfa_state("mfa-test-viewer")

    def test_read_only_restriction_allows_dashboard_but_denies_sensitive_reads_and_writes(self):
        from models.account_restrictions import create_restriction, reset_restrictions
        from models.security_auth import create_user, get_user_by_id, issue_access_token
        target = get_user_by_id("readonly-test-viewer")
        if target is None:
            create_user("readonly-test-viewer@trustnet.local", "StrongDemoPassw0rd!", "viewer", user_id="readonly-test-viewer")
            target = get_user_by_id("readonly-test-viewer")
        reset_restrictions()
        create_restriction(target, minutes=5, incident_id=None, action_id=None, actor="test", reason="test read-only", mode="read_only")
        headers = {"Authorization": f"Bearer {issue_access_token(target)}"}
        self.assertEqual(self.client.get("/api/dashboard/summary", headers=headers).status_code, 200)
        self.assertEqual(self.client.get("/api/protected-assets/admin-db", headers=headers).status_code, 403)
        self.assertEqual(self.client.post("/api/notifications/read-all", headers=headers).status_code, 403)
        reset_restrictions()

    def test_protected_demo_asset_access_is_audited_and_returns_metadata_only(self):
        from models.security_auth import create_user, get_user_by_id, issue_access_token
        from models.database import get_db_connection
        admin_token = issue_access_token(get_user_by_id("sumukh"))
        allowed = self.client.get("/api/protected-assets/admin-db", headers={"Authorization": f"Bearer {admin_token}"})
        self.assertEqual(allowed.status_code, 200, allowed.text)
        self.assertTrue(allowed.json()["synthetic_metadata_only"])
        self.assertNotIn("rows", allowed.json())
        viewer = get_user_by_id("asset-test-viewer")
        if viewer is None:
            create_user("asset-test-viewer@trustnet.local", "StrongDemoPassw0rd!", "viewer", user_id="asset-test-viewer")
            viewer = get_user_by_id("asset-test-viewer")
        from models.device_registry import register_login_device
        fingerprint = {"userAgent": "TrustNet Rogue Test", "platform": "Test OS", "language": "en-US", "screenResolution": "1280x720", "timezone": "UTC", "canvasHash": "asset-rogue-device", "webglRenderer": "test", "hardwareConcurrency": 4, "colorDepth": 24, "deviceType": "desktop"}
        device = register_login_device(viewer["id"], fingerprint)
        denied = self.client.get("/api/protected-assets/admin-db", headers={"Authorization": f"Bearer {issue_access_token(viewer, device_id=device['device_id'])}"})
        self.assertEqual(denied.status_code, 403)
        conn = get_db_connection()
        try:
            count = conn.execute("SELECT COUNT(*) FROM security_events WHERE event_category='protected_asset_access' AND request_path='/api/protected-assets/admin-db'").fetchone()[0]
            linked_incidents = conn.execute("SELECT COUNT(*) FROM incidents WHERE user_id='asset-test-viewer' AND status IN ('open','investigating')").fetchone()[0]
        finally:
            conn.close()
        self.assertGreaterEqual(count, 2)
        self.assertGreaterEqual(linked_incidents, 1, "Denied sensitive access should raise a risk incident")
        from models.network_topology import build_network_topology
        topology = build_network_topology()
        self.assertTrue(any(edge["from"] == f"device:{device['device_id']}" and edge["to"] == "asset:admin-db" and edge.get("attackPath") for edge in topology["edges"]))

    def test_revoked_device_persists_and_blocks_the_next_authenticated_request(self):
        from models.security_auth import create_user, get_user_by_id, issue_access_token
        from models.device_registry import register_login_device, get_device
        user = get_user_by_id("device-revoke-viewer")
        if user is None:
            create_user("device-revoke-viewer@trustnet.local", "StrongDemoPassw0rd!", "viewer", user_id="device-revoke-viewer")
            user = get_user_by_id("device-revoke-viewer")
        fingerprint = {"userAgent": "TrustNet Test", "platform": "Test OS", "language": "en-US", "screenResolution": "1280x720", "timezone": "UTC", "canvasHash": "revoke-device", "webglRenderer": "test", "hardwareConcurrency": 8, "colorDepth": 24, "deviceType": "desktop"}
        device = register_login_device(user["id"], fingerprint)
        token = issue_access_token(user, device_id=device["device_id"])
        headers = {"Authorization": f"Bearer {token}"}
        self.assertEqual(self.client.get("/api/dashboard/summary", headers=headers).status_code, 200)
        admin_token = issue_access_token(get_user_by_id("sumukh"))
        revoked = self.client.post(f"/api/devices/{device['device_id']}/revoke", headers={"Authorization": f"Bearer {admin_token}"})
        self.assertEqual(revoked.status_code, 200, revoked.text)
        self.assertEqual(get_device(device["device_id"])["trust_status"], "revoked")
        denied = self.client.get("/api/dashboard/summary", headers=headers)
        self.assertEqual(denied.status_code, 403)
        self.assertEqual(denied.json()["detail"]["code"], "DEVICE_REVOKED")

    def test_user_management_blocks_self_escalation_and_viewer_admin_routes(self):
        self_escalation = self.client.patch("/api/users/sumukh", json={"role": "viewer"})
        self.assertEqual(self_escalation.status_code, 403)
        from models.security_auth import create_user, get_user_by_id, issue_access_token
        viewer = get_user_by_id("manage-test-viewer")
        if viewer is None:
            create_user("manage-test-viewer@trustnet.local", "StrongDemoPassw0rd!", "viewer", user_id="manage-test-viewer")
            viewer = get_user_by_id("manage-test-viewer")
        viewer_headers = {"Authorization": f"Bearer {issue_access_token(viewer)}"}
        denied = self.client.patch("/api/users/alex_chen", headers=viewer_headers, json={"role": "admin"})
        self.assertEqual(denied.status_code, 403)

    def test_cors_preflight_allows_patch_for_admin_user_update(self):
        # Regression: PATCH /api/users/{id} exists but CORS previously omitted PATCH.
        origin = "http://localhost:5173"
        resp = self.client.options(
            "/api/users/sumukh",
            headers={"Origin": origin, "Access-Control-Request-Method": "PATCH",
                     "Access-Control-Request-Headers": "authorization,content-type"},
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn("PATCH", resp.headers.get("access-control-allow-methods", ""))
        self.assertEqual(resp.headers.get("access-control-allow-origin"), origin)
        evil = self.client.options(
            "/api/users/sumukh",
            headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "PATCH"},
        )
        self.assertNotEqual(evil.headers.get("access-control-allow-origin"), "https://evil.example")


if __name__ == "__main__":
    unittest.main()
