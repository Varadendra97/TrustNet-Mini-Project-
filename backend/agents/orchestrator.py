"""Agent orchestrator wiring Investigator -> Response -> notification/audit, plus analyst feedback."""

from __future__ import annotations

from datetime import datetime, timezone
import threading
from typing import Any

from models.device_registry import get_device
from models.incident_store import get_incident, save_investigation, transition_incident
from models import risk_policy
from models.risk_engine import compute_risk
from agents import agent_memory, dag_planner, investigator, learning, response
from agents.common import audit, log_activity, new_id, now_iso
from agents.notifier import notify, send_incident_report

_lock = threading.RLock()
_incident_locks_guard = threading.Lock()
_incident_locks: dict[str, threading.RLock] = {}
CLOSED = {"resolved", "dismissed"}
MIN_REINVESTIGATE_SECONDS = 15  # throttle: per-request network events must not flood the audit chain


def _incident_lock(incident_id: str) -> threading.RLock:
    with _incident_locks_guard:
        lock = _incident_locks.get(incident_id)
        if lock is None:
            lock = threading.RLock()
            _incident_locks[incident_id] = lock
        return lock


def _summary(incident: dict[str, Any], investigation: dict[str, Any] | None, action: dict[str, Any] | None, ran: bool) -> dict[str, Any]:
    return {
        "incident_id": incident["id"], "incident_label": incident.get("incident_label"), "ran": ran,
        "verdict": investigation["verdict"] if investigation else None,
        "confidence": investigation["confidence"] if investigation else None,
        "fired_rules": investigation["fired_rules"] if investigation else [],
        "response": {k: action[k] for k in ("id", "action", "target", "mode", "status")} if action else None,
    }


def process_incident(incident_id: str, trigger: str = "pipeline", *, force: bool = False) -> dict[str, Any] | None:
    """Idempotently investigate an incident and decide/enforce a response."""
    with _incident_lock(incident_id):
        incident = get_incident(incident_id)
        if incident is None or incident["status"] in CLOSED:
            return None
        previous = incident.get("investigator_findings")
        recent = False
        if previous:
            try:
                age = (datetime.now(timezone.utc) - datetime.fromisoformat(previous["investigated_at"])).total_seconds()
                recent = age < MIN_REINVESTIGATE_SECONDS
            except (KeyError, ValueError):
                recent = False
        signature_changed = bool(previous) and previous.get("signature") != investigator.evidence_signature(incident)
        unchanged = previous and not force and not signature_changed and (
            recent or (
                previous.get("event_count") == len(incident.get("event_ids") or [])
                and previous.get("fused_risk_score") == incident.get("risk_score")
            )
        )
        if unchanged:
            actions = response.list_actions(incident_id)
            return _summary(incident, previous, actions[-1] if actions else None, ran=False)

        response.expire_stale(incident_id)
        response.recover_stuck(incident_id)
        dag_trace: dict[str, Any] | None = None
        if dag_planner.is_agentic_enabled():
            try:
                nodes, _depth, plan_meta = dag_planner.plan_investigation_dag(incident)
                dag_result = dag_planner.execute_dag(incident, nodes, plan_meta=plan_meta)
                dag_trace = dag_result["trace"]
                investigation = dag_result.get("investigation") or investigator.investigate(incident)
                investigation = {
                    **investigation,
                    "dag_trace": dag_trace,
                    **({"agent_reports": dag_result["agent_reports"]} if dag_result.get("agent_reports") else {}),
                }
            except Exception as exc:  # noqa: BLE001 - deterministic fallback is mandatory
                investigation = investigator.investigate(incident)
                investigation["dag_fallback_error"] = f"{type(exc).__name__}: {exc}"
        else:
            investigation = investigator.investigate(incident)
        save_investigation(incident_id, investigation)
        incident = get_incident(incident_id)
        activity_details: dict[str, Any] = {"fired_rules": investigation["fired_rules"]}
        audit_payload: dict[str, Any] = {
            "verdict": investigation["verdict"],
            "confidence": investigation["confidence"],
            "fired_rules": investigation["fired_rules"],
            "trigger": trigger,
        }
        if dag_trace is not None:
            activity_details["dag_plan_id"] = dag_trace.get("plan_id")
            activity_details["dag_status"] = dag_trace.get("status")
            audit_payload["dag_plan_id"] = dag_trace.get("plan_id")
            audit_payload["dag_plan_source"] = dag_trace.get("plan_source")
            audit_payload["dag_status"] = dag_trace.get("status")
        log_activity(incident_id, "investigator", "completed",
                     f"{investigation['verdict']} (confidence {investigation['confidence']:.2f}) via {trigger}",
                     activity_details)
        audit("investigator", "completed", incident=incident, actor="agent:investigator",
              payload=audit_payload)

        decision = response.decide(incident, investigation)
        existing = [a for a in response.list_actions(incident_id) if a["action"] == decision["action"] and a["status"] in {"pending_approval", "executed"}]
        if existing and existing[-1]["status"] == "executed":
            return _summary(incident, investigation, existing[-1], ran=True)
        action = existing[-1] if existing else response.new_action(incident, decision)
        action["rationale"] = decision["rationale"]
        needs_safeguards = decision["action"] in response.DESTRUCTIVE_ACTIONS | response.HUMAN_ONLY_ACTIONS
        action["safeguards"] = response.evaluate_safeguards(incident, investigation, decision) if needs_safeguards else []
        log_activity(incident_id, "response", "decided", f"Proposed {decision['action']}", {"safeguards": action["safeguards"]})

        executed_auto = False
        if not needs_safeguards:
            action = response.execute(action, actor="agent:response", mode="auto")
            executed_auto = True
        elif decision["action"] not in response.HUMAN_ONLY_ACTIONS and all(check["passed"] for check in action["safeguards"]):
            try:
                action = response.execute(action, actor="agent:response", mode="auto")
                executed_auto = True
            except response.ResponseError as refusal:  # last-moment recheck (kill switch etc.) refused: queue for a human
                action["safeguards"].append({"name": "execution_recheck", "passed": False, "detail": str(refusal)})
        if not executed_auto:
            already_pending = action.get("status") == "pending_approval"
            failed = [c["name"] for c in action["safeguards"] if not c["passed"]]
            if already_pending:
                response._save(action)  # refresh rationale/safeguards; keep the original expiry and request
            else:
                response.request_approval(action, incident, actor="agent:response", blocked_by=failed)
                label = incident.get("incident_label") or incident["id"]
                notify(incident_id, f"{label}: approval required for {action['action']}",
                       f"The Response agent proposes {action['action']} on {action['target']} for user {incident['user_id']}.\n"
                       f"{action['rationale']}\nAutomatic execution blocked by: {', '.join(failed)}.")
                log_activity(incident_id, "response", "approval_requested", f"{action['action']} awaiting human approval", {"blocked_by": failed})
        send_incident_report(incident_id, "initial")
        updated_incident = get_incident(incident_id)
        if dag_trace is not None:
            try:
                agent_memory.record_investigation_memory(updated_incident or incident, investigation, action)
            except Exception:  # noqa: BLE001 - memory persistence must never break incident handling
                pass
        return _summary(updated_incident, investigation, action, ran=True)


def approve_incident(incident_id: str, approver: dict[str, Any]) -> dict[str, Any]:
    """Legacy-compatible POST /incidents/{id}/approve.

    Same safeguards as the response route: no self-approval (403), and an existing
    pending response is required before enforcement.
    """
    with _incident_lock(incident_id):
        incident = get_incident(incident_id)
        if incident is None:
            raise response.ResponseError("Incident not found.", 404)
        if incident["status"] in CLOSED:
            raise response.ResponseError(f"Cannot approve incident in {incident['status']} status.")
        actor = f"user:{approver['id']}"
        if approver.get("role") not in response.PRIVILEGED_ROLES:
            raise response.ResponseError("Only administrators or analysts may approve incidents.", 403)
        if incident.get("user_id") and approver["id"] == incident["user_id"]:
            audit("response", "approval_denied", incident=incident, actor=actor, payload={"reason": "self-approval attempt (incident approval)"})
            raise response.ResponseError("You cannot approve an incident that targets your own account.", 403)
        response.expire_stale(incident_id)
        pending = [a for a in response.list_actions(incident_id) if a["action"] in response.HUMAN_ONLY_ACTIONS and a["status"] == "pending_approval"]
        device = get_device(incident["device_id"]) if incident.get("device_id") else None
        if pending:
            action = response.approve(pending[-1]["id"], approver)
        else:
            raise response.ResponseError("No response is awaiting approval for this incident.", 409)
        return {"incident": get_incident(incident_id), "device": get_device(incident["device_id"]) if device else None, "action": action}


def submit_verdict(incident_id: str, verdict: str, notes: str, analyst: dict[str, Any]) -> dict[str, Any]:
    if verdict not in {"true_positive", "false_positive"}:
        raise response.ResponseError("verdict must be true_positive or false_positive", 422)
    with _incident_lock(incident_id):
        incident = get_incident(incident_id)
        if incident is None:
            raise response.ResponseError("Incident not found.", 404)
        if analyst.get("role") not in response.PRIVILEGED_ROLES:
            raise response.ResponseError("Only administrators or analysts may label incidents.", 403)
        if (
            incident.get("replay_id")
            or str(incident.get("user_id") or "").startswith("demo-")
            or any(str(item).lower().startswith("synthetic scenario:") for item in incident.get("evidence", []))
        ):
            raise response.ResponseError("Simulated incident verdicts are excluded from learning.", 409)
        if incident.get("user_id") and analyst["id"] == incident["user_id"]:
            audit("feedback", "verdict_denied", incident=incident, actor=f"user:{analyst['id']}",
                  payload={"reason": "self-labelling attempt"})
            raise response.ResponseError("You cannot label an incident that targets your own account.", 403)
        existing_feedback = learning.latest_feedback_for_incident(incident_id)
        if learning.is_duplicate_verdict(existing_feedback, verdict):
            # Do not duplicate feedback rows, training evidence, activity, or audit events
            # when a client retries the same verdict. A different verdict remains a correction.
            return {"feedback": existing_feedback, "learning": learning.evaluate(), "duplicate": True,
                    "score_effect": risk_policy.get_verdict_effect(incident_id),
                    "profile_effect": learning.get_behavior_profile(str(get_incident(incident_id).get("user_id") or ""))}
        findings = incident.get("investigator_findings") or investigator.investigate(incident)
        feedback = {
            "id": new_id("FDB"), "incident_id": incident_id, "verdict": verdict, "notes": (notes or "")[:1000],
            "analyst_id": analyst["id"], "rules_fired": findings["fired_rules"],
            "investigator_confidence": findings["confidence"], "created_at": now_iso(),
        }
        learning.record_feedback(feedback)
        try:
            agent_memory.record_analyst_validated_memory(incident, feedback)
        except Exception:  # noqa: BLE001
            pass
        # Persist a visible EMA/baseline update for replay and audit. This does not retrain a model.
        profile_effect = learning.update_behavior_profile(incident, verdict)
        score_effect = None
        if incident.get("user_id"):
            target = incident["user_id"]
            score_effect = risk_policy.record_verdict_effect(
                incident_id=incident_id, user_id=target, verdict=verdict, feedback_id=feedback["id"],
                score_before=compute_risk(target)["score"],
                score_after_fn=lambda: compute_risk(target)["score"])
        result = learning.evaluate()
        audit("feedback", "verdict_recorded", incident=incident, actor=f"user:{analyst['id']}",
              payload={"verdict": verdict, "rules_fired": findings["fired_rules"], "learning_status": result["status"],
                       "labeled_incidents": result["labeled_incidents"],
                       "score_before": (score_effect or {}).get("score_before"), "score_after": (score_effect or {}).get("score_after"),
                       "policy_version": (score_effect or {}).get("policy_version")})
        log_activity(incident_id, "feedback", "verdict", f"{analyst['id']} marked {verdict}", {"learning_status": result["status"]})
        return {"feedback": feedback, "learning": result, "duplicate": False, "score_effect": score_effect,
                "profile_effect": profile_effect}


def incident_agent_view(incident_id: str) -> dict[str, Any] | None:
    from agents.common import list_activity
    from agents.notifier import list_notifications
    incident = get_incident(incident_id)
    if incident is None:
        return None
    return {
        "incident_id": incident_id,
        "investigation": incident.get("investigator_findings"),
        "responses": response.list_actions(incident_id),
        "feedback": learning.list_feedback(incident_id),
        "activity": list_activity(50, incident_id),
        "notifications": list_notifications(20, incident_id),
        "memory_patterns": agent_memory.retrieve_historical_patterns(incident),
    }
