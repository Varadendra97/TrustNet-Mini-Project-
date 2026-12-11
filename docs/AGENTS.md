# TrustNet agent layer

Flow: event -> fused risk -> persistent incident (TN-00001 numbering) -> Investigator -> Response decision ->
backend enforcement or human approval -> notification + audit chain -> lifecycle disposition -> measured learning.

| Piece | File | Notes |
|---|---|---|
| Investigator | `backend/agents/investigator.py` | Read-only SQLite connection (`PRAGMA query_only`). Five rules: credential_attack, untrusted_device, multi_ip_activity, model_consensus, suspicious_request_pattern. |
| Response | `backend/agents/response.py` | Actions: monitor, notify_analyst, quarantine_device. Quarantine is enforced via the device registry, so existing device-bound tokens get 403. |
| Orchestrator | `backend/agents/orchestrator.py` | Idempotent; re-investigates when login evidence changes (failed logins, IPs, device trust), throttled otherwise (15 s). |
| Learning | `backend/agents/learning.py` | True-positive and false-positive labels adjust rule weights only. Applied only with >= 10 labels AND leave-one-out accuracy not worse than defaults. Simulated incidents are excluded. |
| Notifier | `backend/agents/notifier.py` | Every notification stored; SMTP only if `TRUSTNET_SMTP_HOST` is set, otherwise status `skipped` (never reported as sent). |

## Autonomy safeguards
Device quarantine, session restriction and temporary account blocking always require recorded human approval in every
autonomy mode. The agent records its safeguard checks on the response; monitoring, analyst notifications and MFA
step-up can run automatically.
Responses cannot be approved or rejected by the account they target, and an account cannot dismiss, resolve or label an
incident that targets itself (403 + audit entry). The legacy `POST /incidents/{id}/approve` shares the same rules and
requires an existing pending response; it does not invent a new quarantine.

## Incident lifecycle
The server validates `open -> escalated|resolved|dismissed`, `investigating -> escalated|resolved|dismissed`,
`escalated -> resolved|dismissed`, and `resolved|dismissed -> investigating` (admin-only reopen). Escalation requires a
reason and `security_admin` or `tier2` target. Resolve requires a note and `true_positive` or `benign_activity`;
dismiss requires a reason and `false_positive`, `duplicate`, `simulated_or_test`, or `not_actionable`. Close actions are
blocked while a response approval is pending. Every transition uses an expected version and idempotency key and writes
the state, timeline record, applicable learning feedback, and SHA-256 chained audit event in one SQLite transaction.
Resolving or dismissing does not release existing containment.

`true_positive` feeds a TP label; `false_positive` and `benign_activity` feed FP labels. `duplicate`,
`simulated_or_test`, and `not_actionable` create no learning signal. Dispositions on simulated incidents are recorded as
excluded and never enter learning.

## Endpoints (under `/api`, JWT + permission checked)
`GET /incidents/{id}/agent`, `GET /incidents/{id}/lifecycle`, `POST /incidents/{id}/transition`,
`POST /incidents/{id}/investigate`, `POST /incidents/{id}/responses/{rid}/approve|reject`,
`POST /incidents/{id}/verdict` (legacy real-incident feedback), `GET /agents/activity`, `GET /agents/learning`,
`GET|PUT /agents/autonomy` (PUT = admin), `GET /notifications`. WebSocket pushes `agent_activity` and dashboard
updates to `/ws/admin`.

## Hardening added
CORS restricted to explicit origins (`TRUSTNET_CORS_ORIGINS`), security headers, `/api/csf/train|score` now require auth,
audit entries for every agent/human response action, validated autonomy settings.

## Not done / known limits
See the end-of-session report: no account-level containment action (failed-login incidents have no device), no external
audit anchoring, learning is rule-weight only and needs >= 10 verdicts, SMTP delivery untested against a real server.
