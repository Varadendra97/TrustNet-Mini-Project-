"""Exercise the demo with a new temporary database and a local browser.

Requires the backend dependencies, Node, Python Playwright, and a local Chromium browser.
No existing database, SMTP configuration, or application server is used.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import secrets
import shutil
import site
import socket
import subprocess
import sys
import tempfile
import time

import httpx
from playwright.sync_api import sync_playwright


ROOT = Path(__file__).resolve().parents[1]
BACKEND = ROOT / "backend"
SCENARIOS = {
    "benign_baseline": (3.4, False),
    "after_hours_sensitive_access": (43.0, False),
    "stolen_credentials": (64.0, True),
    "brute_force": (68.0, True),
    "data_exfiltration": (90.0, True),
}


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def browser_executable() -> str:
    candidates = [
        os.environ.get("TRUSTNET_SMOKE_BROWSER"),
        shutil.which("chromium"),
        shutil.which("google-chrome"),
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    ]
    for candidate in candidates:
        if candidate and Path(candidate).is_file():
            return candidate
    raise RuntimeError("No Chromium browser found; set TRUSTNET_SMOKE_BROWSER to its executable.")


def wait_ready(url: str, process: subprocess.Popen, timeout: int = 120) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"Server exited before becoming ready: {url}")
        try:
            if httpx.get(url, timeout=1).status_code < 400:
                return
        except httpx.RequestError:
            time.sleep(0.25)
    raise RuntimeError(f"Server did not become ready: {url}")


def require_ok(response: httpx.Response) -> dict:
    if response.status_code >= 400:
        raise RuntimeError(f"{response.request.method} {response.request.url.path}: {response.status_code} {response.text}")
    return response.json()


def main() -> None:
    node = shutil.which("node")
    vite = ROOT / "node_modules" / "vite" / "bin" / "vite.js"
    if not node or not vite.is_file():
        raise RuntimeError("Node and the project's installed Vite dependencies are required.")
    browser_path = browser_executable()
    backend_port, frontend_port = free_port(), free_port()
    while frontend_port == backend_port:
        frontend_port = free_port()
    api = f"http://127.0.0.1:{backend_port}"
    frontend = f"http://127.0.0.1:{frontend_port}"
    password = secrets.token_urlsafe(24)
    processes = []

    with tempfile.TemporaryDirectory(prefix="trustnet-smoke-") as directory:
        env = {k: v for k, v in os.environ.items() if not k.startswith("TRUSTNET_") and k != "DEMO_MODE"}
        env.update({
            "TRUSTNET_DB_PATH": str(Path(directory) / "smoke.db"),
            "TRUSTNET_AUDIT_CHECKPOINT_FILE": str(Path(directory) / "checkpoints.jsonl"),
            "TRUSTNET_SMTP_HOST": "",
            "TRUSTNET_EXPORT_ENABLED": "0",
            "TRUSTNET_CORS_ORIGINS": frontend,
            "DEMO_MODE": "1",
            "SMOKE_PASSWORD": password,
            "VITE_ML_API_URL": f"{api}/api",
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONPATH": os.pathsep.join(site.getsitepackages()),
        })
        backend_code = """
import os, smtplib
def blocked(*args, **kwargs):
    raise RuntimeError("SMTP is disabled in smoke tests")
smtplib.SMTP = blocked
smtplib.SMTP_SSL = blocked
import main, uvicorn
from models.security_auth import create_user
create_user("smoke@trustnet.local", os.environ.pop("SMOKE_PASSWORD"), "admin", user_id="smoke-admin")
uvicorn.run(main.app, host="127.0.0.1", port=int(os.environ["SMOKE_PORT"]), log_level="warning")
"""
        env["SMOKE_PORT"] = str(backend_port)
        try:
            with (Path(directory) / "backend.log").open("w+", encoding="utf-8") as backend_log, \
                 (Path(directory) / "frontend.log").open("w+", encoding="utf-8") as frontend_log:
                processes.append(subprocess.Popen([getattr(sys, "_base_executable", sys.executable), "-c", backend_code], cwd=BACKEND, env=env,
                                                  stdout=backend_log, stderr=backend_log))
                processes.append(subprocess.Popen([node, str(vite), "--host", "127.0.0.1", "--port", str(frontend_port),
                                                    "--strictPort"], cwd=ROOT, env=env,
                                                   stdout=frontend_log, stderr=frontend_log))
                wait_ready(f"{api}/api/health", processes[0])
                wait_ready(frontend, processes[1])
                with httpx.Client(base_url=api, timeout=60) as client:
                    login = require_ok(client.post("/api/auth/login", json={
                        "username": "smoke@trustnet.local", "password": password,
                        "fingerprint": {"userAgent": "smoke-test", "platform": "test-os", "language": "en-US",
                                        "screenResolution": "1280x720", "timezone": "UTC", "canvasHash": "smoke",
                                        "webglRenderer": "gpu", "hardwareConcurrency": 8, "colorDepth": 24,
                                        "deviceType": "desktop"},
                    }))
                    if login["login_status"] != "allowed":
                        raise RuntimeError(f"Smoke login was not allowed: {login['login_status']}")
                    client.headers["Authorization"] = f"Bearer {login['access_token']}"
                    results = {}
                    brute = None
                    for scenario, (expected_score, expected_incident) in SCENARIOS.items():
                        replay = require_ok(client.post(f"/api/demo/scenarios/{scenario}/replay"))
                        score = replay["risk"]["score"]
                        incident = replay["incident"]
                        if score != expected_score or bool(incident) != expected_incident or not replay["synthetic_only"]:
                            raise AssertionError(f"Unexpected replay result for {scenario}: {score}, incident={bool(incident)}")
                        results[scenario] = {"score": score, "incident": bool(incident)}
                        if scenario == "brute_force":
                            brute = incident

                    def pending(incident: dict) -> dict:
                        view = require_ok(client.get(f"/api/incidents/{incident['id']}/agent"))
                        return next(action for action in view["responses"]
                                    if action["action"] == "quarantine_device" and action["status"] == "pending_approval")

                    action = pending(brute)
                    result = require_ok(client.post(f"/api/incidents/{brute['id']}/responses/{action['id']}/approve"))
                    if result["response"]["status"] != "executed":
                        raise AssertionError("Approval did not execute the quarantine action.")
                    devices = require_ok(client.get(f"/api/devices/{brute['user_id']}"))["devices"]
                    if not next(device for device in devices if device["device_id"] == brute["device_id"])["quarantined"]:
                        raise AssertionError("Approved demo device was not quarantined.")
                    second = require_ok(client.post("/api/demo/scenarios/brute_force/replay"))["incident"]
                    action = pending(second)
                    result = require_ok(client.post(f"/api/incidents/{second['id']}/responses/{action['id']}/reject",
                                                    json={"reason": "Smoke-test rejection"}))
                    if result["response"]["status"] != "rejected":
                        raise AssertionError("Rejection did not complete.")
                    devices = require_ok(client.get(f"/api/devices/{second['user_id']}"))["devices"]
                    if next(device for device in devices if device["device_id"] == second["device_id"])["quarantined"]:
                        raise AssertionError("Rejected demo device was quarantined.")
                    audit = require_ok(client.get("/api/audit/verify"))
                    if not audit["valid_with_anchors"]:
                        raise AssertionError("Audit chain verification failed.")

                    errors = []
                    with sync_playwright() as playwright:
                        browser = playwright.chromium.launch(headless=True, executable_path=browser_path)
                        context = browser.new_context()
                        context.add_cookies([{
                            "name": "trustnet_refresh", "value": client.cookies["trustnet_refresh"],
                            "domain": "127.0.0.1", "path": "/api/auth", "httpOnly": True, "sameSite": "Lax",
                        }])
                        page = context.new_page()
                        page.on("pageerror", lambda error: errors.append(str(error)))
                        page.on("console", lambda message: errors.append(message.text) if message.type == "error" else None)
                        page.on("response", lambda response: errors.append(f"HTTP {response.status} {response.url}")
                                if response.status >= 400 else None)
                        page.goto(f"{frontend}/network-activity", wait_until="domcontentloaded")
                        page.get_by_text("Flagged patterns", exact=False).wait_for(timeout=60000)
                        page.get_by_label("Time window").select_option("1440")
                        page.get_by_label("Time window").select_option("15")
                        page.goto(f"{frontend}/attacker-simulator", wait_until="domcontentloaded")
                        page.get_by_text("Simulated", exact=False).first.wait_for(timeout=60000)
                        page.goto(f"{frontend}/smoke-missing-page", wait_until="domcontentloaded")
                        page.get_by_text("Oops! Page not found").wait_for(timeout=60000)
                        page.wait_for_timeout(1000)
                        browser.close()
                    if errors:
                        raise AssertionError(f"Unexpected browser errors: {errors}")
                    print(json.dumps({"scenarios": results, "approval": "executed", "rejection": "rejected",
                                      "audit": "valid", "browser_errors": 0}, sort_keys=True))
        finally:
            for process in reversed(processes):
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()


if __name__ == "__main__":
    main()
