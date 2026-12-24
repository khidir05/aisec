"""Unit and integration tests for aisec core security, routing, normalizer, and FastAPI lifecycle."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

os.environ["ENVIRONMENT"] = "test"
os.environ["RUNNER_MODE"] = "mock"
os.environ["REDIS_URL"] = ""
os.environ["ZAP_API_URL"] = "http://127.0.0.1:59999"  # unreachable -> exercises lightweight fallback cleanly
os.environ["DATABASE_URL"] = "sqlite+aiosqlite:///./test_aisec.db"

from app.core.scope_guard import ScopeGuard, ScopeViolationError
from app.core.security import REDACTED_MARKER, EphemeralKeyStore, LogRedactor, SecretVault
from app.core.state_machine import InvalidStateTransitionError, ScanState, assert_transition
from app.main import app
from app.orchestrator.logic_router import EndpointCandidate, LogicRouter
from app.orchestrator.normalizer import ReportNormalizer
from app.orchestrator.pipeline import ephemeral_store
from app.runners.burp_adapter import BurpAdapter


def test_state_machine_transitions():
    assert assert_transition(ScanState.START_TESTING, ScanState.PROCESS_TESTING_PHASE_1) == ScanState.PROCESS_TESTING_PHASE_1
    assert assert_transition(ScanState.PROCESS_TESTING_PHASE_1, ScanState.WAITING_CRUCIAL_KEY) == ScanState.WAITING_CRUCIAL_KEY
    assert assert_transition(ScanState.WAITING_CRUCIAL_KEY, ScanState.PROCESS_TESTING_CONTINUE) == ScanState.PROCESS_TESTING_CONTINUE
    assert assert_transition(ScanState.PROCESS_TESTING_CONTINUE, ScanState.SHOW_REPORTING) == ScanState.SHOW_REPORTING

    with pytest.raises(InvalidStateTransitionError):
        assert_transition(ScanState.START_TESTING, ScanState.COMPLETED)


def test_scope_guard_validation_and_clamping():
    with pytest.raises(ScopeViolationError):
        ScopeGuard(target_url="http://localhost:3001", authorization_confirmed=False)

    with pytest.raises(ScopeViolationError):
        ScopeGuard(target_url="ftp://localhost:3001", authorization_confirmed=True)

    guard = ScopeGuard(
        target_url="http://localhost:3001",
        allowed_scopes=["localhost:3001", "http://api.local/v1"],
        authorization_confirmed=True,
    )
    assert guard.is_url_in_scope("http://localhost:3001/rest/products/search?q=apple")
    assert guard.is_url_in_scope("http://api.local/v1/items")
    assert not guard.is_url_in_scope("http://api.local/v10/items")
    assert not guard.is_url_in_scope("https://evil.example.com/steal")

    prefix_guard = ScopeGuard(
        target_url="https://123.com",
        allowed_scopes=["https://123.com"],
        authorization_confirmed=True,
    )
    assert prefix_guard.is_url_in_scope("https://123.com/dashboard")
    assert not prefix_guard.is_url_in_scope("https://123.com.evil.com/phish")

    vus, dur = guard.clamp_k6_params(9999, 9999)
    assert vus <= 2000 and dur <= 600
    assert guard.clamp_k6_steps(999) <= 50
    risk, level = guard.clamp_sqlmap_params(3, 5)
    assert risk == 1 and level == 1


@pytest.mark.asyncio
async def test_secret_vault_ephemeral_wipe_and_redactor():
    vault = SecretVault(key_material="test-master-secret-key-material")
    payload = {"username": "alice", "password": "SuperSecretPassword123!", "bearer_token": "tok_live_987654"}
    encrypted = vault.encrypt_dict(payload)
    assert "SuperSecretPassword123!" not in encrypted
    assert vault.decrypt_dict(encrypted) == payload

    store = EphemeralKeyStore(vault=vault)
    await store.put("scan_test_1", payload)
    loaded = await store.get("scan_test_1")
    assert loaded == payload
    await store.wipe("scan_test_1")
    assert await store.get("scan_test_1") is None

    redactor = LogRedactor()
    redactor.register_credentials(payload)
    raw_log = "Request Authorization: Bearer tok_live_987654 with password=SuperSecretPassword123!"
    safe_log = redactor.redact_text(raw_log)
    assert "tok_live_987654" not in safe_log
    assert "SuperSecretPassword123!" not in safe_log
    assert REDACTED_MARKER in safe_log


def test_logic_router_classifies_get_data_and_auth_wall():
    guard = ScopeGuard(target_url="http://localhost:3001", authorization_confirmed=True)
    router = LogicRouter(guard)

    endpoints = [
        EndpointCandidate(method="GET", url="http://localhost:3001/static/app.js", status_code=200),
        EndpointCandidate(
            method="GET",
            url="http://localhost:3001/rest/products/search?q=juice",
            status_code=200,
            response_headers={"content-type": "application/json"},
        ),
        EndpointCandidate(
            method="GET",
            url="http://localhost:3001/api/admin/users",
            status_code=401,
            response_headers={"www-authenticate": "Bearer"},
        ),
    ]

    result = router.classify_endpoints(endpoints)
    sql_urls = [e.url for e in result["sqlmap_targets"]]
    assert "http://localhost:3001/rest/products/search?q=juice" in sql_urls
    assert "http://localhost:3001/static/app.js" not in sql_urls
    assert result["needs_crucial_key"] is True
    assert result["crucial_key_prompt"]["trigger_endpoints"][0]["status_code"] == 401
    assert len(result["k6_targets"]) >= 1


def test_burp_adapter_har_and_xml_parsing():
    guard = ScopeGuard(target_url="http://localhost:3001", authorization_confirmed=True)
    redactor = LogRedactor(["my_secret_cookie"])

    har = json.dumps(
        {
            "log": {
                "entries": [
                    {
                        "time": 42,
                        "request": {
                            "method": "GET",
                            "url": "http://localhost:3001/api/orders?id=1",
                            "headers": [{"name": "Cookie", "value": "session=my_secret_cookie"}],
                        },
                        "response": {
                            "status": 200,
                            "headers": [{"name": "Content-Type", "value": "application/json"}],
                            "content": {"text": '{"ok":true}'},
                        },
                    },
                    {
                        "time": 10,
                        "request": {"method": "GET", "url": "https://out-of-scope.example/a", "headers": []},
                        "response": {"status": 200, "headers": [], "content": {"text": ""}},
                    },
                ]
            }
        }
    )
    eps, errs = BurpAdapter.parse_har(har, guard, redactor)
    assert errs == []
    assert len(eps) == 1
    assert "my_secret_cookie" not in json.dumps(eps)

    xml = """<issues><issue>
      <name>Reflected XSS</name>
      <host>http://localhost:3001</host>
      <path>/search</path>
      <location>q</location>
      <severity>High</severity>
      <confidence>Certain</confidence>
      <issueDetail>Reflected input</issueDetail>
    </issue></issues>"""
    x_eps, x_finds, x_errs = BurpAdapter.parse_burp_xml(xml, guard, redactor)
    assert x_errs == []
    assert len(x_finds) == 1
    assert x_finds[0]["severity"] == "HIGH"


def test_normalizer_unified_schema_and_redaction():
    redactor = LogRedactor(["top_secret_jwt"])
    normalizer = ReportNormalizer(redactor)
    report = normalizer.build_unified_report(
        scan_id="scan_123",
        target_url="http://localhost:3001",
        raw_findings=[
            {
                "source_tool": "sqlmap",
                "category": "SQL Injection",
                "severity": "CRITICAL",
                "title": "SQL Injection on id",
                "endpoint": "GET http://localhost:3001/items?id=1",
                "parameter": "id",
                "raw_tool_output": "Authorization: Bearer top_secret_jwt",
            }
        ],
        raw_endpoints=[
            {
                "source_tool": "zap",
                "method": "GET",
                "url": "http://localhost:3001/items?id=1",
                "status_code": 200,
                "latency_ms": 25,
                "request_headers": {"Authorization": "Bearer top_secret_jwt"},
                "tags": ["get_data"],
            }
        ],
        raw_metrics=[
            {
                "endpoint": "http://localhost:3001/items?id=1",
                "vus": 10,
                "duration_seconds": 10,
                "total_requests": 100,
                "rps": 10.0,
                "p95_latency_ms": 150.0,
                "avg_latency_ms": 60.0,
                "error_rate_percent": 0.0,
                "rate_limited_429_count": 0,
                "thresholds_passed": True,
            }
        ],
        errors=[],
        sqlmap_candidate_count=1,
    )
    dumped = report.model_dump_json()
    assert "top_secret_jwt" not in dumped
    assert report.summary.critical == 1
    assert report.summary.performance_score == "healthy"


def test_end_to_end_scan_pause_crucial_key_and_export(tmp_path):
    db_file = Path("test_aisec.db")
    if db_file.exists():
        db_file.unlink()

    har_with_auth_wall = json.dumps(
        {
            "log": {
                "entries": [
                    {
                        "time": 12,
                        "request": {"method": "GET", "url": "http://127.0.0.1:59998/api/items?cat=books", "headers": []},
                        "response": {"status": 200, "headers": [{"name": "Content-Type", "value": "application/json"}], "content": {"text": "[]"}},
                    },
                    {
                        "time": 8,
                        "request": {"method": "GET", "url": "http://127.0.0.1:59998/api/private", "headers": []},
                        "response": {"status": 401, "headers": [{"name": "WWW-Authenticate", "value": "Bearer"}], "content": {"text": "Unauthorized"}},
                    },
                ]
            }
        }
    )

    with TestClient(app) as client:
        start_resp = client.post(
            "/api/scans/start",
            json={
                "project_name": "E2E Test App",
                "target_url": "http://127.0.0.1:59998",
                "allowed_scopes": ["127.0.0.1:59998"],
                "authorization_confirmed": True,
                "default_secret_mode": "EPHEMERAL",
                "scan_config": {
                    "enable_zap": False,
                    "enable_sqlmap": True,
                    "enable_k6": True,
                    "burp_import_har": har_with_auth_wall,
                },
                "pretest_report_config": {
                    "language": "id",
                    "format": "pdf",
                    "sections": ["executive_summary", "vulnerability_findings", "performance_metrics"],
                    "auto_export": False,
                    "ai": {
                        "base_url": "http://127.0.0.1:59997/v1",
                        "api_key": "",
                        "model": "llama3.1",
                    },
                },
            },
        )
        assert start_resp.status_code == 200
        scan_id = start_resp.json()["id"]

        # Wait briefly for Phase 1 background task to hit WAITING_CRUCIAL_KEY
        import time

        state = ""
        for _ in range(30):
            r = client.get(f"/api/scans/{scan_id}")
            state = r.json()["state"]
            if state == "WAITING_CRUCIAL_KEY":
                break
            time.sleep(0.1)
        assert state == "WAITING_CRUCIAL_KEY"

        # Submit Ephemeral Crucial Key
        key_resp = client.post(
            f"/api/scans/{scan_id}/crucial-key",
            json={
                "mode": "EPHEMERAL",
                "skip": False,
                "credentials": {"bearer_token": "ephemeral_secret_token_xyz_999"},
            },
        )
        assert key_resp.status_code == 200

        # Wait for Phase 2 -> SHOW_REPORTING
        for _ in range(40):
            r = client.get(f"/api/scans/{scan_id}")
            state = r.json()["state"]
            if state == "SHOW_REPORTING":
                break
            time.sleep(0.1)
        assert state == "SHOW_REPORTING"

        # Verify ephemeral key was wiped
        assert asyncio.run(ephemeral_store.get(scan_id)) is None

        # Verify secret never leaked into logs or report
        logs_resp = client.get(f"/api/scans/{scan_id}/logs")
        assert "ephemeral_secret_token_xyz_999" not in logs_resp.text

        report_resp = client.get(f"/api/scans/{scan_id}/report")
        assert report_resp.status_code == 200
        assert "ephemeral_secret_token_xyz_999" not in report_resp.text

        # Trigger PDF export (uses deterministic fallback when local AI endpoint is offline)
        export_resp = client.post(f"/api/scans/{scan_id}/export", json={"format": "pdf"})
        assert export_resp.status_code == 200
        doc_id = export_resp.json()["id"]

        dl_resp = client.get(f"/api/scans/{scan_id}/documents/{doc_id}/download")
        assert dl_resp.status_code == 200
        assert dl_resp.headers["content-type"] == "application/pdf"

        # Test DOCX export as well
        docx_resp = client.post(f"/api/scans/{scan_id}/export", json={"format": "docx"})
        assert docx_resp.status_code == 200
        docx_dl = client.get(f"/api/scans/{scan_id}/documents/{docx_resp.json()['id']}/download")
        assert docx_dl.status_code == 200

    if db_file.exists():
        db_file.unlink()


def test_live_local_http_target_and_persistent_key_reuse():
    """Spin up a live local HTTP server to verify ZapRunner discovery, 401 pause, Persistent key, and Repeater."""
    import threading
    import time
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class MockAppHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def do_GET(self):  # noqa: N802
            if self.path == "/":
                body = b'<html><body><a href="/api/products?category=drinks">Products</a><a href="/api/admin">Admin</a></body></html>'
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(body)
            elif self.path.startswith("/api/products"):
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'[{"id": 1, "name": "Cola"}]')
            elif self.path == "/api/admin":
                auth = self.headers.get("Authorization", "")
                if auth == "Bearer real_live_token_abc":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'{"admin": true}')
                else:
                    self.send_response(401)
                    self.send_header("WWW-Authenticate", "Bearer")
                    self.end_headers()
                    self.wfile.write(b"Unauthorized")
            else:
                self.send_response(404)
                self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), MockAppHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    db_file = Path("test_aisec.db")
    if db_file.exists():
        db_file.unlink()

    try:
        base_url = f"http://127.0.0.1:{port}"
        with TestClient(app) as client:
            start_resp = client.post(
                "/api/scans/start",
                json={
                    "project_name": "Live Local Target",
                    "target_url": base_url,
                    "allowed_scopes": [f"127.0.0.1:{port}"],
                    "authorization_confirmed": True,
                    "default_secret_mode": "PERSISTENT",
                    "scan_config": {
                        "enable_zap": True,
                        "enable_sqlmap": True,
                        "enable_k6": True,
                    },
                },
            )
            assert start_resp.status_code == 200
            scan_data = start_resp.json()
            scan_id = scan_data["id"]
            project_id = scan_data["project_id"]

            state = ""
            for _ in range(120):
                r = client.get(f"/api/scans/{scan_id}")
                state = r.json()["state"]
                if state == "WAITING_CRUCIAL_KEY":
                    break
                time.sleep(0.2)
            assert state == "WAITING_CRUCIAL_KEY"

            key_resp = client.post(
                f"/api/scans/{scan_id}/crucial-key",
                json={
                    "mode": "PERSISTENT",
                    "label": "Admin JWT",
                    "skip": False,
                    "credentials": {"bearer_token": "real_live_token_abc"},
                },
            )
            assert key_resp.status_code == 200

            for _ in range(120):
                r = client.get(f"/api/scans/{scan_id}")
                state = r.json()["state"]
                if state == "SHOW_REPORTING":
                    break
                time.sleep(0.2)
            assert state == "SHOW_REPORTING"

            report = client.get(f"/api/scans/{scan_id}/report").json()
            assert report["summary"]["sqlmap_candidates"] >= 1
            assert report["summary"]["total_endpoints"] >= 3
            assert "real_live_token_abc" not in json.dumps(report)

            creds_list = client.get(f"/api/projects/{project_id}/credentials").json()
            assert len(creds_list) >= 1
            assert creds_list[0]["label"] == "Admin JWT"

            # Verify Repeater workbench replays live HTTP request
            rep_resp = client.post(
                "/api/tools/repeater",
                json={
                    "method": "GET",
                    "url": f"{base_url}/api/products?category=drinks",
                    "headers": {},
                    "body": "",
                },
            )
            assert rep_resp.status_code == 200
            assert rep_resp.json()["status_code"] == 200
            assert "Cola" in rep_resp.json()["body"]
    finally:
        server.shutdown()
        server.server_close()
        if db_file.exists():
            db_file.unlink()


def test_auto_login_exchange_and_repeater_scope_guard():
    """Verify Crucial Key username/password exchange against POST /api/login and Repeater scope enforcement."""
    import threading
    import time
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class AuthAppHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def do_GET(self):  # noqa: N802
            if self.path == "/":
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(b'<a href="/api/admin">Admin</a>')
            elif self.path == "/api/admin":
                auth = self.headers.get("Authorization", "")
                if auth == "Bearer jwt_from_login_999":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'{"ok": true}')
                else:
                    self.send_response(401)
                    self.end_headers()
            else:
                self.send_response(404)
                self.end_headers()

        def do_POST(self):  # noqa: N802
            if self.path == "/api/login":
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length).decode("utf-8")
                data = json.loads(raw)
                if data.get("email") == "sec@local" and data.get("password") == "MyLoginPass!":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Set-Cookie", "sid=cookie_from_login_888; Path=/")
                    self.end_headers()
                    self.wfile.write(json.dumps({"authentication": {"token": "jwt_from_login_999"}}).encode("utf-8"))
                    return
                self.send_response(401)
                self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), AuthAppHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    db_file = Path("test_aisec.db")
    if db_file.exists():
        db_file.unlink()

    try:
        base_url = f"http://127.0.0.1:{port}"
        with TestClient(app) as client:
            start_resp = client.post(
                "/api/scans/start",
                json={
                    "project_name": "Auto Login App",
                    "target_url": base_url,
                    "allowed_scopes": [f"127.0.0.1:{port}"],
                    "authorization_confirmed": True,
                    "default_secret_mode": "EPHEMERAL",
                    "scan_config": {"enable_zap": True, "enable_sqlmap": False, "enable_k6": False},
                },
            )
            assert start_resp.status_code == 200
            scan_id = start_resp.json()["id"]

            state = ""
            for _ in range(200):
                state = client.get(f"/api/scans/{scan_id}").json()["state"]
                if state == "WAITING_CRUCIAL_KEY":
                    break
                time.sleep(0.2)
            assert state == "WAITING_CRUCIAL_KEY"

            res = client.post(
                f"/api/scans/{scan_id}/crucial-key",
                json={
                    "mode": "EPHEMERAL",
                    "skip": False,
                    "credentials": {
                        "username": "sec@local",
                        "password": "MyLoginPass!",
                        "login_endpoint": f"{base_url}/api/login",
                        "username_field": "email",
                        "password_field": "password",
                        "login_mode": "json",
                    },
                },
            )
            assert res.status_code == 200

            for _ in range(120):
                state = client.get(f"/api/scans/{scan_id}").json()["state"]
                if state == "SHOW_REPORTING":
                    break
                time.sleep(0.2)
            assert state == "SHOW_REPORTING"

            logs_text = client.get(f"/api/scans/{scan_id}/logs").text
            assert "Login exchange succeeded" in logs_text
            assert "MyLoginPass!" not in logs_text
            assert "jwt_from_login_999" not in logs_text
            assert "cookie_from_login_888" not in logs_text
            assert f"{base_url}/api/login" in logs_text

            report = client.get(f"/api/scans/{scan_id}/report").json()
            assert all(ep["url"] != "***REDACTED***" for ep in report["endpoints"])

            # Repeater scope guard blocks out-of-scope URL when scan_id is supplied
            blocked = client.post(
                "/api/tools/repeater",
                json={"scan_id": scan_id, "method": "GET", "url": "https://evil.example.com/steal", "headers": {}, "body": ""},
            )
            assert blocked.status_code == 403
    finally:
        server.shutdown()
        server.server_close()
        if db_file.exists():
            db_file.unlink()


def test_optional_admin_token_middleware():
    from app.core.config import get_settings

    settings = get_settings()
    orig = settings.AISEC_ADMIN_TOKEN
    settings.AISEC_ADMIN_TOKEN = "secret-admin-tok"
    try:
        with TestClient(app) as client:
            assert client.get("/health").status_code == 200
            assert client.get("/api/scans").status_code == 401
            assert client.get("/api/scans", headers={"X-AISec-Token": "wrong"}).status_code == 401
            assert client.get("/api/scans", headers={"X-AISec-Token": "secret-admin-tok"}).status_code == 200
    finally:
        settings.AISEC_ADMIN_TOKEN = orig


def test_alembic_upgrade_sqlite(tmp_path):
    import subprocess
    import sys

    db_path = tmp_path / "alembic_test.db"
    env = os.environ.copy()
    env["DATABASE_URL"] = f"sqlite+aiosqlite:///{db_path.as_posix()}"
    proc = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=str(Path(__file__).resolve().parents[1]),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert db_path.exists()


def test_proxy_status_endpoint():
    with TestClient(app) as client:
        resp = client.get("/api/proxy/status")
        assert resp.status_code == 200
        body = resp.json()
        assert "online" in body
        assert body["proxy_port"] == 17488


def test_secret_vault_refuses_missing_or_placeholder_key():
    """F-10: the derivable fallback key is gone; weak keys are refused loudly."""
    with pytest.raises(RuntimeError, match="AISEC_ENCRYPTION_KEY"):
        SecretVault(key_material="")
    with pytest.raises(RuntimeError, match="AISEC_ENCRYPTION_KEY"):
        SecretVault(key_material="CHANGE_ME_GENERATE_32_BYTE_BASE64_KEY_HERE")
    SecretVault(key_material="test-master-secret-key-material")


def test_detailed_load_metrics_and_delete_scan_history():
    import time

    db_file = Path("test_aisec.db")
    if db_file.exists():
        db_file.unlink()

    try:
        with TestClient(app) as client:
            start_resp = client.post(
                "/api/scans/start",
                json={
                    "project_name": "Load & Delete Test",
                    "target_url": "http://127.0.0.1:59998",
                    "allowed_scopes": ["127.0.0.1:59998"],
                    "authorization_confirmed": True,
                    "default_secret_mode": "EPHEMERAL",
                    "scan_config": {
                        "enable_zap": False,
                        "enable_sqlmap": False,
                        "enable_k6": True,
                    },
                },
            )
            assert start_resp.status_code == 200
            scan_id = start_resp.json()["id"]

            state = ""
            for _ in range(40):
                state = client.get(f"/api/scans/{scan_id}").json()["state"]
                if state == "SHOW_REPORTING":
                    break
                time.sleep(0.1)
            assert state == "SHOW_REPORTING"

            report = client.get(f"/api/scans/{scan_id}/report").json()
            assert len(report["performance_metrics"]) == 1
            perf = report["performance_metrics"][0]
            assert perf["iterations"] > 0
            assert perf["k6_steps"] == 5
            assert len(perf["step_breakdown"]) == 5
            assert perf["data_received_bytes"] == 245760
            assert "http_req_duration" in perf["timings"]
            assert perf["timings"]["http_req_duration"]["p95"] == 110.0

            # Delete individual scan history
            del_resp = client.delete(f"/api/scans/{scan_id}")
            assert del_resp.status_code == 200
            assert client.get(f"/api/scans/{scan_id}").status_code == 404

            # Test bulk clear endpoint
            clear_resp = client.delete("/api/scans")
            assert clear_resp.status_code == 200
            assert clear_resp.json()["status"] == "cleared"
    finally:
        if db_file.exists():
            db_file.unlink()


def test_deep_recursive_crawl_and_post_auth_url_discovery():
    """Verify single-URL deep crawling across redirects, JS routes, forms, robots/sitemap, and post-login nested URLs."""
    import threading
    import time
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from urllib.parse import parse_qs, urlparse

    class DeepAppHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def do_GET(self):  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)
            auth = self.headers.get("Authorization", "")

            if path == "/":
                self.send_response(302)
                self.send_header("Location", "/portal")
                self.end_headers()
            elif path == "/robots.txt":
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(b"User-agent: *\nDisallow: /hidden-from-robots\n")
            elif path == "/sitemap.xml":
                self.send_response(200)
                self.send_header("Content-Type", "application/xml")
                self.end_headers()
                self.wfile.write(b"<urlset><url><loc>/sitemap-page</loc></url></urlset>")
            elif path == "/hidden-from-robots" or path == "/sitemap-page":
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(b"<html><body>Discovered via metadata</body></html>")
            elif path == "/portal":
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(
                    b'<html><body><img src="/assets/logo.png"><script src="/static/app.js"></script>'
                    b'<a href="/portal/level2">L2</a><a href="/dashboard">Dashboard</a></body></html>'
                )
            elif path == "/static/app.js":
                self.send_response(200)
                self.send_header("Content-Type", "application/javascript")
                self.end_headers()
                self.wfile.write(b'fetch("/api/v1/catalog?cat=all");')
            elif path == "/api/v1/catalog":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"items":[]}')
            elif path == "/portal/level2":
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(
                    b'<html><body><a href="/portal/level3">L3</a>'
                    b'<form action="/search" method="GET"><input name="q" value="hello"></form></body></html>'
                )
            elif path == "/search":
                q_val = (qs.get("q") or [""])[0]
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(f"<html><body>Results for: {q_val}</body></html>".encode("utf-8"))
            elif path == "/portal/level3":
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(b'<html><body><a href="sub/level4">L4</a></body></html>')
            elif path == "/portal/sub/level4":
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(b'<html><body><a href="../level5?item=99">L5</a></body></html>')
            elif path == "/portal/level5":
                self.send_response(500)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(b"<html><body>You have an error in your SQL syntax near '99'</body></html>")
            elif path == "/dashboard":
                if auth == "Bearer deep_auth_token_777":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.end_headers()
                    self.wfile.write(b'<html><body><a href="/admin/panel">Admin Panel</a></body></html>')
                else:
                    self.send_response(401)
                    self.send_header("WWW-Authenticate", "Bearer")
                    self.end_headers()
                    self.wfile.write(b"Unauthorized")
            elif path == "/admin/panel":
                if auth == "Bearer deep_auth_token_777":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.end_headers()
                    self.wfile.write(
                        b'<html><body><a href="/admin/users?role=superadmin">Users</a>'
                        b'<script src="/admin/audit.js"></script></body></html>'
                    )
                else:
                    self.send_response(401)
                    self.end_headers()
            elif path == "/admin/audit.js":
                if auth == "Bearer deep_auth_token_777":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/javascript")
                    self.end_headers()
                    self.wfile.write(b'axios.get("/api/admin/export?format=csv");')
                else:
                    self.send_response(401)
                    self.end_headers()
            elif path == "/admin/users" or path == "/api/admin/export":
                if auth == "Bearer deep_auth_token_777":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'{"ok":true}')
                else:
                    self.send_response(401)
                    self.end_headers()
            else:
                self.send_response(404)
                self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), DeepAppHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    db_file = Path("test_aisec.db")
    if db_file.exists():
        db_file.unlink()

    try:
        base_url = f"http://127.0.0.1:{port}"
        with TestClient(app) as client:
            start_resp = client.post(
                "/api/scans/start",
                json={
                    "project_name": "Deep Crawl Test",
                    "target_url": base_url,
                    "allowed_scopes": [f"127.0.0.1:{port}"],
                    "authorization_confirmed": True,
                    "default_secret_mode": "EPHEMERAL",
                    "scan_config": {
                        "enable_zap": True,
                        "enable_sqlmap": True,
                        "enable_k6": False,
                    },
                },
            )
            assert start_resp.status_code == 200
            scan_id = start_resp.json()["id"]

            state = ""
            for _ in range(150):
                state = client.get(f"/api/scans/{scan_id}").json()["state"]
                if state == "WAITING_CRUCIAL_KEY":
                    break
                time.sleep(0.2)
            assert state == "WAITING_CRUCIAL_KEY"

            res = client.post(
                f"/api/scans/{scan_id}/crucial-key",
                json={
                    "mode": "EPHEMERAL",
                    "skip": False,
                    "credentials": {"bearer_token": "deep_auth_token_777"},
                },
            )
            assert res.status_code == 200

            for _ in range(150):
                state = client.get(f"/api/scans/{scan_id}").json()["state"]
                if state == "SHOW_REPORTING":
                    break
                time.sleep(0.2)
            assert state == "SHOW_REPORTING"

            report = client.get(f"/api/scans/{scan_id}/report").json()
            discovered_urls = {ep["url"] for ep in report["endpoints"]}

            expected_urls = {
                base_url,
                f"{base_url}/portal",
                f"{base_url}/hidden-from-robots",
                f"{base_url}/sitemap-page",
                f"{base_url}/api/v1/catalog?cat=all",
                f"{base_url}/portal/level2",
                f"{base_url}/search?q=hello",
                f"{base_url}/portal/level3",
                f"{base_url}/portal/sub/level4",
                f"{base_url}/portal/level5?item=99",
                f"{base_url}/dashboard",
                f"{base_url}/admin/panel",
                f"{base_url}/admin/users?role=superadmin",
                f"{base_url}/api/admin/export?format=csv",
            }
            for expected in expected_urls:
                assert expected in discovered_urls, f"Missing crawled URL: {expected} in {discovered_urls}"

            # Static image assets must be skipped from crawl budget
            assert f"{base_url}/assets/logo.png" not in discovered_urls

            # Both Phase 1 SQL error / Phase 2 reflection findings and Phase 2 post-auth sqlmap candidates must be recorded
            finding_titles = [f["title"] for f in report["findings"]]
            assert "Database Error Message Disclosure" in finding_titles
            assert any("Unencoded HTML Reflection" in t for t in finding_titles)
            assert report["summary"]["sqlmap_candidates"] >= 4
    finally:
        server.shutdown()
        server.server_close()
        if db_file.exists():
            db_file.unlink()


def test_playwright_browser_hover_click_and_ui_login_discovery():
    """Verify real headless browser hover-revealed links, button-click SPA routes/XHR, and UI login -> post-login buttons."""
    import threading
    import time
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from urllib.parse import urlparse

    class SpaAppHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def _is_authed(self) -> bool:
            cookie = self.headers.get("Cookie", "")
            auth = self.headers.get("Authorization", "")
            return "sid=browser_cookie_555" in cookie or "spa_jwt_browser_555" in auth

        def do_GET(self):  # noqa: N802
            path = urlparse(self.path).path
            if path == "/":
                html_doc = """<!doctype html><html><body>
                  <nav><button id="menu-hover" aria-haspopup="true">Hover Menu</button><div id="hover-slot"></div></nav>
                  <button id="btn-reports">Open Reports</button>
                  <a href="/login">Sign In Page</a>
                  <script>
                    document.getElementById('menu-hover').addEventListener('mouseenter', () => {
                      document.getElementById('hover-slot').innerHTML = '<a href="/hover-secret">Hover Secret</a>';
                    });
                    document.getElementById('btn-reports').addEventListener('click', () => {
                      history.pushState({}, '', '/spa/reports');
                      fetch('/api/reports?type=public');
                    });
                  </script>
                </body></html>"""
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(html_doc.encode("utf-8"))
            elif path in {"/hover-secret", "/spa/reports"}:
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(f"<html><body>Page {path}</body></html>".encode("utf-8"))
            elif path == "/api/reports":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"reports":[1,2]}')
            elif path == "/login":
                login_html = """<!doctype html><html><body>
                  <form id="login-form">
                    <input type="text" name="user" />
                    <input type="password" name="pass" />
                    <button type="submit">Sign In</button>
                  </form>
                  <script>
                    document.getElementById('login-form').addEventListener('submit', async (e) => {
                      e.preventDefault();
                      const u = document.querySelector('input[name="user"]').value;
                      const p = document.querySelector('input[name="pass"]').value;
                      const res = await fetch('/auth/browser-session', {
                        method: 'POST',
                        headers: {'Content-Type': 'application/json'},
                        body: JSON.stringify({u, p})
                      });
                      if (res.ok) {
                        const data = await res.json();
                        localStorage.setItem('token', data.token);
                        window.location.href = '/app/home';
                      }
                    });
                  </script>
                </body></html>"""
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(login_html.encode("utf-8"))
            elif path == "/app/home":
                if not self._is_authed():
                    self.send_response(401)
                    self.end_headers()
                    return
                home_html = """<!doctype html><html><body>
                  <h1>Authenticated Home</h1>
                  <button id="go-admin">Go Admin</button>
                  <script>
                    document.getElementById('go-admin').addEventListener('click', () => {
                      window.location.href = '/app/admin';
                    });
                  </script>
                </body></html>"""
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(home_html.encode("utf-8"))
            elif path == "/app/admin":
                if not self._is_authed():
                    self.send_response(401)
                    self.end_headers()
                    return
                admin_html = """<!doctype html><html><body>
                  <button id="admin-hover">Admin Dropdown</button>
                  <div id="admin-slot"></div>
                  <script>
                    document.getElementById('admin-hover').addEventListener('mouseenter', () => {
                      document.getElementById('admin-slot').innerHTML = '<a href="/app/admin/users?role=root">Root Users</a>';
                    });
                  </script>
                </body></html>"""
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(admin_html.encode("utf-8"))
            elif path == "/app/admin/users":
                if not self._is_authed():
                    self.send_response(401)
                    self.end_headers()
                    return
                users_html = """<!doctype html><html><body>
                  <script>fetch('/api/internal/audit?level=full');</script>
                  <div>Root Users List</div>
                </body></html>"""
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(users_html.encode("utf-8"))
            elif path == "/api/internal/audit":
                if not self._is_authed():
                    self.send_response(401)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"audit":"ok"}')
            else:
                self.send_response(404)
                self.end_headers()

        def do_POST(self):  # noqa: N802
            path = urlparse(self.path).path
            if path == "/auth/browser-session":
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                if body.get("u") == "browser_admin" and body.get("p") == "BrowserPass!99":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Set-Cookie", "sid=browser_cookie_555; Path=/")
                    self.end_headers()
                    self.wfile.write(json.dumps({"token": "spa_jwt_browser_555"}).encode("utf-8"))
                    return
                self.send_response(401)
                self.end_headers()
            else:
                self.send_response(405)
                self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), SpaAppHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    db_file = Path("test_aisec.db")
    if db_file.exists():
        db_file.unlink()

    try:
        base_url = f"http://127.0.0.1:{port}"
        with TestClient(app) as client:
            start_resp = client.post(
                "/api/scans/start",
                json={
                    "project_name": "Playwright SPA Test",
                    "target_url": base_url,
                    "allowed_scopes": [f"127.0.0.1:{port}"],
                    "authorization_confirmed": True,
                    "default_secret_mode": "EPHEMERAL",
                    "scan_config": {
                        "enable_zap": True,
                        "enable_deep_crawl": True,
                        "enable_browser_crawl": True,
                        "enable_sqlmap": True,
                        "enable_k6": False,
                    },
                },
            )
            assert start_resp.status_code == 200
            scan_id = start_resp.json()["id"]

            state = ""
            for _ in range(200):
                state = client.get(f"/api/scans/{scan_id}").json()["state"]
                if state in {"WAITING_CRUCIAL_KEY", "FAILED", "SHOW_REPORTING"}:
                    break
                time.sleep(0.25)
            assert state == "WAITING_CRUCIAL_KEY"

            # Submit username/password pointing at HTML /login SPA page (HTTP POST returns 405 -> Playwright UI login takes over)
            res = client.post(
                f"/api/scans/{scan_id}/crucial-key",
                json={
                    "mode": "EPHEMERAL",
                    "skip": False,
                    "credentials": {
                        "username": "browser_admin",
                        "password": "BrowserPass!99",
                        "login_endpoint": f"{base_url}/login",
                    },
                },
            )
            assert res.status_code == 200

            for _ in range(240):
                state = client.get(f"/api/scans/{scan_id}").json()["state"]
                if state in {"SHOW_REPORTING", "FAILED"}:
                    break
                time.sleep(0.25)
            assert state == "SHOW_REPORTING"

            logs_text = client.get(f"/api/scans/{scan_id}/logs").text
            assert "Playwright browser UI login succeeded" in logs_text
            assert "BrowserPass!99" not in logs_text
            assert "spa_jwt_browser_555" not in logs_text
            assert "browser_cookie_555" not in logs_text

            report = client.get(f"/api/scans/{scan_id}/report").json()
            discovered_urls = {ep["url"] for ep in report["endpoints"]}
            for expected in [
                f"{base_url}/hover-secret",
                f"{base_url}/spa/reports",
                f"{base_url}/api/reports?type=public",
                f"{base_url}/app/home",
                f"{base_url}/app/admin",
                f"{base_url}/app/admin/users?role=root",
                f"{base_url}/api/internal/audit?level=full",
            ]:
                assert expected in discovered_urls, f"Playwright missed {expected} in {discovered_urls}"
            assert report["summary"]["sqlmap_candidates"] >= 3
    finally:
        server.shutdown()
        server.server_close()
        if db_file.exists():
            db_file.unlink()


def test_settings_redaction_toggle_affects_scan_and_repeater():
    """Verify redact_sensitive_data setting toggles ***REDACTED*** masking in scans and Repeater."""
    import threading
    import time
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class SecretEchoHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def do_GET(self):  # noqa: N802
            auth = self.headers.get("Authorization", "")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Set-Cookie", "session=raw_cookie_secret_42; HttpOnly")
            self.end_headers()
            self.wfile.write(json.dumps({"echo_auth": auth, "token": "raw_body_token_42"}).encode("utf-8"))

    server = ThreadingHTTPServer(("127.0.0.1", 0), SecretEchoHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    db_file = Path("test_aisec.db")
    if db_file.exists():
        db_file.unlink()

    try:
        base_url = f"http://127.0.0.1:{port}"
        with TestClient(app) as client:
            # Default setting must redact sensitive data
            s_get = client.get("/api/settings")
            assert s_get.status_code == 200
            assert s_get.json()["redact_sensitive_data"] is True

            rep_redacted = client.post(
                "/api/tools/repeater",
                json={
                    "method": "GET",
                    "url": base_url,
                    "headers": {"Authorization": "Bearer visible_test_tok_99"},
                    "body": "",
                },
            )
            assert rep_redacted.status_code == 200
            assert "visible_test_tok_99" not in rep_redacted.json()["body"]
            assert REDACTED_MARKER in rep_redacted.json()["body"]

            # Disable redaction in settings
            s_put = client.put("/api/settings", json={"redact_sensitive_data": False})
            assert s_put.status_code == 200
            assert s_put.json()["redact_sensitive_data"] is False

            rep_raw = client.post(
                "/api/tools/repeater",
                json={
                    "method": "GET",
                    "url": base_url,
                    "headers": {"Authorization": "Bearer visible_test_tok_99"},
                    "body": "",
                },
            )
            assert rep_raw.status_code == 200
            assert "visible_test_tok_99" in rep_raw.json()["body"]
            assert "raw_cookie_secret_42" in json.dumps(rep_raw.json()["headers"])

            # Verify scan pipeline respects redact_sensitive_data=False
            har_payload = json.dumps(
                {
                    "log": {
                        "entries": [
                            {
                                "time": 5,
                                "request": {
                                    "method": "GET",
                                    "url": f"{base_url}/api/profile",
                                    "headers": [{"name": "Authorization", "value": "Bearer har_secret_tok_55"}],
                                },
                                "response": {
                                    "status": 200,
                                    "headers": [{"name": "Content-Type", "value": "application/json"}],
                                    "content": {"text": '{"token":"har_secret_tok_55"}'},
                                },
                            }
                        ]
                    }
                }
            )
            start_resp = client.post(
                "/api/scans/start",
                json={
                    "project_name": "Unredacted Scan Test",
                    "target_url": base_url,
                    "allowed_scopes": [f"127.0.0.1:{port}"],
                    "authorization_confirmed": True,
                    "scan_config": {
                        "enable_zap": False,
                        "enable_sqlmap": False,
                        "enable_k6": False,
                        "burp_import_har": har_payload,
                    },
                },
            )
            assert start_resp.status_code == 200
            scan_id = start_resp.json()["id"]

            state = ""
            for _ in range(50):
                state = client.get(f"/api/scans/{scan_id}").json()["state"]
                if state == "SHOW_REPORTING":
                    break
                time.sleep(0.1)
            assert state == "SHOW_REPORTING"

            report = client.get(f"/api/scans/{scan_id}/report").json()
            assert "har_secret_tok_55" in json.dumps(report["endpoints"])

            # Verify partial AI model override preserves Settings ai_base_url when exporting
            client.put("/api/settings", json={"ai_base_url": "http://127.0.0.1:59996/v1", "ai_model": "llama3.1"})
            partial_exp = client.post(
                f"/api/scans/{scan_id}/export",
                json={"format": "markdown", "language": "en", "ai": {"model": "custom-model-v2"}},
            )
            assert partial_exp.status_code == 200
            assert "http://127.0.0.1:59996/v1" in partial_exp.json()["content_markdown"]

            # Restore default redaction setting
            s_restore = client.put("/api/settings", json={"redact_sensitive_data": True})
            assert s_restore.status_code == 200
            assert s_restore.json()["redact_sensitive_data"] is True
    finally:
        server.shutdown()
        server.server_close()
        if db_file.exists():
            db_file.unlink()


@pytest.mark.asyncio
async def test_k6_step_ramp_and_breaking_point_reporting(monkeypatch):
    """Verify 1000 VUs / 20 steps calculation, Step 18 breaking-point detection, and report rendering."""
    from app.ai.report_builder import ReportBuilder
    from app.runners.k6_runner import K6Runner, build_k6_script, compute_k6_stages

    stages = compute_k6_stages(max_vus=1000, duration_seconds=60, steps=20)
    assert len(stages) == 20
    assert stages[0]["target_vus"] == 50
    assert stages[17]["target_vus"] == 900
    assert stages[-1]["target_vus"] == 1000
    assert sum(s["duration_seconds"] for s in stages) == 60

    js = build_k6_script(["http://127.0.0.1:17430"], vus=1000, duration_seconds=60, steps=20)
    assert "STEP_COUNT = 20" in js
    assert "{ duration: '3s', target: 900 }" in js

    mock_metrics = {
        "http_reqs": {"values": {"count": 12000, "rate": 200.0}},
        "iterations": {"values": {"count": 12000, "rate": 200.0}},
        "http_req_duration": {"values": {"avg": 310.0, "p(95)": 2450.0}},
        "http_req_failed": {"values": {"rate": 0.12}},
        "rate_limited_429": {"values": {"count": 45}},
        "vus_max": {"values": {"max": 1000}},
    }
    for st in stages:
        i = st["step"]
        if i < 18:
            mock_metrics[f"step_{i}_reqs"] = {"values": {"count": st["target_vus"] * 2}}
            mock_metrics[f"step_{i}_errors"] = {"values": {"count": 0}}
            mock_metrics[f"step_{i}_failed"] = {"values": {"rate": 0.0}}
            mock_metrics[f"step_{i}_duration"] = {"values": {"avg": 40.0 + i, "p(95)": 120.0 + i * 5}}
        else:
            errs = int(st["target_vus"] * 0.7)
            mock_metrics[f"step_{i}_reqs"] = {"values": {"count": st["target_vus"] * 2}}
            mock_metrics[f"step_{i}_errors"] = {"values": {"count": errs}}
            mock_metrics[f"step_{i}_failed"] = {"values": {"rate": 0.35}}
            mock_metrics[f"step_{i}_duration"] = {"values": {"avg": 900.0, "p(95)": 2600.0}}

    runner = K6Runner(redactor=LogRedactor())

    async def fake_execute(mode, service_url, runner_token, script_js, timeout_seconds, stages=None, gomaxprocs=None):
        return {
            "exit_code": 99,
            "stdout": "thresholds failed at step 18",
            "stderr": "",
            "summary": {"metrics": mock_metrics},
        }

    monkeypatch.setattr(runner, "_execute", fake_execute)
    guard = ScopeGuard(target_url="http://127.0.0.1:17430", authorization_confirmed=True)
    res = await runner.run(
        scope_guard=guard,
        targets=[{"method": "GET", "url": "http://127.0.0.1:17430"}],
        vus=1000,
        duration_seconds=60,
        steps=20,
    )
    assert len(res.metrics) == 1
    m = res.metrics[0]
    assert m["k6_steps"] == 20
    assert m["breaking_point_step"] == 18
    assert m["breaking_point_vus"] == 900
    assert m["max_safe_vus"] == 850
    assert len(m["step_breakdown"]) == 20
    assert m["step_breakdown"][16]["status"] == "OK"
    assert m["step_breakdown"][17]["status"] == "DOWN"
    assert any("Step 18/20" in f["title"] and "900" in f["title"] for f in res.findings)

    md = ReportBuilder._deterministic_fallback(
        data={
            "scan_id": "scan_k6_bp",
            "target": "http://127.0.0.1:17430",
            "generated_at": "2026-12-10T00:00:00Z",
            "summary": {"performance_score": "degraded_under_load"},
            "findings": res.findings,
            "performance_metrics": res.metrics,
        },
        sections=["Executive Summary"],
        lang="en",
        ai_note="offline",
    )
    assert "Step 18/20 @ 900 VUs" in md
    assert "Step-by-Step Load Ladder" in md


@pytest.mark.asyncio
async def test_logic_router_and_fast_inject_get_put_json():
    """Verify Playwright-style GET/PUT JSON/query/path vectors are routed and probed concurrently."""
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from urllib.parse import parse_qs, urlparse
    from app.runners.base_runner import RunnerResult
    from app.runners.sqlmap_runner import SqlmapRunner

    class VulnApp(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def do_GET(self):  # noqa: N802
            parsed = urlparse(self.path)
            if parsed.path == "/api/items":
                q = parse_qs(parsed.query).get("id", [""])[0]
                if "'" in q:
                    self.send_response(500)
                    self.end_headers()
                    self.wfile.write(b"sqlite3.OperationalError: unrecognized token")
                    return
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"item":"ok"}')
                return
            self.send_response(404)
            self.end_headers()

        def do_PUT(self):  # noqa: N802
            parsed = urlparse(self.path)
            if parsed.path == "/api/profile/7":
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length).decode("utf-8", errors="ignore")
                if "'" in raw:
                    self.send_response(500)
                    self.end_headers()
                    self.wfile.write(b"You have an error in your SQL syntax near bio")
                    return
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"updated":true}')
                return
            self.send_response(404)
            self.end_headers()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), VulnApp)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    try:
        base = f"http://127.0.0.1:{port}"
        guard = ScopeGuard(target_url=base, authorization_confirmed=True)
        router = LogicRouter(guard)
        candidates = [
            EndpointCandidate(method="GET", url=f"{base}/api/items?id=1", status_code=200),
            EndpointCandidate(
                method="PUT",
                url=f"{base}/api/profile/7",
                status_code=200,
                request_headers={"Content-Type": "application/json"},
                request_body='{"bio":"hello"}',
            ),
        ]
        routed = router.classify_endpoints(candidates)
        assert len(routed["sqlmap_targets"]) == 2
        assert any(t.method == "PUT" for t in routed["sqlmap_targets"])

        runner = SqlmapRunner(redactor=LogRedactor())
        findings = await runner._run_python_fast_inject(
            targets=[
                {
                    "method": ep.method,
                    "url": ep.url,
                    "request_body": ep.request_body,
                    "request_headers": ep.request_headers,
                }
                for ep in routed["sqlmap_targets"]
            ],
            auth_headers=None,
            cookie=None,
            result=RunnerResult(source_tool="sqlmap"),
        )
        endpoints_hit = {f["endpoint"] for f in findings}
        assert f"GET {base}/api/items?id=1" in endpoints_hit
        assert f"PUT {base}/api/profile/7" in endpoints_hit
    finally:
        srv.shutdown()
        srv.server_close()


def test_clear_saved_projects_and_credentials():
    """Verify deleting individual project entries and clearing all projects & persistent credentials."""
    import time

    db_file = Path("test_aisec.db")
    if db_file.exists():
        db_file.unlink()

    try:
        with TestClient(app) as client:
            for idx, port in enumerate([59991, 59992]):
                resp = client.post(
                    "/api/scans/start",
                    json={
                        "project_name": f"Proj Clear {idx}",
                        "target_url": f"http://127.0.0.1:{port}",
                        "allowed_scopes": [f"127.0.0.1:{port}"],
                        "authorization_confirmed": True,
                        "scan_config": {"enable_zap": False, "enable_sqlmap": False, "enable_k6": False},
                    },
                )
                assert resp.status_code == 200
                sid = resp.json()["id"]
                for _ in range(30):
                    if client.get(f"/api/scans/{sid}").json()["state"] == "SHOW_REPORTING":
                        break
                    time.sleep(0.05)

            projects = client.get("/api/projects").json()
            assert len(projects) >= 2

            # Delete individual project
            del_one = client.delete(f"/api/projects/{projects[0]['id']}")
            assert del_one.status_code == 200
            remaining = client.get("/api/projects").json()
            assert all(p["id"] != projects[0]["id"] for p in remaining)

            # Clear all projects & credentials
            clear_all = client.delete("/api/projects")
            assert clear_all.status_code == 200
            assert clear_all.json()["status"] == "cleared"
            assert client.get("/api/projects").json() == []
    finally:
        if db_file.exists():
            db_file.unlink()


def test_sanitize_pg_nul_bytes_and_normalizer():
    """Verify NUL (0x00) bytes and invalid UTF-8 surrogates are stripped even when redaction is disabled."""
    from app.core.security import sanitize_pg_obj

    redactor = LogRedactor(enabled=False)
    normalizer = ReportNormalizer(redactor=redactor)

    dirty_endpoints = [
        {
            "source_tool": "zap",
            "method": "GET",
            "url": "https://example.com/manifest\x00.webmanifest",
            "status_code": 200,
            "latency_ms": 10,
            "request_headers": {"x-custom\x00": "val\x00ue"},
            "request_body": "a=1\x00&b=2",
            "response_headers": {"content-type": "application/octet-stream\x00"},
            "response_snippet": "\x00\x01PNG\x00binary",
            "tags": ["zap_deep_crawl\x00"],
        }
    ]
    dirty_findings = [
        {
            "source_tool": "zap",
            "category": "Test\x00Cat",
            "severity": "INFO",
            "title": "Title\x00Clean",
            "endpoint": "https://example.com/\x00test",
            "parameter": "q\x00",
            "description": "Desc\x00",
            "remediation": "Fix\x00",
            "evidence": {"raw\x00": "x\x00y"},
            "raw_tool_output": "raw\x00out",
        }
    ]
    report = normalizer.build_unified_report(
        scan_id="scan_nul_test",
        target_url="https://example.com/\x00",
        raw_findings=dirty_findings,
        raw_endpoints=dirty_endpoints,
        raw_metrics=[],
        errors=["Err\x00msg"],
    )
    dumped = json.dumps(sanitize_pg_obj(report.model_dump(mode="json")))
    assert "\\u0000" not in dumped
    assert "\x00" not in dumped


@pytest.mark.asyncio
async def test_cancel_scan_stops_running_task_cleanly():
    """Verify signal_scan_cancel immediately cancels a watched running scan task cleanly."""
    from app.orchestrator.cancellation import clear_local_cancel_flag, run_with_cancellation_watch, signal_scan_cancel

    cancelled_cleaned_up = False

    async def slow_scan(scan_id: str) -> None:
        nonlocal cancelled_cleaned_up
        try:
            await asyncio.sleep(60)
        except asyncio.CancelledError:
            cancelled_cleaned_up = True
            raise

    scan_id = "scan_cancel_watch_test"
    clear_local_cancel_flag(scan_id)
    runner_task = asyncio.create_task(run_with_cancellation_watch(scan_id, slow_scan))
    await asyncio.sleep(0.05)
    await signal_scan_cancel(scan_id)
    await asyncio.wait_for(runner_task, timeout=2.0)
    clear_local_cancel_flag(scan_id)
    assert cancelled_cleaned_up is True


def test_cpu_governor_90_percent_and_gpu_profile(monkeypatch):
    """Verify CpuGovernor respects 90% ceiling and gpu_accel builds Intel/NVIDIA/AMD profiles safely."""
    from app.core import gpu_accel
    from app.core.cpu_guard import CpuGovernor

    monkeypatch.setattr("os.cpu_count", lambda: 8)
    gov = CpuGovernor(max_cpu_percent=90)
    assert gov.max_workers() == 7
    assert gov.clamp_concurrency(requested=20) == 14

    intel_hw = {
        "available": True,
        "vendor": "Intel",
        "device_name": "Intel(R) Iris(R) Xe Graphics",
        "dri_render_nodes": ["/dev/dri/renderD128"],
        "nvidia_nodes": [],
    }
    monkeypatch.setattr(gpu_accel, "detect_gpu_hardware", lambda refresh=False: dict(intel_hw))

    auto_profile = gpu_accel.build_chromium_launch_profile("auto")
    assert auto_profile["use_gpu"] is True
    assert "--disable-gpu" not in auto_profile["args"]
    assert "--disable-gpu" in auto_profile["cpu_fallback_args"]

    cpu_profile = gpu_accel.build_chromium_launch_profile("cpu")
    assert cpu_profile["use_gpu"] is False
    assert "--disable-gpu" in cpu_profile["args"]


@pytest.mark.asyncio
async def test_zap_stop_all_scans_invokes_spider_ajax_and_ascan():
    """Verify ZapRunner.stop_all_scans calls ZAP stop APIs for spider, ajaxSpider, and ascan."""
    from app.core.security import LogRedactor
    from app.runners.zap_runner import ZapRunner

    called_urls: list[str] = []

    class FakeClient:
        async def get(self, url, params=None, timeout=2.0):
            called_urls.append(url)
            return None

    runner = ZapRunner(redactor=LogRedactor(), max_cpu_percent=90)
    await runner.stop_all_scans(client=FakeClient())  # type: ignore[arg-type]

    assert any(u.endswith("/JSON/spider/action/stopAllScans/") for u in called_urls)
    assert any(u.endswith("/JSON/ajaxSpider/action/stop/") for u in called_urls)
    assert any(u.endswith("/JSON/ascan/action/stopAllScans/") for u in called_urls)


@pytest.mark.asyncio
async def test_system_resources_and_settings_cpu_gpu_roundtrip(tmp_path):
    """Verify /api/system/resources and PUT /api/settings persist max_cpu_percent and gpu_mode."""
    import httpx
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    from app.db.session import Base
    from app.main import app, get_db

    test_engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path}/resources_test.db", future=True)
    test_session_maker = async_sessionmaker(test_engine, expire_on_commit=False)

    async with test_engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async def override_get_db():
        async with test_session_maker() as s:
            yield s

    app.dependency_overrides[get_db] = override_get_db
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            res = await client.get("/api/system/resources")
            assert res.status_code == 200
            body = res.json()
            assert body["max_cpu_percent"] == 90
            assert body["gpu_mode"] == "auto"
            assert body["cpu_count"] >= 1
            assert "gpu" in body and "available" in body["gpu"]

            upd = await client.put("/api/settings", json={"max_cpu_percent": 80, "gpu_mode": "gpu"})
            assert upd.status_code == 200
            upd_body = upd.json()
            assert upd_body["max_cpu_percent"] == 80
            assert upd_body["gpu_mode"] == "gpu"

            res2 = await client.get("/api/system/resources")
            assert res2.status_code == 200
            assert res2.json()["max_cpu_percent"] == 80
            assert res2.json()["gpu_mode"] == "gpu"
    finally:
        app.dependency_overrides.clear()
        await test_engine.dispose()


@pytest.mark.asyncio
async def test_manifest_download_skip_and_infra_telemetry_exclusion():
    """Verify .webmanifest / download triggers don't pollute browser errors and /cdn-cgi/ is skipped by LogicRouter."""
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    from app.core.scope_guard import ScopeGuard
    from app.core.security import LogRedactor
    from app.orchestrator.logic_router import EndpointCandidate, LogicRouter
    from app.runners.browser_crawler import PlaywrightBrowserCrawler
    from app.runners.crawler import is_skippable_static_url

    assert is_skippable_static_url("https://example.com/manifest.webmanifest") is True

    guard = ScopeGuard(target_url="https://example.com", authorization_confirmed=True)
    router = LogicRouter(guard)
    assert router.is_get_data_candidate(
        EndpointCandidate(
            method="POST",
            url="https://example.com/cdn-cgi/rum?req=1",
            request_body='{"memory":{}}',
        )
    ) is False

    class DownloadHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def do_GET(self):  # noqa: N802
            if self.path == "/":
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(
                    b'<html><head><link rel="manifest" href="/manifest.webmanifest"></head>'
                    b'<body><a href="/export-bin">Download</a></body></html>'
                )
            elif self.path == "/manifest.webmanifest":
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.end_headers()
                self.wfile.write(b'{"name":"demo"}')
            elif self.path == "/export-bin":
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Disposition", 'attachment; filename="data.bin"')
                self.end_headers()
                self.wfile.write(b"\x00\x01\x02")
            else:
                self.send_response(404)
                self.end_headers()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), DownloadHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        local_guard = ScopeGuard(target_url=f"http://127.0.0.1:{port}", authorization_confirmed=True)
        crawler = PlaywrightBrowserCrawler(scope_guard=local_guard, redactor=LogRedactor())
        res = await crawler.crawl(seed_urls=[f"http://127.0.0.1:{port}/", f"http://127.0.0.1:{port}/manifest.webmanifest"], max_pages=10)
        assert not any("Download is starting" in err for err in res.errors)
        assert not any("manifest.webmanifest" in err for err in res.errors)
    finally:
        srv.shutdown()
        srv.server_close()


@pytest.mark.asyncio
async def test_k6_per_url_metrics_4xx_consistency_and_zero_req_guard(monkeypatch):
    """Verify per-URL metrics isolation, service_error_rate vs 4xx consistency, and 0-req -> NO_DATA / max_safe_vus=0."""
    from app.core.scope_guard import ScopeGuard
    from app.core.security import LogRedactor
    from app.orchestrator.logic_router import EndpointCandidate, LogicRouter
    from app.orchestrator.normalizer import ReportNormalizer
    from app.runners.k6_runner import K6Runner, _classify_step_status, build_k6_script

    assert _classify_step_status(0, 0.0, 0.0) == "NO_DATA"

    # select_k6_targets must skip /robots.txt and /cdn-cgi/* in favor of real app/API endpoints
    guard = ScopeGuard(target_url="https://example.com", authorization_confirmed=True)
    router = LogicRouter(guard)
    chosen = router.select_k6_targets(
        [
            EndpointCandidate(method="GET", url="https://example.com/robots.txt", status_code=200),
            EndpointCandidate(method="GET", url="https://example.com/cdn-cgi/trace", status_code=200),
            EndpointCandidate(method="GET", url="https://example.com/api/items?q=1", status_code=200, tags=["get_data"]),
            EndpointCandidate(method="GET", url="https://example.com/login", status_code=200),
        ],
        limit=5,
    )
    chosen_urls = [c.url for c in chosen]
    assert "https://example.com/robots.txt" not in chosen_urls
    assert "https://example.com/cdn-cgi/trace" not in chosen_urls
    assert chosen_urls[0] == "https://example.com/api/items?q=1"

    script = build_k6_script(["https://example.com/a", "https://example.com/b"], vus=20, duration_seconds=10, steps=2)
    assert "service_error_rate" in script
    assert "URL_COUNT = 2" in script and "url_${u}_reqs" in script

    # Multi-URL run with 401/404 responses on URL #1 (http_req_failed=0.50, service_error_rate=0.0)
    runner = K6Runner(redactor=LogRedactor())

    async def fake_multi_exec(mode, service_url, runner_token, script_js, timeout_seconds, stages=None, gomaxprocs=None):
        return {
            "exit_code": 0,
            "stdout": "",
            "stderr": "",
            "summary": {
                "metrics": {
                    "http_reqs": {"values": {"count": 200, "rate": 20.0}},
                    "iterations": {"values": {"count": 100, "rate": 10.0}},
                    "http_req_duration": {"values": {"avg": 50.0, "p(95)": 120.0}},
                    "http_req_failed": {"values": {"rate": 0.50}},
                    "service_error_rate": {"values": {"rate": 0.0}},
                    "rate_limited_429": {"values": {"count": 0}},
                    "url_0_reqs": {"values": {"count": 100}},
                    "url_0_failed": {"values": {"rate": 0.0}},
                    "url_0_duration": {"values": {"avg": 30.0, "p(95)": 60.0}},
                    "url_0_429": {"values": {"count": 0}},
                    "url_1_reqs": {"values": {"count": 100}},
                    "url_1_failed": {"values": {"rate": 0.0}},
                    "url_1_duration": {"values": {"avg": 70.0, "p(95)": 160.0}},
                    "url_1_429": {"values": {"count": 0}},
                    "step_1_reqs": {"values": {"count": 100}},
                    "step_1_errors": {"values": {"count": 0}},
                    "step_1_failed": {"values": {"rate": 0.0}},
                    "step_1_duration": {"values": {"avg": 45.0, "p(95)": 110.0}},
                    "step_2_reqs": {"values": {"count": 100}},
                    "step_2_errors": {"values": {"count": 0}},
                    "step_2_failed": {"values": {"rate": 0.0}},
                    "step_2_duration": {"values": {"avg": 55.0, "p(95)": 130.0}},
                }
            },
        }

    monkeypatch.setattr(runner, "_execute", fake_multi_exec)
    res_multi = await runner.run(
        scope_guard=guard,
        targets=[{"method": "GET", "url": "https://example.com/a"}, {"method": "GET", "url": "https://example.com/b"}],
        vus=20,
        duration_seconds=10,
        steps=2,
    )
    assert len(res_multi.metrics) == 2
    assert res_multi.metrics[0]["thresholds_passed"] is True
    assert res_multi.metrics[0]["error_rate_percent"] == 0.0
    assert res_multi.metrics[0]["p95_latency_ms"] == 60.0
    assert res_multi.metrics[1]["p95_latency_ms"] == 160.0
    assert len(res_multi.metrics[0]["step_breakdown"]) == 2
    assert res_multi.metrics[1]["step_breakdown"] == []

    # 0-request failure must report max_safe_vus=0, thresholds_passed=False, and NO_DATA steps
    async def fake_zero_exec(mode, service_url, runner_token, script_js, timeout_seconds, stages=None, gomaxprocs=None):
        return {"exit_code": -1, "stdout": "", "stderr": "connection refused", "summary": {"metrics": {}}}

    monkeypatch.setattr(runner, "_execute", fake_zero_exec)
    res_zero = await runner.run(scope_guard=guard, targets=[{"method": "GET", "url": "https://example.com/a"}], vus=100, duration_seconds=10, steps=2)
    assert res_zero.metrics[0]["max_safe_vus"] == 0
    assert res_zero.metrics[0]["thresholds_passed"] is False
    assert all(s["status"] == "NO_DATA" for s in res_zero.metrics[0]["step_breakdown"])
    rep_zero = ReportNormalizer(redactor=LogRedactor()).build_unified_report(
        scan_id="scan_zero",
        target_url="https://example.com",
        raw_findings=[],
        raw_endpoints=[],
        raw_metrics=res_zero.metrics,
        errors=[],
    )
    assert rep_zero.summary.performance_score == "no_data"


@pytest.mark.asyncio
async def test_local_ai_probe_catalog_and_pull_validation(tmp_path):
    """Verify /api/ai/local/status detects Ollama version & installed models, and /api/ai/local/pull streams pull progress."""
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    import httpx
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    from app.db.session import Base
    from app.main import app, get_db

    pulled_models: list[str] = []

    class MockOllamaHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def do_GET(self):  # noqa: N802
            if self.path == "/api/version":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"version":"0.5.7"}')
            elif self.path == "/api/tags":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(
                    json.dumps(
                        {
                            "models": [
                                {
                                    "name": "qwen2.5:7b",
                                    "size": 4700000000,
                                    "details": {"family": "qwen2", "parameter_size": "7.6B"},
                                }
                            ]
                        }
                    ).encode("utf-8")
                )
            else:
                self.send_response(404)
                self.end_headers()

        def do_POST(self):  # noqa: N802
            if self.path == "/api/pull":
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                pulled_models.append(body.get("name", ""))
                self.send_response(200)
                self.send_header("Content-Type", "application/x-ndjson")
                self.end_headers()
                lines = [
                    json.dumps({"status": "pulling manifest"}),
                    json.dumps({"status": "downloading digest", "completed": 500, "total": 1000}),
                    json.dumps({"status": "success", "completed": 1000, "total": 1000}),
                ]
                self.wfile.write(("\n".join(lines) + "\n").encode("utf-8"))
            else:
                self.send_response(404)
                self.end_headers()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), MockOllamaHandler)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()

    test_engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path}/local_ai_test.db", future=True)
    test_session_maker = async_sessionmaker(test_engine, expire_on_commit=False)
    async with test_engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async def override_get_db():
        async with test_session_maker() as s:
            yield s

    app.dependency_overrides[get_db] = override_get_db
    try:
        mock_base = f"http://127.0.0.1:{port}/v1"
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            st = await client.get("/api/ai/local/status", params={"base_url": mock_base})
            assert st.status_code == 200
            data = st.json()
            assert data["ollama"]["running"] is True
            assert data["ollama"]["version"] == "0.5.7"
            assert any(m["name"] == "qwen2.5:7b" for m in data["installed_models"])
            cat_map = {c["id"]: c["installed"] for c in data["recommended_models"]}
            assert cat_map["qwen2.5:7b"] is True
            assert cat_map["qwen2.5:3b"] is False

            bad = await client.post("/api/ai/local/pull", json={"model": "invalid model!!", "base_url": mock_base})
            assert bad.status_code == 400

            ok = await client.post("/api/ai/local/pull", json={"model": "qwen2.5:3b", "base_url": mock_base})
            assert ok.status_code == 200
            for _ in range(30):
                await asyncio.sleep(0.05)
                ps = (await client.get("/api/ai/local/pull/status")).json()["pull_state"]
                if not ps["active"]:
                    break
            assert ps["status"] == "success"
            assert ps["percent"] == 100
            assert "qwen2.5:3b" in pulled_models
    finally:
        app.dependency_overrides.clear()
        await test_engine.dispose()
        srv.shutdown()
        srv.server_close()


@pytest.mark.asyncio
async def test_local_ai_terminal_exec_status_clear_and_disable_guard(monkeypatch):
    """Verify No Listed interactive terminal API executes commands, streams output, clears, and obeys kill-switch."""
    import httpx
    from app.core.config import get_settings
    from app.main import app

    monkeypatch.setattr(get_settings(), "AISEC_ENABLE_WEB_TERMINAL", True)
    monkeypatch.setattr(get_settings(), "AISEC_ADMIN_TOKEN", "term-test-token")

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test", headers={"X-AISec-Token": "term-test-token"}
    ) as client:
        cl = await client.post("/api/ai/local/terminal/clear")
        assert cl.status_code == 200

        ex = await client.post("/api/ai/local/terminal/exec", json={"command": "echo AISEC_TERM_HELLO"})
        assert ex.status_code == 200

        st_data = {}
        for _ in range(40):
            await asyncio.sleep(0.05)
            st = await client.get("/api/ai/local/terminal/status")
            assert st.status_code == 200
            st_data = st.json()
            if not st_data["running"]:
                break
        assert st_data["running"] is False
        assert st_data["exit_code"] == 0
        assert "AISEC_TERM_HELLO" in st_data["output"]

        monkeypatch.setattr(get_settings(), "AISEC_ENABLE_WEB_TERMINAL", False)
        blocked = await client.post("/api/ai/local/terminal/exec", json={"command": "echo blocked"})
        assert blocked.status_code == 403


@pytest.mark.asyncio
async def test_local_ai_pull_never_auto_installs_ollama(monkeypatch):
    """Verify pulling a model does not auto-install Ollama when Ollama is absent."""
    import httpx
    from app.core import ai_local
    from app.main import app

    async def fake_probe(_base_url=""):
        return {
            "environment": {"in_docker": False, "platform": "linux", "can_auto_install_runtime": True},
            "ollama": {"installed": False, "running": False, "version": None, "url": None, "openai_base_url": None, "cli_detected": False, "checked_roots": []},
            "installed_models": [],
            "recommended_models": [],
            "pull_state": {},
            "install_state": {},
            "setup_commands": {},
        }

    monkeypatch.setattr(ai_local, "probe_local_ai", fake_probe)
    monkeypatch.setattr("shutil.which", lambda _name: None)

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        res = await client.post(
            "/api/ai/local/pull",
            json={"model": "qwen2.5:7b", "base_url": "http://127.0.0.1:11434/v1"},
        )
        assert res.status_code == 503
        assert "Ollama" in res.json()["detail"]


@pytest.mark.asyncio
async def test_visual_browser_screencast_frames_and_novnc_capabilities(tmp_path):
    """Verify Option 1 (CDP screencast frames), Option 2 (noVNC capability endpoint), and browser_view_mode persistence."""
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    import httpx
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    from app.core.events import event_hub
    from app.core.scope_guard import ScopeGuard
    from app.core.security import LogRedactor
    from app.db.session import Base
    from app.main import app, get_db
    from app.runners.browser_crawler import PlaywrightBrowserCrawler

    class SimplePageHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def do_GET(self):  # noqa: N802
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<!doctype html><html><body><h1>Visual Browser Demo</h1></body></html>")

    srv = ThreadingHTTPServer(("127.0.0.1", 0), SimplePageHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()

    test_engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path}/visual_test.db", future=True)
    test_session_maker = async_sessionmaker(test_engine, expire_on_commit=False)
    async with test_engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async def override_get_db():
        async with test_session_maker() as s:
            yield s

    app.dependency_overrides[get_db] = override_get_db
    try:
        captured: list[dict] = []

        async def _sink(frame: dict) -> None:
            captured.append(frame)
            await event_hub.publish_browser_frame("scan_visual_demo", frame)

        guard = ScopeGuard(target_url=f"http://127.0.0.1:{port}", authorization_confirmed=True)
        crawler = PlaywrightBrowserCrawler(
            scope_guard=guard,
            redactor=LogRedactor(),
            browser_view_mode="screencast",
            frame_sink=_sink,
        )
        await crawler.crawl(max_pages=2)
        assert len(captured) >= 1
        assert captured[0]["mode"] == "screencast"
        assert len(captured[0]["image_b64"]) > 100

        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            f_res = await client.get("/api/scans/scan_visual_demo/browser-frame")
            assert f_res.status_code == 200
            assert f_res.json()["available"] is True
            assert len(f_res.json()["image_b64"]) > 100

            nv = await client.get("/api/browser/novnc/status")
            assert nv.status_code == 200
            assert "installed" in nv.json() and "missing_packages" in nv.json()

            s1 = await client.put("/api/settings", json={"browser_view_mode": "screencast"})
            assert s1.status_code == 200
            assert s1.json()["browser_view_mode"] == "screencast"

            s2 = await client.put("/api/settings", json={"browser_view_mode": "off"})
            assert s2.status_code == 200
            assert s2.json()["browser_view_mode"] == "off"
    finally:
        app.dependency_overrides.clear()
        await test_engine.dispose()
        srv.shutdown()
        srv.server_close()







