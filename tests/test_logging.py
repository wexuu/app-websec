"""Security event log: JSON lines, required fields, no secrets."""

import json

from app import create_app
from tests.conftest import app_config
from tests.helpers import login, logout, register, session_cookie

PASSWORD = "very secret passphrase 42"


def events(output):
    """Parse every JSON line printed to stdout."""
    return [json.loads(line) for line in output.splitlines() if line.startswith("{")]


def test_login_failed_line_matches_alert_filter(db_client, capsys):
    login(db_client, "alice", PASSWORD)
    failed = [
        e for e in events(capsys.readouterr().out) if e["event"] == "login_failed"
    ]
    assert len(failed) == 1
    entry = failed[0]
    # The login-failure alert counts jsonPayload.event="login_failed".
    assert entry["severity"] == "WARNING"
    assert entry["username"] == "alice"
    assert entry["client_ip"] == "127.0.0.1"
    assert entry["time"]
    assert entry["path"] == "/login"


def test_all_auth_events_are_logged(db_client, capsys):
    register(db_client, password=PASSWORD)
    login(db_client, password=PASSWORD)
    logout(db_client)
    names = [e["event"] for e in events(capsys.readouterr().out)]
    assert names == ["registration", "login_success", "logout"]


def test_login_success_contains_user(db_client, capsys):
    register(db_client, password=PASSWORD)
    login(db_client, password=PASSWORD)
    success = [
        e for e in events(capsys.readouterr().out) if e["event"] == "login_success"
    ]
    assert success[0]["username"] == "alice"
    assert success[0]["user_id"] == 1
    assert success[0]["severity"] == "INFO"


def test_logs_contain_no_passwords_tokens_or_secret_header(db_client, capsys):
    register(db_client, password=PASSWORD)
    login(db_client, "alice", "wrong " + PASSWORD)
    login(db_client, password=PASSWORD)
    token = session_cookie(db_client)
    db_client.get("/", headers={"x-origin-verify": "cloudflare-shared-secret"})
    logout(db_client)
    output = capsys.readouterr().out
    assert PASSWORD not in output
    assert token not in output
    assert "cloudflare-shared-secret" not in output
    assert "csrf_token" not in output


def test_client_ip_from_cloudflare_header_in_logs(capsys):
    app = create_app(app_config(BEHIND_CLOUDFLARE=True))
    with app.test_request_context("/", headers={"CF-Connecting-IP": "203.0.113.9"}):
        from flask import g

        from app.security_log import log_event

        g.user = None
        log_event("test_event")
    entry = events(capsys.readouterr().out)[0]
    assert entry["client_ip"] == "203.0.113.9"
