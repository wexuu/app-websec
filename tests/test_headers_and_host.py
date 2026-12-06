"""Security headers, caching, host check and error pages."""

import pytest

from app import create_app
from tests.conftest import app_config


@pytest.mark.parametrize("path", ["/", "/login", "/no-such-page"])
def test_security_headers_on_every_page(client, path):
    headers = client.get(path).headers
    assert headers["Strict-Transport-Security"] == "max-age=31536000; includeSubDomains"
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["X-Frame-Options"] == "DENY"
    assert headers["Referrer-Policy"] == "same-origin"
    assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]
    assert headers["Cross-Origin-Resource-Policy"] == "same-origin"
    assert headers["Cross-Origin-Embedder-Policy"] == "require-corp"


def test_csp_is_strict(client):
    csp = client.get("/").headers["Content-Security-Policy"]
    assert "default-src 'none'" in csp
    assert "script-src 'self'" in csp
    assert "style-src 'self'" in csp
    assert "unsafe-inline" not in csp
    assert "unsafe-eval" not in csp


def test_pages_are_never_cached(client):
    assert client.get("/").headers["Cache-Control"] == "no-store"
    assert client.get("/login").headers["Cache-Control"] == "no-store"


def test_static_files_may_be_cached(client):
    response = client.get("/static/style.css")
    assert response.status_code == 200
    assert "no-store" not in response.headers.get("Cache-Control", "")


def host_checked_client():
    app = create_app(app_config(APP_HOST="forum.example.org"))
    return app.test_client()


def test_wrong_host_is_rejected():
    response = host_checked_client().get("/", headers={"Host": "evil.example.com"})
    assert response.status_code == 400
    assert b"Traceback" not in response.data


def test_correct_host_is_accepted():
    response = host_checked_client().get(
        "/login", headers={"Host": "forum.example.org"}
    )
    assert response.status_code == 200


def test_healthz_works_with_any_host():
    response = host_checked_client().get("/healthz", headers={"Host": "10.0.0.5"})
    assert response.status_code == 200


def test_get_cannot_log_out(client):
    # State changes only via POST: GET /logout is not even routed.
    assert client.get("/logout").status_code == 405
