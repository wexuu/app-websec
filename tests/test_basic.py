import pytest

from app import create_app
from tests.conftest import app_config


def test_home_page(db_client):
    # The home page lists posts, so it needs the database.
    response = db_client.get("/")
    assert response.status_code == 200
    assert b"No posts yet." in response.data


def test_healthz(client):
    response = client.get("/healthz")
    assert response.status_code == 200
    assert response.data == b"ok"


def test_unknown_url_gives_generic_404(client):
    response = client.get("/no-such-page")
    assert response.status_code == 404
    assert b"Page not found" in response.data
    assert b"Traceback" not in response.data


def test_server_error_page_has_no_details():
    app = create_app(app_config())

    @app.route("/boom")
    def boom():
        raise RuntimeError("secret internal detail")

    response = app.test_client().get("/boom")
    assert response.status_code == 500
    assert b"Something went wrong" in response.data
    assert b"secret internal detail" not in response.data
    assert b"Traceback" not in response.data


def test_debug_is_off_by_default():
    assert create_app(app_config()).config["DEBUG"] is False


def test_app_refuses_to_start_without_secret_key(monkeypatch):
    monkeypatch.delenv("SECRET_KEY", raising=False)
    with pytest.raises(RuntimeError):
        create_app()


@pytest.mark.parametrize("path", ["/", "/login", "/register", "/no-such-page"])
def test_pages_have_no_inline_css_or_js(client, path):
    html = client.get(path).data.lower()
    assert b"style=" not in html
    assert b"<style" not in html
    assert b"<script" not in html
    assert b" on" + b"click=" not in html


def test_app_refuses_to_start_without_totp_key():
    with pytest.raises(RuntimeError):
        create_app(app_config(TOTP_ENCRYPTION_KEY=""))
