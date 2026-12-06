"""CSRF protection on every state-changing request."""

from tests.helpers import get_csrf_token, login, register, session_cookie


def test_login_without_csrf_token_is_rejected(db_client, capsys):
    register(db_client)
    response = db_client.post(
        "/login", data={"username": "alice", "password": "correct horse battery"}
    )
    assert response.status_code == 400
    assert session_cookie(db_client) is None
    assert '"event": "csrf_failed"' in capsys.readouterr().out


def test_login_with_wrong_csrf_token_is_rejected(db_client):
    register(db_client)
    get_csrf_token(db_client, "/login")
    response = db_client.post(
        "/login",
        data={
            "csrf_token": "forged-token",
            "username": "alice",
            "password": "correct horse battery",
        },
    )
    assert response.status_code == 400
    assert session_cookie(db_client) is None


def test_token_from_another_browser_is_rejected(db_app):
    attacker = db_app.test_client()
    victim = db_app.test_client()
    attacker_token = get_csrf_token(attacker, "/register")
    victim.get("/register")  # victim has its own CSRF cookie
    response = victim.post(
        "/register",
        data={
            "csrf_token": attacker_token,
            "username": "bob",
            "password": "correct horse battery",
            "password_confirm": "correct horse battery",
        },
    )
    assert response.status_code == 400


def test_register_without_csrf_token_creates_no_user(db_client, owner_db):
    response = db_client.post(
        "/register",
        data={
            "username": "bob",
            "password": "correct horse battery",
            "password_confirm": "correct horse battery",
        },
    )
    assert response.status_code == 400
    assert owner_db.execute("SELECT count(*) AS n FROM users").fetchone()["n"] == 0


def test_logout_without_csrf_token_keeps_session(db_client, owner_db):
    register(db_client)
    login(db_client)
    response = db_client.post("/logout", data={})
    assert response.status_code == 400
    assert owner_db.execute("SELECT count(*) AS n FROM sessions").fetchone()["n"] == 1


def test_csrf_token_changes_at_login(db_client):
    register(db_client)
    before = get_csrf_token(db_client, "/login")
    login(db_client)
    after = get_csrf_token(db_client, "/")
    assert before != after
