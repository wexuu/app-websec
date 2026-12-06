"""Change password and NUL characters in input."""

import pytest

from tests.helpers import get_csrf_token, login, register, session_cookie

OLD = "correct horse battery"
NEW = "purple elephant dances"


@pytest.fixture
def alice(db_client):
    register(db_client, "alice", OLD)
    login(db_client, "alice", OLD)
    return db_client


def change_password(client, current, new, confirm=None):
    token = get_csrf_token(client, "/account/password")
    return client.post(
        "/account/password",
        data={
            "csrf_token": token,
            "current_password": current,
            "new_password": new,
            "new_password_confirm": new if confirm is None else confirm,
        },
    )


def password_hash(owner_db):
    return owner_db.execute("SELECT password_hash FROM users").fetchone()[
        "password_hash"
    ]


def test_change_password_needs_the_current_password(alice, owner_db):
    before = password_hash(owner_db)
    response = change_password(alice, "wrong current pw", NEW)
    assert b"current password is wrong" in response.data
    assert password_hash(owner_db) == before


def test_new_password_follows_the_policy(alice, owner_db):
    before = password_hash(owner_db)
    assert b"too common" in change_password(alice, OLD, "password123").data
    assert b"at least 8" in change_password(alice, OLD, "short").data
    assert b"do not match" in change_password(alice, OLD, NEW, "other text").data
    assert b"must be different" in change_password(alice, OLD, OLD).data
    assert password_hash(owner_db) == before


def test_change_password_ends_other_sessions_and_rotates_this_one(
    alice, db_app, owner_db, capsys
):
    other_browser = db_app.test_client()
    login(other_browser, "alice", OLD)
    old_token = session_cookie(alice)

    response = change_password(alice, OLD, NEW)
    assert response.headers["Location"].endswith("/account")

    assert session_cookie(alice) != old_token  # rotated
    assert b"Signed in as alice" in alice.get("/").data  # still logged in here
    assert b"Signed in as" not in other_browser.get("/").data  # logged out there
    sessions = owner_db.execute("SELECT count(*) AS n FROM sessions").fetchone()
    assert sessions["n"] == 1

    output = capsys.readouterr().out
    assert '"event": "password_changed"' in output
    assert NEW not in output
    assert OLD not in output


def test_new_password_works_and_old_one_not(alice, db_app):
    change_password(alice, OLD, NEW)
    browser = db_app.test_client()
    assert b"Wrong username or password" in login(browser, "alice", OLD).data
    assert login(browser, "alice", NEW).status_code == 302


def test_wrong_current_password_is_rate_limited(alice):
    for _ in range(5):
        change_password(alice, "wrong guess here", NEW)
    assert change_password(alice, OLD, NEW).status_code == 429


def test_change_password_needs_login(db_client, owner_db):
    register(db_client, "alice", OLD)  # registered, but NOT logged in
    before = password_hash(owner_db)
    token = get_csrf_token(db_client, "/login")  # a valid CSRF token
    response = db_client.post(
        "/account/password",
        data={
            "csrf_token": token,
            "current_password": OLD,
            "new_password": NEW,
            "new_password_confirm": NEW,
        },
    )
    assert response.status_code == 302  # refused by login_required, not by CSRF
    assert response.headers["Location"].endswith("/login")
    assert password_hash(owner_db) == before
    assert db_client.get("/account/password").headers["Location"].endswith("/login")


# --- NUL characters (PostgreSQL cannot store them) --------------------------------


def test_nul_in_login_username_gives_clean_400(db_client, owner_db):
    token = get_csrf_token(db_client, "/login")
    response = db_client.post(
        "/login", data={"csrf_token": token, "username": "al\x00ice", "password": "x"}
    )
    assert response.status_code == 400
    assert b"Traceback" not in response.data
    assert (
        owner_db.execute("SELECT count(*) AS n FROM login_failures").fetchone()["n"]
        == 0
    )


def test_nul_in_any_form_field_gives_400(alice):
    token = get_csrf_token(alice, "/posts/new")
    response = alice.post(
        "/posts/new", data={"csrf_token": token, "title": "ok", "body": "a\x00b"}
    )
    assert response.status_code == 400
    response = alice.post(
        "/posts/new",
        data={"csrf_token": token, "title": "ok", "body": "ok", "x\x00": "y"},
    )
    assert response.status_code == 400


def test_nul_in_password_and_query_string_gives_400(db_client):
    token = get_csrf_token(db_client, "/register")
    response = db_client.post(
        "/register",
        data={
            "csrf_token": token,
            "username": "bob",
            "password": "a\x00long password",
            "password_confirm": "a\x00long password",
        },
    )
    assert response.status_code == 400
    assert db_client.get("/?page=1%00").status_code == 400
