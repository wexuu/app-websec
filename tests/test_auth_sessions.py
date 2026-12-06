"""Registration, login, logout and server-side sessions."""

import hashlib

from psycopg.conninfo import make_conninfo

from app import db, manage
from tests.helpers import login, logout, register, session_cookie


def token_hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def test_no_default_accounts_after_a_fresh_migration(database_urls):
    # Migrate a brand-new, empty database and look at what it contains.
    # (The other tests empty the tables first, so they cannot prove this.)
    with db.connect(database_urls["owner"]) as conn:
        conn.execute("DROP DATABASE IF EXISTS forum_fresh_test")
        conn.execute("CREATE DATABASE forum_fresh_test")
    fresh_url = make_conninfo(database_urls["owner"], dbname="forum_fresh_test")
    try:
        with db.connect(fresh_url) as conn:
            manage.migrate(conn, "forum_fresh_test_app", "freshtestpassword")
            users = conn.execute("SELECT count(*) AS n FROM users").fetchone()
            assert users["n"] == 0
    finally:
        with db.connect(database_urls["owner"]) as conn:
            conn.execute("DROP DATABASE forum_fresh_test")
            conn.execute("DROP ROLE IF EXISTS forum_fresh_test_app")


def test_common_default_logins_do_not_work(db_client):
    for username, password in [("admin", "admin"), ("test", "test")]:
        response = login(db_client, username, password)
        assert b"Wrong username or password" in response.data


def test_register_login_logout_round_trip(db_client):
    assert register(db_client).status_code == 302
    response = login(db_client)
    assert response.status_code == 302
    assert b"Signed in as alice" in db_client.get("/").data
    assert logout(db_client).status_code == 302
    assert b"Signed in as" not in db_client.get("/").data


def test_password_is_stored_as_argon2id(db_client, owner_db):
    register(db_client)
    row = owner_db.execute("SELECT password_hash FROM users").fetchone()
    assert row["password_hash"].startswith("$argon2id$")


def test_common_password_rejected_at_registration(db_client, owner_db):
    response = register(db_client, password="password123")
    assert response.status_code == 400
    assert b"too common" in response.data
    assert owner_db.execute("SELECT count(*) AS n FROM users").fetchone()["n"] == 0


def test_duplicate_username_rejected_case_insensitive(db_client):
    register(db_client, username="alice")
    response = register(db_client, username="ALICE")
    assert response.status_code == 400
    assert b"already taken" in response.data


def test_same_message_for_unknown_user_and_wrong_password(db_client):
    register(db_client)
    unknown = login(db_client, "nobody", "correct horse battery")
    wrong = login(db_client, "alice", "wrong password here")
    assert unknown.status_code == wrong.status_code
    assert b"Wrong username or password." in unknown.data
    assert b"Wrong username or password." in wrong.data


def test_session_cookie_flags(db_client):
    register(db_client)
    set_cookie = login(db_client).headers["Set-Cookie"]
    assert set_cookie.startswith("__Host-session=")
    assert "Secure" in set_cookie
    assert "HttpOnly" in set_cookie
    assert "SameSite=Lax" in set_cookie
    assert "Path=/" in set_cookie
    assert "Domain" not in set_cookie  # host-only
    assert "Max-Age" not in set_cookie and "Expires" not in set_cookie


def test_csrf_cookie_flags(client):
    set_cookie = client.get("/login").headers["Set-Cookie"]
    assert set_cookie.startswith("__Host-csrf=")
    assert "Secure" in set_cookie
    assert "HttpOnly" in set_cookie
    assert "SameSite=Lax" in set_cookie
    assert "Domain" not in set_cookie


def test_only_token_hash_is_stored(db_client, owner_db):
    register(db_client)
    login(db_client)
    token = session_cookie(db_client)
    assert len(token) >= 43  # 32 random bytes, base64
    stored = owner_db.execute("SELECT token_hash FROM sessions").fetchone()[
        "token_hash"
    ]
    assert stored == token_hash(token)
    assert stored != token


def test_new_session_on_login(db_client, owner_db):
    # Session fixation: a token that existed before login is not reused.
    register(db_client)
    login(db_client)
    first_token = session_cookie(db_client)
    login(db_client)  # log in again from the same browser
    second_token = session_cookie(db_client)
    assert first_token != second_token
    hashes = [
        r["token_hash"] for r in owner_db.execute("SELECT token_hash FROM sessions")
    ]
    assert hashes == [token_hash(second_token)]  # the old row is gone


def test_planted_cookie_is_replaced_at_login(db_client):
    register(db_client)
    db_client.set_cookie("__Host-session", "attacker-chosen-value")
    login(db_client)
    assert session_cookie(db_client) != "attacker-chosen-value"


def test_logout_invalidates_old_token_on_server(db_client, owner_db):
    register(db_client)
    login(db_client)
    stolen_token = session_cookie(db_client)
    logout(db_client)
    assert owner_db.execute("SELECT count(*) AS n FROM sessions").fetchone()["n"] == 0
    # Replaying the old cookie does not log anybody in.
    db_client.set_cookie("__Host-session", stolen_token)
    assert b"Signed in as" not in db_client.get("/").data


def test_idle_timeout(db_client, owner_db):
    register(db_client)
    login(db_client)
    owner_db.execute("UPDATE sessions SET last_seen_at = now() - interval '31 minutes'")
    assert b"Signed in as" not in db_client.get("/").data
    assert owner_db.execute("SELECT count(*) AS n FROM sessions").fetchone()["n"] == 0


def test_activity_keeps_session_alive(db_client, owner_db):
    register(db_client)
    login(db_client)
    owner_db.execute("UPDATE sessions SET last_seen_at = now() - interval '29 minutes'")
    assert b"Signed in as" in db_client.get("/").data
    row = owner_db.execute(
        "SELECT now() - last_seen_at < interval '1 minute' AS fresh FROM sessions"
    ).fetchone()
    assert row["fresh"]


def test_absolute_timeout(db_client, owner_db):
    register(db_client)
    login(db_client)
    # Active a second ago, but logged in more than 12 hours ago.
    owner_db.execute(
        "UPDATE sessions SET created_at = now() - interval '12 hours 1 minute'"
    )
    assert b"Signed in as" not in db_client.get("/").data


def test_second_factor_pending_session_is_not_logged_in(db_client, owner_db):
    register(db_client)
    login(db_client)
    owner_db.execute("UPDATE sessions SET second_factor_pending = true")
    assert b"Signed in as" not in db_client.get("/").data


def test_deleted_user_loses_session(db_client, owner_db):
    register(db_client)
    login(db_client)
    owner_db.execute("DELETE FROM users")
    assert b"Signed in as" not in db_client.get("/").data
