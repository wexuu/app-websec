"""Re-authentication ("confirm your password") issues a new session token
(ASVS 5.0.0 V7.2.4) and keeps what matters from the old session."""

import pytest

from tests.helpers import get_csrf_token, login, register, session_cookie

GOOD = "correct horse battery"


@pytest.fixture
def alice(db_client, owner_db):
    register(db_client, "alice", GOOD)
    login(db_client, "alice", GOOD)
    make_password_old(owner_db)
    return db_client


def make_password_old(owner_db):
    owner_db.execute(
        "UPDATE sessions SET password_confirmed_at = now() - interval '6 minutes'"
    )


def confirm_password(client, password=GOOD, next_page="account.index"):
    path = f"/account/confirm-password?next={next_page}"
    token = get_csrf_token(client, path)
    return client.post(path, data={"csrf_token": token, "password": password})


def test_reauth_issues_a_new_token_and_ends_the_old_one(alice, db_app, owner_db):
    old_token = session_cookie(alice)
    response = confirm_password(alice)
    assert response.status_code == 302
    assert "__Host-session=" in response.headers["Set-Cookie"]

    new_token = session_cookie(alice)
    assert new_token != old_token
    assert b"Signed in as alice" in alice.get("/").data  # the new token works
    count = owner_db.execute("SELECT count(*) AS n FROM sessions").fetchone()
    assert count["n"] == 1  # the old row is gone

    replay = db_app.test_client()
    replay.set_cookie("__Host-session", old_token)
    assert b"Signed in as" not in replay.get("/").data  # old token is dead


def test_new_session_counts_as_recently_authenticated(alice):
    confirm_password(alice)
    # Starting 2FA setup needs a recent password: no second "confirm" page.
    token = get_csrf_token(alice, "/account")
    response = alice.post("/account/2fa/start", data={"csrf_token": token})
    assert response.headers["Location"].endswith("/account/2fa/setup")


def test_reauth_keeps_the_original_login_time(alice, owner_db):
    # Re-auth must not extend the 12-hour absolute lifetime (see account.py).
    owner_db.execute("UPDATE sessions SET created_at = now() - interval '11 hours'")
    before = owner_db.execute("SELECT created_at FROM sessions").fetchone()
    confirm_password(alice)
    after = owner_db.execute("SELECT created_at FROM sessions").fetchone()
    assert after["created_at"] == before["created_at"]
    owner_db.execute(
        "UPDATE sessions SET created_at = now() - interval '12 hours 1 minute'"
    )
    assert b"Signed in as" not in alice.get("/").data


def test_reauth_rotates_the_csrf_token(alice):
    # A CSRF token from before the re-auth no longer works afterwards.
    old_csrf = get_csrf_token(alice, "/account")
    confirm_password(alice)
    response = alice.post("/account/2fa/start", data={"csrf_token": old_csrf})
    assert response.status_code == 400


def test_wrong_password_keeps_the_old_token(alice):
    old_token = session_cookie(alice)
    response = confirm_password(alice, password="wrong guess")
    assert b"Wrong password" in response.data
    assert session_cookie(alice) == old_token


def test_enrollment_continues_across_a_reauth(alice, owner_db):
    # The 5-minute window can run out in the middle of 2FA setup.
    confirm_password(alice)
    token = get_csrf_token(alice, "/account")
    alice.post("/account/2fa/start", data={"csrf_token": token})
    secret_before = alice.get("/account/2fa/setup").get_data(as_text=True)
    secret_before = secret_before.split('class="secret">')[1].split("<")[0]

    make_password_old(owner_db)
    response = alice.get("/account/2fa/setup")
    assert "next=account.totp_setup" in response.headers["Location"]
    response = confirm_password(alice, next_page="account.totp_setup")
    assert response.headers["Location"].endswith("/account/2fa/setup")

    page = alice.get("/account/2fa/setup")
    assert page.status_code == 200  # same setup, carried over to the new session
    assert secret_before in page.get_data(as_text=True)
