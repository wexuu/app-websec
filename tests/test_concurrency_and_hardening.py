"""Concurrency and hardening tests: 2FA enrollment, parallel logins and
password changes, lockout limits and edge cases in input handling."""

import threading

import psycopg
import pytest

from app import passwords, totp
from tests.helpers import (
    enable_2fa,
    forget_last_code,
    get_csrf_token,
    login,
    logout,
    register,
    submit_code,
    totp_code,
)

GOOD = "correct horse battery"


def make_password_old(owner_db):
    owner_db.execute(
        "UPDATE sessions SET password_confirmed_at = now() - interval '6 minutes'"
    )


def is_logged_in(client):
    return b"Signed in as" in client.get("/").data


# --- enrollment pages need a recent password and belong to one session --


def test_stale_session_cannot_see_or_finish_someone_elses_enrollment(
    db_client, db_app, owner_db
):
    register(db_client, "alice")
    attacker = db_app.test_client()  # an older, stolen session of alice
    login(attacker, "alice")
    make_password_old(owner_db)

    login(db_client, "alice")  # the real user, password just typed
    token = get_csrf_token(db_client, "/account")
    db_client.post("/account/2fa/start", data={"csrf_token": token})
    assert db_client.get("/account/2fa/setup").status_code == 200

    # The stale session gets neither the page, nor the QR code, nor can it post.
    for path in ["/account/2fa/setup", "/account/2fa/qr.svg"]:
        response = attacker.get(path)
        assert response.status_code != 200
    token = get_csrf_token(attacker, "/account")
    response = attacker.post(
        "/account/2fa/setup", data={"csrf_token": token, "code": "123456"}
    )
    assert response.status_code != 200
    assert b"recovery" not in response.data.lower()


def test_enrollment_belongs_to_the_session_that_started_it(db_client, db_app):
    register(db_client, "alice")
    login(db_client, "alice")
    other = db_app.test_client()
    login(other, "alice")  # also has a fresh password, but did not start it
    token = get_csrf_token(db_client, "/account")
    db_client.post("/account/2fa/start", data={"csrf_token": token})
    assert other.get("/account/2fa/setup").status_code == 404
    assert other.get("/account/2fa/qr.svg").status_code == 404


def test_setup_after_reauth_window_asks_for_password_again(db_client, owner_db):
    register(db_client, "alice")
    login(db_client, "alice")
    token = get_csrf_token(db_client, "/account")
    db_client.post("/account/2fa/start", data={"csrf_token": token})
    make_password_old(owner_db)
    response = db_client.get("/account/2fa/setup")
    assert "/account/confirm-password" in response.headers["Location"]
    assert db_client.get("/account/2fa/qr.svg").status_code == 302
    response = db_client.post(
        "/account/2fa/setup", data={"csrf_token": token, "code": "123456"}
    )
    assert "/account/confirm-password" in response.headers["Location"]
    stored = owner_db.execute("SELECT totp_secret FROM users").fetchone()
    assert stored["totp_secret"] is None


# --- activation uses exactly the secret that was verified -------------


def test_parallel_setup_requests_never_leave_2fa_half_on(db_client, owner_db):
    register(db_client, "alice")
    for _round in range(3):
        login(db_client, "alice")
        token = get_csrf_token(db_client, "/account")
        db_client.post("/account/2fa/start", data={"csrf_token": token})
        page = db_client.get("/account/2fa/setup").get_data(as_text=True)
        secret = page.split('class="secret">')[1].split("<")[0].replace(" ", "")
        token = get_csrf_token(db_client, "/account/2fa/setup")
        results = []

        def send(code, results=results, token=token):
            response = db_client.post(
                "/account/2fa/setup", data={"csrf_token": token, "code": code}
            )
            results.append(response.get_data(as_text=True))

        threads = [
            threading.Thread(target=send, args=(totp_code(secret, step),))
            for step in (0, 1)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        shown_codes = any("Save these recovery codes" in page for page in results)
        stored = owner_db.execute("SELECT totp_secret FROM users").fetchone()
        assert shown_codes
        assert stored["totp_secret"] is not None  # never "codes shown, 2FA off"
        # Reset for the next round.
        owner_db.execute(
            "UPDATE users SET totp_secret = NULL, totp_last_step = NULL;"
            "DELETE FROM recovery_codes; DELETE FROM sessions"
        )
        db_client.delete_cookie("__Host-session")


# --- a password change cannot slip into a running login ---------------


def test_password_change_waits_for_a_running_login(
    db_client, owner_db, database_urls, monkeypatch
):
    register(db_client, "alice", GOOD)
    change_was_blocked = []
    original_verify = passwords.verify_password

    def verify_then_change_password(password_hash, password):
        result = original_verify(password_hash, password)
        # While this login is checking the password, someone else changes it
        # and logs out every session (like /account/password does).
        try:
            with psycopg.connect(database_urls["owner"], autocommit=True) as other:
                other.execute("SET lock_timeout = '1s'")
                other.execute("UPDATE users SET password_hash = 'changed'")
                other.execute("DELETE FROM sessions")
        except psycopg.errors.LockNotAvailable:
            change_was_blocked.append(True)
        return result

    monkeypatch.setattr(passwords, "verify_password", verify_then_change_password)
    login(db_client, "alice", GOOD)
    # Either the change had to wait until the login finished (then it logs the
    # new session out), or the login lost. Never: logged in with old data.
    assert change_was_blocked or not is_logged_in(db_client)


# --- parallel attempts cannot exceed the lockout limit -----------------


def test_parallel_wrong_passwords_are_capped_at_the_limit(db_app, owner_db):
    client = db_app.test_client()
    register(client, "alice", GOOD)
    clients = [db_app.test_client() for _ in range(15)]
    tokens = [get_csrf_token(c, "/login") for c in clients]
    statuses = []

    def guess(c, token):
        response = c.post(
            "/login",
            data={"csrf_token": token, "username": "alice", "password": "wrong guess"},
        )
        statuses.append(response.status_code)

    threads = []
    for number in range(15):
        args = (clients[number], tokens[number])
        threads.append(threading.Thread(target=guess, args=args))
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    failures = owner_db.execute("SELECT count(*) AS n FROM login_failures").fetchone()
    assert failures["n"] == 5  # exactly the limit, not one more
    assert statuses.count(200) == 5  # 5 passwords were really checked
    assert statuses.count(429) == 10  # the rest were refused unchecked


# --- a successful login does not reset the per-IP budget -----------------


def test_success_does_not_reset_the_ip_budget(db_client, owner_db):
    register(db_client, "alice", GOOD)
    for _ in range(4):
        login(db_client, "alice", "wrong guess")
    for number in range(15):
        login(db_client, f"guess{number}", "wrong guess")
    assert login(db_client, "alice", GOOD).status_code == 302  # 19 failures so far
    logout(db_client)
    login(db_client, "zed", "wrong guess")  # failure number 20 from this IP
    assert login(db_client, "alice", GOOD).status_code == 429  # IP is now blocked
    # ...while alice's own counter did start again after her success:
    count = owner_db.execute(
        "SELECT count(*) AS n FROM login_failures"
        " WHERE username = 'alice' AND counts_for_account"
    ).fetchone()
    assert count["n"] == 0


# --- non-ASCII digits are a wrong code, not a crash ----------------------


@pytest.mark.parametrize("code", ["٠١٢٣٤٥", "۰۱۲۳۴۵", "１２３４５６"])
def test_unicode_digits_are_just_a_wrong_code(db_client, owner_db, code):
    register(db_client, "alice")
    login(db_client, "alice")
    secret, _ = enable_2fa(db_client)
    logout(db_client)
    forget_last_code(owner_db)
    login(db_client, "alice")
    response = submit_code(db_client, code)
    assert response.status_code == 200
    assert b"Wrong code" in response.data
    failures = owner_db.execute(
        "SELECT count(*) AS n FROM login_failures WHERE kind = 'totp'"
    ).fetchone()
    assert failures["n"] == 1  # counted like any wrong code
    assert totp.matching_step(secret, code) is None


# --- events after a session rotation still name the user -----------------


def test_password_changed_event_names_the_user(db_client, capsys):
    register(db_client, "alice", GOOD)
    login(db_client, "alice", GOOD)
    token = get_csrf_token(db_client, "/account/password")
    db_client.post(
        "/account/password",
        data={
            "csrf_token": token,
            "current_password": GOOD,
            "new_password": "purple elephant dances",
            "new_password_confirm": "purple elephant dances",
        },
    )
    lines = [
        line
        for line in capsys.readouterr().out.splitlines()
        if "password_changed" in line
    ]
    assert '"username": "alice"' in lines[0]
    assert '"user_id": 1' in lines[0]
