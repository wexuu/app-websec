"""Two-factor authentication with TOTP, recovery codes and the
re-authentication it requires."""

import pytest

from app import create_app, manage, totp
from tests.conftest import app_config
from tests.helpers import (
    enable_2fa,
    forget_last_code,
    get_csrf_token,
    login,
    logout,
    register,
    session_cookie,
    submit_code,
    totp_code,
)


@pytest.fixture
def alice(db_client):
    """alice is registered and logged in (so her password is "recent")."""
    register(db_client, "alice")
    login(db_client, "alice")
    return db_client


@pytest.fixture
def alice_2fa(alice, owner_db):
    """alice with 2FA on, logged out. Returns (client, secret, recovery_codes)."""
    secret, codes = enable_2fa(alice)
    logout(alice)
    forget_last_code(owner_db)
    return alice, secret, codes


def is_logged_in(client):
    return b"Signed in as" in client.get("/").data


def user_row(owner_db):
    """alice's 2FA state; pending_setups = sessions with an unfinished setup."""
    return owner_db.execute(
        "SELECT totp_secret,"
        " (SELECT count(*) FROM sessions WHERE totp_pending_secret IS NOT NULL)"
        " AS pending_setups"
        " FROM users WHERE username = 'alice'"
    ).fetchone()


# --- Enrollment -----------------------------------------------------------------


def test_enrollment_turns_2fa_on_and_shows_recovery_codes(alice, owner_db, capsys):
    secret, codes = enable_2fa(alice)
    assert len(secret) == 32  # 160 bits in base32
    assert len(codes) == 8
    assert user_row(owner_db)["totp_secret"] is not None
    assert (
        b"Two-factor authentication is <strong>on</strong>"
        in alice.get("/account").data
    )
    output = capsys.readouterr().out
    assert '"event": "2fa_enabled"' in output
    assert secret not in output
    assert codes[0] not in output


def test_enrollment_needs_a_valid_code(alice, owner_db):
    token = get_csrf_token(alice, "/account")
    alice.post("/account/2fa/start", data={"csrf_token": token})
    token = get_csrf_token(alice, "/account/2fa/setup")
    for wrong in ["000000", "12345", "abcdef", ""]:
        response = alice.post(
            "/account/2fa/setup", data={"csrf_token": token, "code": wrong}
        )
        assert b"Wrong code" in response.data
    row = user_row(owner_db)
    assert row["totp_secret"] is None  # still off
    assert row["pending_setups"] == 1


def test_recovery_code_cannot_finish_enrollment(alice):
    # Only a real code proves the phone was set up.
    token = get_csrf_token(alice, "/account")
    alice.post("/account/2fa/start", data={"csrf_token": token})
    token = get_csrf_token(alice, "/account/2fa/setup")
    response = alice.post(
        "/account/2fa/setup", data={"csrf_token": token, "code": "abcd-efgh-ijkl-mnop"}
    )
    assert b"Wrong code" in response.data


def test_starting_setup_needs_post(alice):
    assert alice.get("/account/2fa/start").status_code == 405


def test_qr_code_is_an_svg_from_our_own_site(alice):
    token = get_csrf_token(alice, "/account")
    alice.post("/account/2fa/start", data={"csrf_token": token})
    page = alice.get("/account/2fa/setup").get_data(as_text=True)
    assert 'src="/account/2fa/qr.svg"' in page
    qr = alice.get("/account/2fa/qr.svg")
    assert qr.status_code == 200
    assert qr.headers["Content-Type"] == "image/svg+xml"
    assert qr.headers["Cache-Control"] == "no-store"
    assert b"<svg" in qr.data
    assert b"style=" not in qr.data  # nothing the strict CSP would block


def test_no_qr_code_without_setup(alice):
    assert alice.get("/account/2fa/qr.svg").status_code == 404
    assert alice.get("/account/2fa/setup").status_code == 404


def test_secret_is_stored_encrypted(alice, owner_db, db_app):
    secret, _ = enable_2fa(alice)
    stored = user_row(owner_db)["totp_secret"]
    assert secret not in stored
    with db_app.app_context():
        assert totp.decrypt_secret(stored) == secret
    # With another key the stored value is useless.
    other_app = create_app(app_config(TOTP_ENCRYPTION_KEY="x" * 40))
    with other_app.app_context(), pytest.raises(Exception):  # noqa: B017
        totp.decrypt_secret(stored)


def test_enabling_2fa_ends_other_sessions(alice, db_app):
    other_browser = db_app.test_client()
    login(other_browser, "alice")
    assert is_logged_in(other_browser)
    enable_2fa(alice)
    assert not is_logged_in(other_browser)
    assert is_logged_in(alice)


# --- Login with the second factor ----------------------------------------------


def test_password_alone_does_not_log_in(alice_2fa):
    client, _, _ = alice_2fa
    response = login(client, "alice")
    assert response.headers["Location"].endswith("/login/code")
    assert not is_logged_in(client)
    # Protected pages are refused while the code is missing.
    assert client.get("/posts/new").headers["Location"].endswith("/login")
    assert client.get("/account").headers["Location"].endswith("/login")


def test_code_completes_login_and_rotates_token(alice_2fa, owner_db, capsys):
    client, secret, _ = alice_2fa
    login(client, "alice")
    pending_token = session_cookie(client)
    response = submit_code(client, totp_code(secret))
    assert response.status_code == 302
    assert is_logged_in(client)
    assert session_cookie(client) != pending_token
    sessions = owner_db.execute("SELECT second_factor_pending FROM sessions").fetchall()
    assert [row["second_factor_pending"] for row in sessions] == [False]
    assert '"second_factor": "totp"' in capsys.readouterr().out


def test_code_with_spaces_is_accepted(alice_2fa):
    client, secret, _ = alice_2fa
    login(client, "alice")
    code = totp_code(secret)
    submit_code(client, code[:3] + " " + code[3:])
    assert is_logged_in(client)


def test_code_from_next_step_is_accepted_clock_drift(alice_2fa):
    client, secret, _ = alice_2fa
    login(client, "alice")
    submit_code(client, totp_code(secret, steps_ahead=1))
    assert is_logged_in(client)


def test_old_code_is_refused(alice_2fa):
    client, secret, _ = alice_2fa
    login(client, "alice")
    response = submit_code(client, totp_code(secret, steps_ahead=-3))  # 90 s old
    assert b"Wrong code" in response.data
    assert not is_logged_in(client)


def test_replayed_code_is_refused(alice_2fa):
    client, secret, _ = alice_2fa
    code = totp_code(secret)
    login(client, "alice")
    submit_code(client, code)
    assert is_logged_in(client)
    logout(client)
    login(client, "alice")
    response = submit_code(client, code)  # same code, same 30-second window
    assert b"Wrong code" in response.data
    assert not is_logged_in(client)


def test_wrong_codes_lock_the_second_step(alice_2fa, capsys):
    client, secret, _ = alice_2fa
    login(client, "alice")
    for _ in range(5):
        submit_code(client, "000000")
    response = submit_code(client, totp_code(secret))
    assert response.status_code == 429
    assert not is_logged_in(client)
    output = capsys.readouterr().out
    assert '"reason": "wrong_code"' in output  # counted by the alert
    assert '"kind": "totp"' in output


def test_code_page_without_password_step_goes_to_login(db_client):
    assert db_client.get("/login/code").headers["Location"].endswith("/login")


def test_half_finished_login_expires(alice_2fa, owner_db):
    client, _, _ = alice_2fa
    login(client, "alice")
    owner_db.execute("UPDATE sessions SET created_at = now() - interval '6 minutes'")
    # The code page sends the user back to the password step...
    assert client.get("/login/code").headers["Location"].endswith("/login")
    # ...and the half-finished session is gone from the database.
    count = owner_db.execute("SELECT count(*) AS n FROM sessions").fetchone()
    assert count["n"] == 0


# --- Recovery codes --------------------------------------------------------------


def test_recovery_code_works_once(alice_2fa, capsys):
    client, _, codes = alice_2fa
    login(client, "alice")
    submit_code(client, codes[0].upper())  # case and dashes do not matter
    assert is_logged_in(client)
    assert '"event": "recovery_code_used"' in capsys.readouterr().out
    logout(client)
    login(client, "alice")
    response = submit_code(client, codes[0])
    assert b"Wrong code" in response.data


def test_recovery_codes_are_stored_hashed(alice_2fa, owner_db):
    _, _, codes = alice_2fa
    stored = [
        r["code_hash"] for r in owner_db.execute("SELECT code_hash FROM recovery_codes")
    ]
    assert len(stored) == 8
    assert codes[0] not in stored
    assert codes[0].replace("-", "") not in stored


def test_admin_reset_turns_2fa_off(alice_2fa, owner_db):
    client, _, _ = alice_2fa
    assert manage.reset_two_factor(owner_db, "Alice")
    assert user_row(owner_db)["totp_secret"] is None
    count = owner_db.execute("SELECT count(*) AS n FROM recovery_codes").fetchone()
    assert count["n"] == 0
    login(client, "alice")
    assert is_logged_in(client)  # password alone again
    assert manage.reset_two_factor(owner_db, "nobody") is False


# --- Turning 2FA off: needs recent password AND a code --------------------------


def make_password_old(owner_db):
    owner_db.execute(
        "UPDATE sessions SET password_confirmed_at = now() - interval '6 minutes'"
    )


def logged_in_with_2fa(alice_2fa):
    client, secret, codes = alice_2fa
    login(client, "alice")
    submit_code(client, totp_code(secret))
    return client, secret, codes


def test_disable_needs_recent_password(alice_2fa, owner_db):
    client, _, _ = logged_in_with_2fa(alice_2fa)
    make_password_old(owner_db)
    response = client.get("/account/2fa/disable")
    assert response.status_code == 302
    assert (
        "/account/confirm-password?next=account.totp_disable"
        in response.headers["Location"]
    )


def test_confirm_password_then_disable_with_code(alice_2fa, owner_db, capsys):
    client, secret, _ = logged_in_with_2fa(alice_2fa)
    make_password_old(owner_db)
    path = "/account/confirm-password?next=account.totp_disable"
    token = get_csrf_token(client, path)
    wrong = client.post(path, data={"csrf_token": token, "password": "wrong one"})
    assert b"Wrong password" in wrong.data
    right = client.post(
        path, data={"csrf_token": token, "password": "correct horse battery"}
    )
    assert right.headers["Location"].endswith("/account/2fa/disable")

    token = get_csrf_token(client, "/account/2fa/disable")
    response = client.post(
        "/account/2fa/disable", data={"csrf_token": token, "code": "000000"}
    )
    assert b"Wrong code" in response.data
    assert user_row(owner_db)["totp_secret"] is not None

    forget_last_code(owner_db)
    response = client.post(
        "/account/2fa/disable", data={"csrf_token": token, "code": totp_code(secret)}
    )
    assert response.headers["Location"].endswith("/account")
    assert user_row(owner_db)["totp_secret"] is None
    output = capsys.readouterr().out
    assert '"event": "reauth_failed"' in output
    assert '"event": "2fa_disabled"' in output


def test_disable_with_recovery_code(alice_2fa, owner_db):
    client, _, codes = logged_in_with_2fa(alice_2fa)
    token = get_csrf_token(client, "/account/2fa/disable")
    client.post("/account/2fa/disable", data={"csrf_token": token, "code": codes[1]})
    assert user_row(owner_db)["totp_secret"] is None


def test_enable_needs_recent_password(alice, owner_db):
    make_password_old(owner_db)
    token = get_csrf_token(alice, "/account")
    response = alice.post("/account/2fa/start", data={"csrf_token": token})
    assert "/account/confirm-password" in response.headers["Location"]
    assert user_row(owner_db)["pending_setups"] == 0


def test_confirm_password_next_cannot_leave_the_site(alice, owner_db):
    path = "/account/confirm-password?next=https://evil.example"
    token = get_csrf_token(alice, path)
    response = alice.post(
        path, data={"csrf_token": token, "password": "correct horse battery"}
    )
    assert response.headers["Location"] == "/account"


def test_confirm_password_attempts_are_limited(alice, owner_db):
    make_password_old(owner_db)
    path = "/account/confirm-password"
    token = get_csrf_token(alice, path)
    for _ in range(5):
        alice.post(path, data={"csrf_token": token, "password": "wrong guess"})
    response = alice.post(
        path, data={"csrf_token": token, "password": "correct horse battery"}
    )
    assert response.status_code == 429


def test_account_pages_need_login(db_client):
    for path in ["/account", "/account/password", "/account/confirm-password"]:
        assert db_client.get(path).headers["Location"].endswith("/login")


def test_pending_login_after_2fa_was_turned_off_elsewhere(alice_2fa, owner_db):
    client, _, _ = alice_2fa
    login(client, "alice")  # pending: waiting for the code
    owner_db.execute("UPDATE users SET totp_secret = NULL")  # turned off elsewhere
    response = submit_code_without_form(client)
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/login")
    assert not is_logged_in(client)


def submit_code_without_form(client):
    token = get_csrf_token(client, "/login")
    return client.post("/login/code", data={"csrf_token": token, "code": "123456"})
