"""Helper functions for tests (imported as: from tests.helpers import ...)."""

import re
import time

import psycopg
import pyotp
import pytest

# --- Helpers used by many tests ---------------------------------------------

CSRF_PATTERN = re.compile(r'name="csrf_token" value="([^"]+)"')


def get_csrf_token(client, path="/login"):
    """Load a page with a form and return its CSRF token (sets the CSRF cookie)."""
    html = client.get(path).get_data(as_text=True)
    return CSRF_PATTERN.search(html).group(1)


def register(client, username="alice", password="correct horse battery"):
    token = get_csrf_token(client, "/register")
    return client.post(
        "/register",
        data={
            "csrf_token": token,
            "username": username,
            "password": password,
            "password_confirm": password,
        },
    )


def login(client, username="alice", password="correct horse battery"):
    token = get_csrf_token(client, "/login")
    return client.post(
        "/login",
        data={"csrf_token": token, "username": username, "password": password},
    )


def logout(client):
    token = get_csrf_token(client, "/")
    return client.post("/logout", data={"csrf_token": token})


def session_cookie(client):
    cookie = client.get_cookie("__Host-session")
    return cookie.value if cookie else None


def assert_psycopg_error(error_class, conninfo, statement):
    with pytest.raises(error_class):
        with psycopg.connect(conninfo, autocommit=True) as conn:
            conn.execute(statement)


# --- Two-factor helpers -------------------------------------------------------

SECRET_PATTERN = re.compile(r'<code class="secret">([A-Z2-7 ]+)</code>')
RECOVERY_PATTERN = re.compile(r"<li><code>([a-z2-7-]{19})</code></li>")


def totp_code(secret, steps_ahead=0):
    """The code an authenticator app would show now (or N x 30 s later)."""
    return pyotp.TOTP(secret).at(time.time() + 30 * steps_ahead)


def forget_last_code(owner_db):
    """Pretend 30+ seconds passed: the replay check would accept the next code."""
    owner_db.execute("UPDATE users SET totp_last_step = NULL")


def enable_2fa(client):
    """Turn 2FA on for the logged-in user. Returns (secret, recovery_codes)."""
    token = get_csrf_token(client, "/account")
    client.post("/account/2fa/start", data={"csrf_token": token})
    html = client.get("/account/2fa/setup").get_data(as_text=True)
    secret = SECRET_PATTERN.search(html).group(1).replace(" ", "")
    token = CSRF_PATTERN.search(html).group(1)
    response = client.post(
        "/account/2fa/setup", data={"csrf_token": token, "code": totp_code(secret)}
    )
    codes = RECOVERY_PATTERN.findall(response.get_data(as_text=True))
    return secret, codes


def submit_code(client, code):
    token = get_csrf_token(client, "/login/code")
    return client.post("/login/code", data={"csrf_token": token, "code": code})
