"""Server-side login sessions.

The browser gets a cookie with a long random token. The database stores only
the SHA-256 hash of that token, the user, and two times:
  created_at   -> absolute timeout (SESSION_ABSOLUTE_TIMEOUT, 12 hours)
  last_seen_at -> idle timeout     (SESSION_IDLE_TIMEOUT, 30 minutes)

Logging in always creates a NEW token (the old row is deleted), so a token an
attacker planted before login is useless afterwards. Logging out deletes the
row, so the old cookie stops working on the server side even if someone kept
a copy.

Two-factor login and re-authentication:
  second_factor_pending = TRUE -> password OK, TOTP still missing; such a
  session does not count as logged in (g.user stays None). After the TOTP
  check, call start_session() again: that rotates the token.
  password_confirmed_at -> when the user last typed the password (re-auth);
  g.session["password_recent"] is True within REAUTH_WINDOW (5 minutes).
  A pending session older than SECOND_FACTOR_TIMEOUT (5 minutes) is deleted.
"""

import hashlib
import secrets

from flask import current_app, g, request

from app import db

# "__Host-": the browser accepts this cookie only with Secure, Path=/ and no
# Domain, so no other host or subdomain can set or overwrite it.
COOKIE_NAME = "__Host-session"


def _hash_token(token):
    return hashlib.sha256(token.encode()).hexdigest()


def load_session():
    """Read the session cookie and set g.session and g.user.

    g.user is a dict with id, username and role, or None if not logged in.
    Called before every request (see create_app).
    """
    g.session = None
    g.user = None
    token = request.cookies.get(COOKIE_NAME)
    if not token:
        return

    row = db.query_one(
        """
        SELECT s.token_hash, s.user_id, s.second_factor_pending,
               u.username, u.role,
               now() - s.last_seen_at > make_interval(secs => %s) AS idle_expired,
               now() - s.created_at > make_interval(secs => %s) AS absolute_expired,
               -- a half-finished login (code still missing) expires quickly
               s.second_factor_pending
                 AND now() - s.created_at > make_interval(secs => %s)
                 AS second_factor_expired,
               -- re-authentication: was the password typed recently?
               now() - s.password_confirmed_at < make_interval(secs => %s)
                 AS password_recent
        FROM sessions s JOIN users u ON u.id = s.user_id
        WHERE s.token_hash = %s
        """,
        (
            current_app.config["SESSION_IDLE_TIMEOUT"],
            current_app.config["SESSION_ABSOLUTE_TIMEOUT"],
            current_app.config["SECOND_FACTOR_TIMEOUT"],
            current_app.config["REAUTH_WINDOW"],
            _hash_token(token),
        ),
    )
    if row is None:
        return  # unknown or already deleted token: treat as logged out

    if row["idle_expired"] or row["absolute_expired"] or row["second_factor_expired"]:
        db.execute("DELETE FROM sessions WHERE token_hash = %s", (row["token_hash"],))
        return

    # The user is active: push the idle timeout forward.
    db.execute(
        "UPDATE sessions SET last_seen_at = now() WHERE token_hash = %s",
        (row["token_hash"],),
    )
    g.session = row
    if not row["second_factor_pending"]:
        g.user = {
            "id": row["user_id"],
            "username": row["username"],
            "role": row["role"],
        }


def start_session(user_id, second_factor_pending=False):
    """Delete the current session (if any) and create a new one.

    Returns the new token; the view puts it into the cookie with set_cookie().
    Call it inside db.transaction() together with the other login steps.
    g.user is left as it is, so events logged after a rotation (for example
    "password_changed") still name the user.
    """
    old_token = request.cookies.get(COOKIE_NAME)
    if old_token:
        db.execute(
            "DELETE FROM sessions WHERE token_hash = %s", (_hash_token(old_token),)
        )
    g.session = None  # the old row is gone; the new one is used from the next request
    # Housekeeping: remove everybody's expired sessions.
    db.execute(
        """
        DELETE FROM sessions
        WHERE now() - last_seen_at > make_interval(secs => %s)
           OR now() - created_at > make_interval(secs => %s)
        """,
        (
            current_app.config["SESSION_IDLE_TIMEOUT"],
            current_app.config["SESSION_ABSOLUTE_TIMEOUT"],
        ),
    )
    token = secrets.token_urlsafe(32)  # 32 random bytes = 256 bits
    db.execute(
        """
        INSERT INTO sessions (token_hash, user_id, second_factor_pending)
        VALUES (%s, %s, %s)
        """,
        (_hash_token(token), user_id, second_factor_pending),
    )
    return token


def end_session():
    """Delete the session row of the current request's cookie, if there is one."""
    token = request.cookies.get(COOKIE_NAME)
    if token:
        db.execute("DELETE FROM sessions WHERE token_hash = %s", (_hash_token(token),))
    g.session = None
    g.user = None


def rotate_after_reauth():
    """The user just typed the correct password again (re-authentication).

    ASVS 7.2.4: re-authentication gets a NEW session token, and the old one
    stops working. The new row copies what matters from the old one:
      - created_at: the original login time, so re-authenticating with the
        password alone can never stretch the 12-hour absolute lifetime (only a
        full login with all factors starts a new 12 hours);
      - totp_pending_secret: an unfinished 2FA setup continues;
    and it is fully logged in with password_confirmed_at = now.
    Returns the new token; call inside db.transaction().
    """
    old_hash = g.session["token_hash"]
    token = secrets.token_urlsafe(32)
    db.execute(
        """
        INSERT INTO sessions (token_hash, user_id, created_at, last_seen_at,
                              second_factor_pending, password_confirmed_at,
                              totp_pending_secret)
        SELECT %s, user_id, created_at, now(), false, now(), totp_pending_secret
        FROM sessions WHERE token_hash = %s
        """,
        (_hash_token(token), old_hash),
    )
    db.execute("DELETE FROM sessions WHERE token_hash = %s", (old_hash,))
    g.session = None  # the old row is gone; the new one is used from the next request
    return token


def end_other_sessions(user_id):
    """Log the user out everywhere except in this browser (e.g. after 2FA is
    turned on: sessions created with the password alone should not survive)."""
    db.execute(
        "DELETE FROM sessions WHERE user_id = %s AND token_hash <> %s",
        (user_id, g.session["token_hash"]),
    )


def end_all_sessions(user_id):
    """Log the user out everywhere, including this browser."""
    db.execute("DELETE FROM sessions WHERE user_id = %s", (user_id,))


def set_cookie(response, token):
    # No max_age: the cookie disappears when the browser closes. The server
    # enforces the real timeouts anyway.
    response.set_cookie(
        COOKIE_NAME,
        token,
        secure=True,  # only sent over HTTPS
        httponly=True,  # JavaScript cannot read it
        samesite="Lax",  # not sent with cross-site POSTs
        path="/",
    )


def delete_cookie(response):
    # The same attributes are needed, or browsers ignore the deletion of a
    # "__Host-" cookie.
    response.delete_cookie(
        COOKIE_NAME, secure=True, httponly=True, samesite="Lax", path="/"
    )
