"""Registration, login (password + optional TOTP code) and logout.

CSRF tokens are checked automatically for every POST (Flask-WTF CSRFProtect,
set up in create_app), including these forms.
"""

from flask import (
    Blueprint,
    flash,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from app import db, lockout, passwords, sessions, totp
from app.client_ip import get_client_ip
from app.security_log import INFO, WARNING, log_event
from app.validation import check_username, get_text, normalize_username

bp = Blueprint("auth", __name__)

# One message for "no such user" and "wrong password": no username enumeration.
LOGIN_ERROR = "Wrong username or password."
LOCKED_ERROR = "Too many failed attempts. Please wait 15 minutes and try again."
CODE_ERROR = "Wrong code."


# --- Shared building blocks (also used by app/account.py) ----------------------
#
# Every password or code that a user types is checked in three steps:
#
#   attempt = start_attempt(kind, username, failed_event)   # counted FIRST
#   if attempt is None: -> "too many attempts" (429)
#   with db.transaction():
#       user = lock_user(...)            # read the CURRENT data, row locked
#       ok = password_matches(...) / totp.check_second_factor(...)
#       if ok: ...change things...
#   finish_attempt(attempt, kind, username, ok, failed_event)
#
# Why the row lock: while one request checks alice's password or code and then
# creates a session, a password change or 2FA change for alice waits (and the
# other way round). So no session can be created from outdated data.


def lock_user(user_id):
    """Read a user row and lock it until the end of the current transaction."""
    return db.query_one(
        "SELECT id, username, role, password_hash, totp_secret FROM users"
        " WHERE id = %s FOR UPDATE",
        (user_id,),
    )


def lock_user_by_name(username):
    """Same, by username. Returns None for an unknown username."""
    return db.query_one(
        "SELECT id, username, role, password_hash, totp_secret FROM users"
        " WHERE username = %s FOR UPDATE",
        (username,),
    )


def password_matches(password_hash, password):
    """password_hash=None (unknown user) costs the same time as a real check."""
    if len(password) > passwords.MAX_LENGTH:
        return False
    return passwords.verify_password(password_hash, password)


def start_attempt(kind, username, failed_event):
    """Count this attempt before checking it (app/lockout.py). Returns an
    attempt id, or None if the username or the client IP is blocked."""
    attempt = lockout.reserve_attempt(kind, username, get_client_ip())
    if attempt is None:
        reason = "locked" if kind == "password" else "locked_second_factor"
        log_event(
            failed_event,
            WARNING,
            "blocked by lockout",
            username=username,
            reason=reason,
        )
    return attempt


def finish_attempt(attempt, kind, username, success, failed_event):
    """After the check: on success the counted attempt is removed again; on
    failure it stays counted and is logged (failed logins feed the alert)."""
    if success:
        lockout.attempt_succeeded(attempt, kind, username)
        return
    if kind == "password":
        message, reason = "wrong username or password", "bad_credentials"
    else:
        message, reason = "wrong second-factor code", "wrong_code"
    log_event(failed_event, WARNING, message, username=username, reason=reason)
    if lockout.is_blocked(kind, username, get_client_ip()):
        log_event(
            "lockout", WARNING, "temporarily blocked", username=username, kind=kind
        )


@bp.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "GET":
        return render_template("register.html")

    username = normalize_username(get_text(request.form, "username"))
    password = request.form.get("password", "")
    password_confirm = request.form.get("password_confirm", "")

    error = check_username(username) or passwords.check_password_policy(
        password, username
    )
    if error is None and password != password_confirm:
        error = "The two passwords do not match."
    if error:
        return render_template("register.html", error=error, username=username), 400

    # ON CONFLICT DO NOTHING: if two people register the same name at the same
    # moment, the database decides; the second one simply gets no row back.
    row = db.query_one(
        """
        INSERT INTO users (username, password_hash) VALUES (%s, %s)
        ON CONFLICT (username) DO NOTHING
        RETURNING id
        """,
        (username, passwords.hash_password(password)),
    )
    if row is None:
        error = "This username is already taken."
        return render_template("register.html", error=error, username=username), 400

    log_event("registration", INFO, "new account", username=username, user_id=row["id"])
    flash("Account created. You can log in now.")
    return redirect(url_for("auth.login"))


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html")

    # [:64] keeps junk input short before it is stored in login_failures.
    username = normalize_username(get_text(request.form, "username"))[:64]
    password = request.form.get("password", "")

    attempt = start_attempt("password", username, "login_failed")
    if attempt is None:
        return render_template("login.html", error=LOCKED_ERROR, username=username), 429

    with db.transaction():
        user = lock_user_by_name(username)
        password_hash = user["password_hash"] if user else None
        password_ok = password_matches(password_hash, password)
        if password_ok:
            # With 2FA on, the new session is only "pending": it does not count
            # as logged in until the code is checked (login_code below).
            needs_code = user["totp_secret"] is not None
            token = sessions.start_session(user["id"], second_factor_pending=needs_code)
            if passwords.needs_rehash(password_hash):
                db.execute(
                    "UPDATE users SET password_hash = %s WHERE id = %s",
                    (passwords.hash_password(password), user["id"]),
                )
    finish_attempt(attempt, "password", username, password_ok, "login_failed")
    if not password_ok:
        return render_template("login.html", error=LOGIN_ERROR, username=username), 200

    # Also start a fresh Flask cookie, so the CSRF token changes at login.
    session.clear()
    if needs_code:
        log_event(
            "login_password_ok",
            INFO,
            "password correct, code still needed",
            username=username,
            user_id=user["id"],
        )
        response = redirect(url_for("auth.login_code"))
    else:
        g.user = {"id": user["id"], "username": user["username"], "role": user["role"]}
        log_event("login_success", INFO, "logged in", second_factor="none")
        response = redirect(url_for("index"))
    sessions.set_cookie(response, token)
    return response


@bp.route("/login/code", methods=["GET", "POST"])
def login_code():
    """Second login step: the 6-digit code from the app (or a recovery code)."""
    pending = g.session
    if pending is None or not pending["second_factor_pending"]:
        return redirect(url_for("auth.login"))
    if request.method == "GET":
        return render_template("login_code.html")

    username = pending["username"]
    code = get_text(request.form, "code")[:64]
    attempt = start_attempt("totp", username, "login_failed")
    if attempt is None:
        return render_template("login_code.html", error=LOCKED_ERROR), 429

    method = None
    with db.transaction():
        user = lock_user(pending["user_id"])
        two_factor_off = user["totp_secret"] is None
        if not two_factor_off:
            method = totp.check_second_factor(user["id"], user["totp_secret"], code)
        if method is not None:
            # Full login: a NEW session token (the pending one is deleted).
            token = sessions.start_session(user["id"])

    if two_factor_off:
        # 2FA was turned off (in another browser) after the password step.
        # Start over instead of guessing what the user wants.
        lockout.forget_attempt(attempt)
        sessions.end_session()
        response = redirect(url_for("auth.login"))
        sessions.delete_cookie(response)
        return response

    finish_attempt(attempt, "totp", username, method is not None, "login_failed")
    if method is None:
        return render_template("login_code.html", error=CODE_ERROR), 200

    session.clear()
    g.user = {"id": user["id"], "username": user["username"], "role": user["role"]}
    log_event("login_success", INFO, "logged in", second_factor=method)
    if method == "recovery":
        left = totp.recovery_codes_left(user["id"])
        log_event("recovery_code_used", WARNING, "recovery code used", codes_left=left)
        flash(
            f"You used a recovery code. {left} left. If your phone is lost, "
            "turn two-factor authentication off and on again in your account."
        )
    response = redirect(url_for("index"))
    sessions.set_cookie(response, token)
    return response


@bp.route("/logout", methods=["POST"])
def logout():
    if g.user is not None:
        log_event("logout", INFO, "logged out")
    sessions.end_session()  # deletes the row: the old cookie is now worthless
    session.clear()
    response = redirect(url_for("index"))
    sessions.delete_cookie(response)
    return response
