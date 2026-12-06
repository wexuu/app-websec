"""The account page: change password, re-authentication and
two-factor authentication on/off.

Re-authentication rule: every step of turning 2FA on (start, setup page, QR
code, entering the code) and turning it off needs the password typed within
the last REAUTH_WINDOW (5 minutes). If it is older, the user is sent to
"confirm your password" first. The change-password form asks for the current
password itself, which is the re-authentication for that form.

Every password or code typed here is checked with the same building blocks as
the login (app/auth.py): counted first (lockout), user row locked, then checked.
"""

from flask import (
    Blueprint,
    abort,
    flash,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from app import db, lockout, passwords, sessions, totp
from app.auth import (
    LOCKED_ERROR,
    finish_attempt,
    lock_user,
    password_matches,
    start_attempt,
)
from app.permissions import login_required
from app.security_log import INFO, WARNING, log_event
from app.validation import get_text

bp = Blueprint("account", __name__, url_prefix="/account")

# Pages the "confirm your password" step may return to. A fixed list, so the
# "next" parameter can never send the user to another site (open redirect).
REAUTH_RETURN_PAGES = {"account.index", "account.totp_setup", "account.totp_disable"}


def current_user_row():
    return db.query_one(
        "SELECT id, username, totp_secret FROM users WHERE id = %s", (g.user["id"],)
    )


def reauth_redirect(return_page):
    """None if the password was typed recently; otherwise a redirect to the
    "confirm your password" page, which comes back to return_page."""
    if g.session["password_recent"]:
        return None
    return redirect(url_for("account.confirm_password", next=return_page))


# --- Account page ----------------------------------------------------------------


@bp.route("")
@login_required
def index():
    user = current_user_row()
    return render_template(
        "account.html",
        totp_enabled=user["totp_secret"] is not None,
        codes_left=totp.recovery_codes_left(user["id"]),
    )


# --- Re-authentication ---------------------------------------------------


@bp.route("/confirm-password", methods=["GET", "POST"])
@login_required
def confirm_password():
    return_page = request.args.get("next", "account.index")
    if return_page not in REAUTH_RETURN_PAGES:
        return_page = "account.index"
    if request.method == "GET":
        return render_template("confirm_password.html", next=return_page)

    username = g.user["username"]
    attempt = start_attempt("password", username, "reauth_failed")
    if attempt is None:
        page = render_template(
            "confirm_password.html", next=return_page, error=LOCKED_ERROR
        )
        return page, 429
    with db.transaction():
        user = lock_user(g.user["id"])
        ok = password_matches(user["password_hash"], request.form.get("password", ""))
        if ok:
            # New session token, old one ended (ASVS 7.2.4; see sessions.py).
            token = sessions.rotate_after_reauth()
    finish_attempt(attempt, "password", username, ok, "reauth_failed")
    if not ok:
        page = render_template(
            "confirm_password.html", next=return_page, error="Wrong password."
        )
        return page, 200

    session.clear()  # new CSRF token too, like at login
    log_event("reauth_success", INFO, "password confirmed, session token rotated")
    flash("Password confirmed.")
    response = redirect(url_for(return_page))
    sessions.set_cookie(response, token)
    return response


# --- Change password ------------------------------------------------------


@bp.route("/password", methods=["GET", "POST"])
@login_required
def change_password():
    if request.method == "GET":
        return render_template("change_password.html")

    username = g.user["username"]
    current = request.form.get("current_password", "")
    new = request.form.get("new_password", "")
    new_confirm = request.form.get("new_password_confirm", "")

    attempt = start_attempt("password", username, "password_change_failed")
    if attempt is None:
        return render_template("change_password.html", error=LOCKED_ERROR), 429

    error = None
    with db.transaction():
        user = lock_user(g.user["id"])
        current_ok = password_matches(user["password_hash"], current)
        if current_ok:
            error = passwords.check_password_policy(new, username)
            if error is None and new != new_confirm:
                error = "The two new passwords do not match."
            if error is None and new == current:
                error = "The new password must be different from the current one."
        if current_ok and error is None:
            # New hash, everybody logged out (also other browsers, maybe an
            # attacker), and a fresh session for this browser.
            db.execute(
                "UPDATE users SET password_hash = %s WHERE id = %s",
                (passwords.hash_password(new), user["id"]),
            )
            sessions.end_all_sessions(user["id"])
            token = sessions.start_session(user["id"])
    finish_attempt(attempt, "password", username, current_ok, "password_change_failed")

    if not current_ok:
        error = "The current password is wrong."
        return render_template("change_password.html", error=error), 200
    if error:
        return render_template("change_password.html", error=error), 400

    session.clear()  # new CSRF token too
    log_event("password_changed", WARNING, "password changed, other sessions ended")
    flash("Password changed. You were logged out on all other devices.")
    response = redirect(url_for("account.index"))
    sessions.set_cookie(response, token)
    return response


# --- Two-factor authentication: turning it on -----------------------------
#
#   1. POST /account/2fa/start   new secret, stored (encrypted) in THIS session's
#                                row, so no other session can see or use it
#   2. GET  /account/2fa/setup   shows the QR code and the secret as text
#   3. POST /account/2fa/setup   the user types a code; only if it is valid is
#                                2FA switched on, and recovery codes are shown
# All three need a recently typed password (5 minutes).


def pending_secret_or_404():
    """The secret of the setup started in THIS session (decrypted), or 404."""
    row = db.query_one(
        "SELECT totp_pending_secret FROM sessions WHERE token_hash = %s",
        (g.session["token_hash"],),
    )
    if row["totp_pending_secret"] is None:
        abort(404)
    return totp.decrypt_secret(row["totp_pending_secret"])


@bp.route("/2fa/start", methods=["POST"])
@login_required
def totp_start():
    response = reauth_redirect("account.index")
    if response:
        return response
    if current_user_row()["totp_secret"] is not None:
        return redirect(url_for("account.index"))  # already on
    db.execute(
        "UPDATE sessions SET totp_pending_secret = %s WHERE token_hash = %s",
        (totp.encrypt_secret(totp.new_secret()), g.session["token_hash"]),
    )
    return redirect(url_for("account.totp_setup"))


@bp.route("/2fa/qr.svg")
@login_required
def totp_qr():
    """The QR code as an image from OUR site, so the CSP (img-src 'self') allows
    it. No data: URL and no inline SVG needed. Cache-Control: no-store is set
    for every page (app/security_headers.py)."""
    response = reauth_redirect("account.totp_setup")
    if response:
        return response
    secret = pending_secret_or_404()
    svg = totp.qr_code_svg(totp.provisioning_uri(secret, g.user["username"]))
    return svg, 200, {"Content-Type": "image/svg+xml"}


@bp.route("/2fa/setup", methods=["GET", "POST"])
@login_required
def totp_setup():
    response = reauth_redirect("account.totp_setup")
    if response:
        return response
    secret = pending_secret_or_404()
    if request.method == "GET":
        return render_template(
            "totp_setup.html", secret=totp.secret_for_display(secret)
        )

    username = g.user["username"]
    code = get_text(request.form, "code")
    attempt = start_attempt("totp", username, "totp_setup_failed")
    if attempt is None:
        page = render_template(
            "totp_setup.html",
            secret=totp.secret_for_display(secret),
            error=LOCKED_ERROR,
        )
        return page, 429

    activated = False
    with db.transaction():
        # Lock the user row and this session's row, then re-read both: two
        # setup requests at the same moment run one after the other, and we
        # activate exactly the secret that the code was checked against.
        user = lock_user(g.user["id"])
        row = db.query_one(
            "SELECT totp_pending_secret FROM sessions WHERE token_hash = %s FOR UPDATE",
            (g.session["token_hash"],),
        )
        pending = row["totp_pending_secret"]
        still_possible = user["totp_secret"] is None and pending is not None
        # Only a real 6-digit code proves the phone is set up (no recovery codes).
        if still_possible and totp.use_totp_code(
            user["id"], totp.decrypt_secret(pending), code
        ):
            db.execute(
                "UPDATE users SET totp_secret = %s WHERE id = %s", (pending, user["id"])
            )
            db.execute(
                "UPDATE sessions SET totp_pending_secret = NULL WHERE token_hash = %s",
                (g.session["token_hash"],),
            )
            codes = totp.new_recovery_codes(user["id"])
            # Sessions opened with the password alone should not stay valid.
            sessions.end_other_sessions(user["id"])
            activated = True

    if not still_possible:
        # Already finished by a parallel request (or the setup is gone).
        lockout.forget_attempt(attempt)
        return redirect(url_for("account.index"))
    finish_attempt(attempt, "totp", username, activated, "totp_setup_failed")
    if not activated:
        error = "Wrong code. Check the time on your phone."
        page = render_template(
            "totp_setup.html", secret=totp.secret_for_display(secret), error=error
        )
        return page, 200

    log_event("2fa_enabled", WARNING, "two-factor authentication turned on")
    # Shown exactly once, in the page body (never in a URL, never cached).
    return render_template("totp_recovery_codes.html", codes=codes)


# --- Two-factor authentication: turning it off -----------------------------------


@bp.route("/2fa/disable", methods=["GET", "POST"])
@login_required
def totp_disable():
    if current_user_row()["totp_secret"] is None:
        return redirect(url_for("account.index"))
    response = reauth_redirect("account.totp_disable")
    if response:
        return response
    if request.method == "GET":
        return render_template("totp_disable.html")

    # Besides the recent password, a current code (or a recovery code) is
    # required: someone who only knows the password cannot remove the 2FA.
    username = g.user["username"]
    code = get_text(request.form, "code")[:64]
    attempt = start_attempt("totp", username, "2fa_disable_failed")
    if attempt is None:
        return render_template("totp_disable.html", error=LOCKED_ERROR), 429

    method = None
    with db.transaction():
        user = lock_user(g.user["id"])
        if user["totp_secret"] is not None:
            method = totp.check_second_factor(user["id"], user["totp_secret"], code)
        if method is not None:
            db.execute(
                "UPDATE users SET totp_secret = NULL, totp_last_step = NULL"
                " WHERE id = %s",
                (user["id"],),
            )
            db.execute("DELETE FROM recovery_codes WHERE user_id = %s", (user["id"],))
    finish_attempt(attempt, "totp", username, method is not None, "2fa_disable_failed")
    if method is None:
        return render_template("totp_disable.html", error="Wrong code."), 200

    log_event(
        "2fa_disabled",
        WARNING,
        "two-factor authentication turned off",
        second_factor=method,
    )
    flash("Two-factor authentication is off.")
    return redirect(url_for("account.index"))
