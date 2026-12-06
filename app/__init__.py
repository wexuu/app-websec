from flask import Flask, abort, render_template, request
from flask_wtf.csrf import CSRFError, CSRFProtect

from app import account, auth, db, forum, sessions
from app.config import load_config
from app.permissions import is_moderator, is_owner
from app.security_headers import add_security_headers
from app.security_log import WARNING, log_event
from app.validation import reject_nul_characters

csrf = CSRFProtect()


def create_app(test_config=None):
    app = Flask(__name__)
    app.config.update(load_config())
    if test_config:
        app.config.update(test_config)

    # Without a secret key the CSRF tokens could be forged. Fail at startup,
    # not on the first form.
    if not app.config["SECRET_KEY"]:
        raise RuntimeError("SECRET_KEY is not set")
    # Without it the TOTP secrets cannot be encrypted or read (app/totp.py).
    if len(app.config["TOTP_ENCRYPTION_KEY"]) < 32:
        raise RuntimeError(
            "TOTP_ENCRYPTION_KEY is missing or shorter than 32 characters"
        )

    app.teardown_appcontext(db.close_db)

    # Templates use these only to decide which buttons to show. The real
    # checks are in the views (app/forum.py).
    app.jinja_env.globals.update(is_owner=is_owner, is_moderator=is_moderator)

    # --- Runs before every request, in this order ---------------------------

    @app.before_request
    def check_host():
        # Answer only to our own host name.
        # /healthz is exempt so a platform health check by IP still works.
        app_host = app.config["APP_HOST"]
        if app_host and request.host != app_host and request.path != "/healthz":
            abort(400)

    # A NUL character in any form field or URL parameter -> 400.
    app.before_request(reject_nul_characters)

    @app.before_request
    def load_logged_in_user():
        # Static files and the health check never need the session (and
        # should not cost a database query).
        if request.endpoint in ("static", "healthz"):
            return
        sessions.load_session()

    # CSRFProtect adds its own before_request check for every POST/PUT/PATCH/
    # DELETE. Registered last, so the user is known when a failure is logged.
    csrf.init_app(app)

    app.after_request(add_security_headers)

    # --- Pages ---------------------------------------------------------------

    app.register_blueprint(auth.bp)
    app.register_blueprint(account.bp)

    app.register_blueprint(forum.bp)
    # The home page is the post list. Endpoint name "index" is used by url_for("index").
    app.add_url_rule("/", "index", forum.post_list)

    @app.route("/healthz")
    def healthz():
        # Deliberately does not touch the database: a database outage should
        # not make the platform kill and restart healthy app containers.
        return "ok"

    # --- Errors: fixed texts only, never exception details ------------

    @app.errorhandler(CSRFError)
    def csrf_failed(error):
        log_event("csrf_failed", WARNING, "missing or invalid CSRF token")
        return render_error(400, "Bad request", "The form expired. Please try again.")

    @app.errorhandler(400)
    def bad_request(error):
        return render_error(400, "Bad request", "The request could not be processed.")

    @app.errorhandler(403)
    def forbidden(error):
        return render_error(403, "Forbidden", "You are not allowed to do this.")

    @app.errorhandler(404)
    def not_found(error):
        return render_error(404, "Page not found", "This page does not exist.")

    @app.errorhandler(405)
    def method_not_allowed(error):
        return render_error(405, "Not allowed", "This action is not allowed here.")

    @app.errorhandler(500)
    def server_error(error):
        return render_error(500, "Server error", "Something went wrong.")

    return app


def render_error(status, title, message):
    return render_template("error.html", title=title, message=message), status
