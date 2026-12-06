"""Server-side authorization checks. Use them in EVERY view that reads
or changes something that belongs to a user. Hiding a button in the template
is not a security check; these functions are.

    @bp.route("/posts/<int:post_id>/delete", methods=["POST"])
    @login_required
    def delete_post(post_id):
        post = db.query_one("SELECT id, author_id FROM posts WHERE id = %s", (post_id,))
        if post is None:
            abort(404)
        require_owner_or_moderator(post["author_id"])
        ...
"""

from functools import wraps

from flask import abort, g, redirect, url_for

from app.security_log import WARNING, log_event


def login_required(view):
    """Decorator: only logged-in users may call the view.

    Anybody else is sent to the login page (and the attempt is logged)."""

    @wraps(view)
    def wrapped_view(*args, **kwargs):
        if g.user is None:
            log_event(
                "access_denied", WARNING, "login required", reason="not_logged_in"
            )
            return redirect(url_for("auth.login"))
        return view(*args, **kwargs)

    return wrapped_view


def is_moderator():
    return g.user is not None and g.user["role"] == "moderator"


def is_owner(owner_id):
    return g.user is not None and g.user["id"] == owner_id


def require_owner(owner_id):
    """Stop with 403 unless the logged-in user owns the object (e.g. editing a post)."""
    if not is_owner(owner_id):
        _deny("not_owner")


def require_owner_or_moderator(owner_id):
    """Stop with 403 unless the user owns the object or is a moderator (deleting)."""
    if not (is_owner(owner_id) or is_moderator()):
        _deny("not_owner_or_moderator")


def require_moderator():
    """Stop with 403 unless the user is a moderator."""
    if not is_moderator():
        _deny("not_moderator")


def _deny(reason):
    log_event("access_denied", WARNING, "forbidden", reason=reason)
    abort(403)
