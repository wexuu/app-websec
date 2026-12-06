"""Posts and comments.

Content is PLAIN TEXT. It is always shown with {{ value }} (escaped), never as HTML.
Rules used in every view:
  - reading is GET and open to everybody;
  - changing anything is POST (CSRF is checked automatically) and needs login;
  - edit: only the author. delete: the author or a moderator. Checked here on
    the server, not just by hiding buttons in the templates.
"""

from flask import (
    Blueprint,
    abort,
    flash,
    g,
    redirect,
    render_template,
    request,
    url_for,
)

from app import db
from app.permissions import login_required, require_owner, require_owner_or_moderator
from app.security_log import INFO, log_event
from app.validation import check_length, get_text, parse_id

bp = Blueprint("forum", __name__)

POSTS_PER_PAGE = 10
MAX_PAGE = 10000  # keeps the OFFSET number small
TITLE_MAX = 200
POST_BODY_MAX = 10000
COMMENT_MAX = 2000

POST_COLUMNS = """
    p.id, p.title, p.body, p.author_id, p.created_at, p.updated_at, u.username
    FROM posts p JOIN users u ON u.id = p.author_id
"""


# --- Small helpers -------------------------------------------------------------


def get_post_or_404(post_id_text):
    """Find the post for an id from the URL. A bad or unknown id gives 404."""
    post_id = parse_id(post_id_text)
    if post_id is None:
        abort(404)
    post = db.query_one("SELECT " + POST_COLUMNS + " WHERE p.id = %s", (post_id,))
    if post is None:
        abort(404)
    return post


def get_comment_or_404(comment_id_text):
    comment_id = parse_id(comment_id_text)
    if comment_id is None:
        abort(404)
    comment = db.query_one(
        "SELECT id, post_id, author_id, body FROM comments WHERE id = %s",
        (comment_id,),
    )
    if comment is None:
        abort(404)
    return comment


def show_post_page(post, error=None, comment_text="", status=200):
    """Render a post with its comments (also used to show a comment error)."""
    comments = db.query_all(
        """
        SELECT c.id, c.body, c.author_id, c.created_at, c.updated_at, u.username
        FROM comments c JOIN users u ON u.id = c.author_id
        WHERE c.post_id = %s ORDER BY c.created_at, c.id
        """,
        (post["id"],),
    )
    page = render_template(
        "post.html",
        post=post,
        comments=comments,
        error=error,
        comment_text=comment_text,
    )
    return page, status


def log_moderator_delete(kind, item_id, author_id):
    """Moderator deletions of other people's content get their own event."""
    if g.user["id"] != author_id:
        log_event(
            "moderator_delete",
            INFO,
            "moderator deleted content",
            kind=kind,
            item_id=item_id,
            author_id=author_id,
        )


# --- Post list and single post (open to everybody) ------------------------------


def post_list():
    """Home page: newest posts first, 10 per page. Registered as "/" in create_app."""
    page = parse_id(request.args.get("page", "1"))
    if page is None or page > MAX_PAGE:
        abort(404)
    # Ask for one extra row: if we get it, there is a next page.
    rows = db.query_all(
        "SELECT p.id, p.title, p.created_at, u.username"
        " FROM posts p JOIN users u ON u.id = p.author_id"
        " ORDER BY p.created_at DESC, p.id DESC LIMIT %s OFFSET %s",
        (POSTS_PER_PAGE + 1, (page - 1) * POSTS_PER_PAGE),
    )
    return render_template(
        "index.html",
        posts=rows[:POSTS_PER_PAGE],
        page=page,
        has_next=len(rows) > POSTS_PER_PAGE,
    )


@bp.route("/posts/<post_id>")
def view_post(post_id):
    return show_post_page(get_post_or_404(post_id))


# --- Posts: create, edit, delete ------------------------------------------------


@bp.route("/posts/new", methods=["GET", "POST"])
@login_required
def new_post():
    if request.method == "GET":
        return render_template("post_form.html", heading="New post")

    title = get_text(request.form, "title")
    body = get_text(request.form, "body")
    error = check_length(title, "Title", 1, TITLE_MAX) or check_length(
        body, "Text", 1, POST_BODY_MAX
    )
    if error:
        page = render_template(
            "post_form.html", heading="New post", error=error, title=title, body=body
        )
        return page, 400

    row = db.query_one(
        "INSERT INTO posts (author_id, title, body) VALUES (%s, %s, %s) RETURNING id",
        (g.user["id"], title, body),
    )
    log_event("post_created", INFO, "post created", post_id=row["id"])
    return redirect(url_for("forum.view_post", post_id=row["id"]))


@bp.route("/posts/<post_id>/edit", methods=["GET", "POST"])
@login_required
def edit_post(post_id):
    post = get_post_or_404(post_id)
    require_owner(post["author_id"])  # only the author may edit

    if request.method == "GET":
        return render_template(
            "post_form.html",
            heading="Edit post",
            title=post["title"],
            body=post["body"],
        )

    title = get_text(request.form, "title")
    body = get_text(request.form, "body")
    error = check_length(title, "Title", 1, TITLE_MAX) or check_length(
        body, "Text", 1, POST_BODY_MAX
    )
    if error:
        page = render_template(
            "post_form.html", heading="Edit post", error=error, title=title, body=body
        )
        return page, 400

    # author_id in the WHERE as a second safety net; 0 rows changed means the
    # post was deleted meanwhile (e.g. by a moderator) -> 404.
    changed = db.execute(
        "UPDATE posts SET title = %s, body = %s, updated_at = now()"
        " WHERE id = %s AND author_id = %s",
        (title, body, post["id"], g.user["id"]),
    )
    if changed == 0:
        abort(404)
    log_event("post_edited", INFO, "post edited", post_id=post["id"])
    return redirect(url_for("forum.view_post", post_id=post["id"]))


@bp.route("/posts/<post_id>/delete", methods=["POST"])
@login_required
def delete_post(post_id):
    post = get_post_or_404(post_id)
    require_owner_or_moderator(post["author_id"])  # author or moderator

    if db.execute("DELETE FROM posts WHERE id = %s", (post["id"],)) == 0:
        abort(404)  # already deleted by someone else a moment ago
    log_event("post_deleted", INFO, "post deleted", post_id=post["id"])
    log_moderator_delete("post", post["id"], post["author_id"])
    flash("Post deleted.")
    return redirect(url_for("index"))


# --- Comments: create, edit, delete ---------------------------------------------


@bp.route("/posts/<post_id>/comments", methods=["POST"])
@login_required
def new_comment(post_id):
    post = get_post_or_404(post_id)
    text = get_text(request.form, "body")
    error = check_length(text, "Comment", 1, COMMENT_MAX)
    if error:
        return show_post_page(post, error=error, comment_text=text, status=400)

    row = db.query_one(
        "INSERT INTO comments (post_id, author_id, body) VALUES (%s, %s, %s)"
        " RETURNING id",
        (post["id"], g.user["id"], text),
    )
    log_event(
        "comment_created",
        INFO,
        "comment created",
        comment_id=row["id"],
        post_id=post["id"],
    )
    return redirect(url_for("forum.view_post", post_id=post["id"]))


@bp.route("/comments/<comment_id>/edit", methods=["GET", "POST"])
@login_required
def edit_comment(comment_id):
    comment = get_comment_or_404(comment_id)
    require_owner(comment["author_id"])  # only the author may edit

    if request.method == "GET":
        return render_template(
            "comment_form.html", comment=comment, text=comment["body"]
        )

    text = get_text(request.form, "body")
    error = check_length(text, "Comment", 1, COMMENT_MAX)
    if error:
        page = render_template(
            "comment_form.html", comment=comment, text=text, error=error
        )
        return page, 400

    changed = db.execute(
        "UPDATE comments SET body = %s, updated_at = now()"
        " WHERE id = %s AND author_id = %s",
        (text, comment["id"], g.user["id"]),
    )
    if changed == 0:
        abort(404)  # deleted meanwhile
    log_event("comment_edited", INFO, "comment edited", comment_id=comment["id"])
    return redirect(url_for("forum.view_post", post_id=comment["post_id"]))


@bp.route("/comments/<comment_id>/delete", methods=["POST"])
@login_required
def delete_comment(comment_id):
    comment = get_comment_or_404(comment_id)
    require_owner_or_moderator(comment["author_id"])  # author or moderator

    if db.execute("DELETE FROM comments WHERE id = %s", (comment["id"],)) == 0:
        abort(404)  # already deleted (or its post was deleted) a moment ago
    log_event("comment_deleted", INFO, "comment deleted", comment_id=comment["id"])
    log_moderator_delete("comment", comment["id"], comment["author_id"])
    return redirect(url_for("forum.view_post", post_id=comment["post_id"]))
