"""Posts and comments: CRUD, authorization, validation, safe output."""

import pytest

from app import forum, manage
from tests.helpers import get_csrf_token, login, logout, register

BIG = "x" * 20000


# --- Helpers ----------------------------------------------------------------


def post_form(client, path, data=None, token_path="/"):
    """POST with a valid CSRF token."""
    fields = {"csrf_token": get_csrf_token(client, token_path)}
    fields.update(data or {})
    return client.post(path, data=fields)


def make_post(client, title="Hello", body="First post"):
    """Create a post as the logged-in user and return its id."""
    response = post_form(client, "/posts/new", {"title": title, "body": body})
    assert response.status_code == 302
    return int(response.headers["Location"].rsplit("/", 1)[1])


def make_comment(client, post_id, body="A comment"):
    response = post_form(client, f"/posts/{post_id}/comments", {"body": body})
    assert response.status_code == 302


def switch_user(client, username):
    logout(client)
    login(client, username)


def count(owner_db, table):
    return owner_db.execute(f"SELECT count(*) AS n FROM {table}").fetchone()["n"]  # noqa: S608


@pytest.fixture
def users(db_client, owner_db):
    """alice and bob are registered; alice is logged in. carol is a moderator."""
    register(db_client, "alice")
    register(db_client, "bob")
    register(db_client, "carol")
    manage.grant_moderator(owner_db, "carol")
    login(db_client, "alice")
    return db_client


@pytest.fixture
def alice_post(users):
    """A post and a comment, both by alice. Returns (post_id, comment_id)."""
    post_id = make_post(users)
    make_comment(users, post_id, "alice comment")
    return post_id, 1


# --- CRUD round trip --------------------------------------------------------


def test_post_round_trip(users):
    post_id = make_post(users, "My title", "My text")
    page = users.get(f"/posts/{post_id}").get_data(as_text=True)
    assert "My title" in page and "My text" in page

    response = post_form(
        users,
        f"/posts/{post_id}/edit",
        {"title": "New title", "body": "New text"},
    )
    assert response.status_code == 302
    page = users.get(f"/posts/{post_id}").get_data(as_text=True)
    assert "New title" in page and "New text" in page
    assert "(edited)" in page

    response = post_form(users, f"/posts/{post_id}/delete")
    assert response.status_code == 302
    assert users.get(f"/posts/{post_id}").status_code == 404


def test_comment_round_trip(users):
    post_id = make_post(users)
    make_comment(users, post_id, "first words")
    assert "first words" in users.get(f"/posts/{post_id}").get_data(as_text=True)

    response = post_form(users, "/comments/1/edit", {"body": "changed words"})
    assert response.status_code == 302
    page = users.get(f"/posts/{post_id}").get_data(as_text=True)
    assert "changed words" in page and "first words" not in page

    response = post_form(users, "/comments/1/delete")
    assert response.status_code == 302
    assert "changed words" not in users.get(f"/posts/{post_id}").get_data(as_text=True)


def test_deleting_a_post_deletes_its_comments(users, owner_db):
    post_id = make_post(users)
    make_comment(users, post_id)
    post_form(users, f"/posts/{post_id}/delete")
    assert count(owner_db, "comments") == 0


def test_edit_forms_are_prefilled(users):
    post_id = make_post(users, "Prefilled title", "Prefilled body")
    make_comment(users, post_id, "Prefilled comment")
    assert b"Prefilled title" in users.get(f"/posts/{post_id}/edit").data
    assert b"Prefilled comment" in users.get("/comments/1/edit").data


def test_posts_are_listed_newest_first_with_pages(users):
    for number in range(12):
        make_post(users, f"Post number {number:02d}")
    first = users.get("/").get_data(as_text=True)
    assert "Post number 11" in first and "Post number 02" in first
    assert "Post number 01" not in first
    assert "Older posts" in first
    assert first.index("Post number 11") < first.index("Post number 10")
    second = users.get("/?page=2").get_data(as_text=True)
    assert "Post number 01" in second and "Post number 00" in second
    assert "Older posts" not in second


@pytest.mark.parametrize("page", ["0", "-1", "abc", "99999999999999999999", "10001"])
def test_bad_page_number_is_404(users, page):
    assert users.get(f"/?page={page}").status_code == 404


# --- Reading is open, writing needs login -------------------------------------


def test_anonymous_can_read(users, alice_post):
    logout(users)
    post_id, _ = alice_post
    assert users.get("/").status_code == 200
    page = users.get(f"/posts/{post_id}").get_data(as_text=True)
    assert "alice comment" in page
    assert "Delete post" not in page and "Edit" not in page


@pytest.mark.parametrize(
    "path",
    [
        "/posts/new",
        "/posts/1/edit",
        "/comments/1/edit",
    ],
)
def test_anonymous_is_redirected_from_forms(users, alice_post, path):
    logout(users)
    response = users.get(path)
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/login")


@pytest.mark.parametrize(
    "path",
    [
        "/posts/new",
        "/posts/1/edit",
        "/posts/1/delete",
        "/posts/1/comments",
        "/comments/1/edit",
        "/comments/1/delete",
    ],
)
def test_anonymous_cannot_change_anything(users, alice_post, owner_db, path):
    logout(users)
    response = post_form(users, path, {"title": "t", "body": "b"}, token_path="/login")
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/login")
    assert count(owner_db, "posts") == 1
    assert count(owner_db, "comments") == 1
    row = owner_db.execute("SELECT title, body FROM posts").fetchone()
    assert (row["title"], row["body"]) == ("Hello", "First post")


# --- GET never changes state; CSRF -----------------------------------------------


@pytest.mark.parametrize(
    "path",
    ["/posts/1/delete", "/posts/1/comments", "/comments/1/delete"],
)
def test_get_on_change_urls_is_refused(users, alice_post, owner_db, path):
    assert users.get(path).status_code == 405
    assert count(owner_db, "posts") == 1
    assert count(owner_db, "comments") == 1


def test_get_pages_do_not_change_data(users, alice_post, owner_db):
    before = owner_db.execute("SELECT * FROM posts").fetchall()
    for path in ["/", "/posts/1", "/posts/1/edit", "/comments/1/edit", "/posts/new"]:
        users.get(path)
    assert owner_db.execute("SELECT * FROM posts").fetchall() == before
    assert count(owner_db, "comments") == 1


@pytest.mark.parametrize(
    "path",
    [
        "/posts/new",
        "/posts/1/edit",
        "/posts/1/delete",
        "/posts/1/comments",
        "/comments/1/edit",
        "/comments/1/delete",
    ],
)
def test_post_without_csrf_token_is_rejected(users, alice_post, owner_db, path):
    response = users.post(path, data={"title": "t", "body": "b"})
    assert response.status_code == 400
    assert count(owner_db, "posts") == 1
    assert count(owner_db, "comments") == 1
    assert owner_db.execute("SELECT title FROM posts").fetchone()["title"] == "Hello"


# --- Authorization -----------------------------------------------------------------


def test_other_user_cannot_edit_post(users, alice_post, owner_db, capsys):
    switch_user(users, "bob")
    capsys.readouterr()
    assert users.get("/posts/1/edit").status_code == 403
    response = post_form(users, "/posts/1/edit", {"title": "Hacked", "body": "Hacked"})
    assert response.status_code == 403
    row = owner_db.execute("SELECT title, body FROM posts").fetchone()
    assert (row["title"], row["body"]) == ("Hello", "First post")
    assert '"event": "access_denied"' in capsys.readouterr().out


def test_other_user_cannot_delete_post(users, alice_post, owner_db, capsys):
    switch_user(users, "bob")
    capsys.readouterr()
    assert post_form(users, "/posts/1/delete").status_code == 403
    assert count(owner_db, "posts") == 1
    log = capsys.readouterr().out
    assert '"event": "access_denied"' in log
    assert '"username": "bob"' in log


def test_other_user_cannot_edit_comment(users, alice_post, owner_db):
    switch_user(users, "bob")
    assert users.get("/comments/1/edit").status_code == 403
    response = post_form(users, "/comments/1/edit", {"body": "Hacked"})
    assert response.status_code == 403
    body = owner_db.execute("SELECT body FROM comments").fetchone()["body"]
    assert body == "alice comment"


def test_other_user_cannot_delete_comment(users, alice_post, owner_db):
    switch_user(users, "bob")
    assert post_form(users, "/comments/1/delete").status_code == 403
    assert count(owner_db, "comments") == 1


def test_buttons_are_shown_only_to_allowed_users(users, alice_post):
    post_id, _ = alice_post
    page = users.get(f"/posts/{post_id}").get_data(as_text=True)
    assert "Delete post" in page and "Delete comment" in page and "Edit" in page
    switch_user(users, "bob")
    page = users.get(f"/posts/{post_id}").get_data(as_text=True)
    assert "Delete post" not in page and "Delete comment" not in page
    assert "Edit" not in page
    switch_user(users, "carol")
    page = users.get(f"/posts/{post_id}").get_data(as_text=True)
    assert "Delete post" in page and "Delete comment" in page
    assert "Edit" not in page


def test_user_can_comment_on_someone_elses_post(users, alice_post):
    switch_user(users, "bob")
    make_comment(users, 1, "bob was here")
    assert "bob was here" in users.get("/posts/1").get_data(as_text=True)


def test_moderator_can_delete_but_not_edit(users, alice_post, owner_db, capsys):
    switch_user(users, "carol")
    assert users.get("/posts/1/edit").status_code == 403
    assert (
        post_form(users, "/posts/1/edit", {"title": "x", "body": "y"}).status_code
        == 403
    )
    assert post_form(users, "/comments/1/edit", {"body": "y"}).status_code == 403
    assert owner_db.execute("SELECT title FROM posts").fetchone()["title"] == "Hello"

    capsys.readouterr()
    assert post_form(users, "/comments/1/delete").status_code == 302
    assert count(owner_db, "comments") == 0
    assert post_form(users, "/posts/1/delete").status_code == 302
    assert count(owner_db, "posts") == 0
    log = capsys.readouterr().out
    assert log.count('"event": "moderator_delete"') == 2
    assert '"kind": "post"' in log and '"kind": "comment"' in log
    assert '"username": "carol"' in log


def test_author_delete_is_not_logged_as_moderator_delete(users, alice_post, capsys):
    capsys.readouterr()
    post_form(users, "/posts/1/delete")
    log = capsys.readouterr().out
    assert '"event": "post_deleted"' in log
    assert "moderator_delete" not in log


def test_moderator_deleting_own_post_is_a_normal_delete(users, capsys):
    switch_user(users, "carol")
    post_id = make_post(users)
    capsys.readouterr()
    post_form(users, f"/posts/{post_id}/delete")
    assert "moderator_delete" not in capsys.readouterr().out


# --- Unknown ids -----------------------------------------------------------------


@pytest.mark.parametrize("bad_id", ["999", "0", "abc", "-1", "99999999999999999999999"])
def test_unknown_or_bad_id_is_404(users, bad_id):
    assert users.get(f"/posts/{bad_id}").status_code == 404
    assert users.get(f"/posts/{bad_id}/edit").status_code == 404
    assert users.get(f"/comments/{bad_id}/edit").status_code == 404
    assert post_form(users, f"/posts/{bad_id}/delete").status_code == 404
    assert (
        post_form(users, f"/posts/{bad_id}/comments", {"body": "x"}).status_code == 404
    )
    assert post_form(users, f"/comments/{bad_id}/delete").status_code == 404
    assert (
        post_form(users, f"/comments/{bad_id}/edit", {"body": "x"}).status_code == 404
    )


def test_404_page_is_generic(users):
    page = users.get("/posts/999").get_data(as_text=True)
    assert "Page not found" in page and "Traceback" not in page


# --- Validation -------------------------------------------------------------------


@pytest.mark.parametrize(
    "title, body",
    [
        ("", "text"),
        ("   ", "text"),
        ("title", ""),
        ("title", "   "),
        ("t" * 201, "text"),
        ("title", "b" * 10001),
        ("ti\x00tle", "text"),
        ("title", "te\x00xt"),
        ("", BIG),
    ],
)
def test_bad_post_input_is_rejected(users, owner_db, title, body):
    response = post_form(users, "/posts/new", {"title": title, "body": body})
    assert response.status_code == 400
    assert count(owner_db, "posts") == 0


def test_limits_are_accepted_exactly(users):
    make_post(users, "t" * 200, "b" * 10000)


def test_bad_edit_input_is_rejected(users, alice_post, owner_db):
    for data in [{"title": "", "body": "x"}, {"title": "x", "body": "b" * 10001}]:
        assert post_form(users, "/posts/1/edit", data).status_code == 400
    assert owner_db.execute("SELECT title FROM posts").fetchone()["title"] == "Hello"


@pytest.mark.parametrize("text", ["", "   ", "c" * 2001, "co\x00mment"])
def test_bad_comment_input_is_rejected(users, alice_post, owner_db, text):
    response = post_form(users, "/posts/1/comments", {"body": text})
    assert response.status_code == 400
    assert count(owner_db, "comments") == 1
    response = post_form(users, "/comments/1/edit", {"body": text})
    assert response.status_code == 400
    body = owner_db.execute("SELECT body FROM comments").fetchone()["body"]
    assert body == "alice comment"


def test_error_keeps_what_the_user_typed(users):
    response = post_form(users, "/posts/new", {"title": "Kept title", "body": ""})
    assert b"Kept title" in response.data
    assert b"Text is required." in response.data


# --- Safe output and SQL injection -------------------------------------

SCRIPT = "<script>alert(1)</script>"


def test_html_in_content_is_escaped(users):
    post_id = make_post(users, SCRIPT, SCRIPT + " body")
    make_comment(users, post_id, SCRIPT + " comment")
    for path in [f"/posts/{post_id}", "/", f"/posts/{post_id}/edit"]:
        page = users.get(path).get_data(as_text=True)
        assert SCRIPT not in page
        assert "&lt;script&gt;" in page
    assert SCRIPT not in users.get("/comments/1/edit").get_data(as_text=True)


def test_attribute_breaking_text_is_escaped(users):
    evil = '"><img src=x onerror=alert(1)>'
    post_id = make_post(users, evil, evil)
    assert evil not in users.get(f"/posts/{post_id}/edit").get_data(as_text=True)
    assert "<img src=x" not in users.get(f"/posts/{post_id}").get_data(as_text=True)


def test_markdown_is_not_rendered(users):
    post_id = make_post(users, "t", "**bold** [link](http://x.test)")
    page = users.get(f"/posts/{post_id}").get_data(as_text=True)
    assert "**bold**" in page
    assert "<strong>" not in page and '<a href="http://x.test"' not in page


def test_sql_injection_string_is_plain_text(users, owner_db):
    evil = "'); DROP TABLE posts; --"
    post_id = make_post(users, evil, evil)
    make_comment(users, post_id, evil)
    assert count(owner_db, "posts") == 1
    stored = owner_db.execute("SELECT title, body FROM posts").fetchone()
    assert stored["title"] == evil and stored["body"] == evil
    page = users.get(f"/posts/{post_id}").get_data(as_text=True)
    assert "DROP TABLE posts" in page
    # The page escapes the quote, so check the readable part only.
    assert "&#39;); DROP TABLE posts; --" in page


def test_injection_in_url_and_page_parameter(users):
    assert users.get("/posts/1 OR 1=1").status_code == 404
    assert users.get("/?page=1;DROP TABLE posts").status_code == 404


def test_line_breaks_are_kept_in_the_text(users):
    post_id = make_post(users, "t", "line one\nline two")
    page = users.get(f"/posts/{post_id}").get_data(as_text=True)
    assert "line one\nline two" in page
    assert "<br" not in page


def test_nothing_sensitive_in_urls(users):
    response = post_form(users, "/posts/new", {"title": "t", "body": "b"})
    assert "csrf" not in response.headers["Location"]
    assert "?" not in response.headers["Location"]


def test_app_role_has_rights_on_forum_tables(database_urls, db_client, users):
    # The tests above already write as the least-privilege app role. This also
    # checks it cannot change the tables themselves.
    import psycopg

    with psycopg.connect(database_urls["app"], autocommit=True) as conn:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("ALTER TABLE posts ADD COLUMN x int")
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("DROP TABLE comments")


# --- Further authorization and deletion checks ---------------------------------------


def test_post_author_has_no_rights_on_other_peoples_comments(
    users, alice_post, owner_db
):
    # bob comments on alice's post; owning the POST gives alice no right to
    # edit or delete bob's COMMENT.
    switch_user(users, "bob")
    make_comment(users, alice_post[0], "bob comment")
    bob_comment = owner_db.execute(
        "SELECT id FROM comments WHERE body = 'bob comment'"
    ).fetchone()["id"]
    switch_user(users, "alice")
    assert users.get(f"/comments/{bob_comment}/edit").status_code == 403
    assert (
        post_form(users, f"/comments/{bob_comment}/edit", {"body": "x"}).status_code
        == 403
    )
    assert post_form(users, f"/comments/{bob_comment}/delete").status_code == 403
    body = owner_db.execute(
        "SELECT body FROM comments WHERE id = %s", (bob_comment,)
    ).fetchone()["body"]
    assert body == "bob comment"


def test_edit_after_delete_gives_404_and_changes_nothing(users, alice_post, owner_db):
    owner_db.execute("DELETE FROM posts")  # e.g. a moderator deleted it meanwhile
    response = post_form(users, "/posts/1/edit", {"title": "new", "body": "new"})
    assert response.status_code == 404
    assert count(owner_db, "posts") == 0
    response = post_form(users, "/comments/1/edit", {"body": "new"})
    assert response.status_code == 404


def deleted_right_after_lookup(monkeypatch, owner_db, function_name, table):
    """Make the view's lookup succeed, then delete the row before the view
    writes - exactly the moment between "found it" and "UPDATE/DELETE"."""
    original = getattr(forum, function_name)

    def lookup_then_delete(id_text):
        item = original(id_text)
        owner_db.execute(f"DELETE FROM {table} WHERE id = %s", (item["id"],))  # noqa: S608
        return item

    monkeypatch.setattr(forum, function_name, lookup_then_delete)


@pytest.mark.parametrize(
    ("path", "function_name", "table", "data"),
    [
        ("/posts/1/edit", "get_post_or_404", "posts", {"title": "new", "body": "new"}),
        ("/posts/1/delete", "get_post_or_404", "posts", {}),
        ("/comments/1/edit", "get_comment_or_404", "comments", {"body": "new"}),
        ("/comments/1/delete", "get_comment_or_404", "comments", {}),
    ],
)
def test_deleted_between_lookup_and_write_gives_404(
    users, alice_post, owner_db, monkeypatch, capsys, path, function_name, table, data
):
    deleted_right_after_lookup(monkeypatch, owner_db, function_name, table)
    capsys.readouterr()
    response = post_form(users, path, data)
    assert response.status_code == 404
    assert count(owner_db, "posts") + count(owner_db, "comments") <= 1
    output = capsys.readouterr().out
    assert "_edited" not in output and "_deleted" not in output  # no false log line


def test_comment_on_deleted_post_gives_404(users, alice_post, owner_db):
    owner_db.execute("DELETE FROM posts")
    response = post_form(users, "/posts/1/comments", {"body": "late comment"})
    assert response.status_code == 404
    assert count(owner_db, "comments") == 0


def test_pending_2fa_session_cannot_post(users, owner_db):
    # A session that still waits for the second factor is not logged in.
    owner_db.execute("UPDATE sessions SET second_factor_pending = true")
    response = post_form(users, "/posts/new", {"title": "t", "body": "b"}, "/login")
    assert response.headers["Location"].endswith("/login")
    assert count(owner_db, "posts") == 0
