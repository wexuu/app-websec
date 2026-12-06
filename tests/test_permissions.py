"""Authorization helpers. Test-only routes use them like the forum will."""

import pytest

from app import manage
from app.permissions import (
    login_required,
    require_moderator,
    require_owner,
    require_owner_or_moderator,
)
from tests.helpers import get_csrf_token, login, register


@pytest.fixture
def perm_client(db_app):
    """App with extra routes; the "object" is owned by user id 1 (alice)."""

    @db_app.route("/test/members-only")
    @login_required
    def members_only():
        return "members"

    @db_app.route("/test/edit", methods=["POST"])
    @login_required
    def edit():
        require_owner(1)
        return "edited"

    @db_app.route("/test/delete", methods=["POST"])
    @login_required
    def delete():
        require_owner_or_moderator(1)
        return "deleted"

    @db_app.route("/test/moderate", methods=["POST"])
    @login_required
    def moderate():
        require_moderator()
        return "moderated"

    client = db_app.test_client()
    register(client, "alice")
    register(client, "bob")
    return client


def post(client, path):
    return client.post(path, data={"csrf_token": get_csrf_token(client, "/")})


def test_anonymous_is_redirected_to_login(perm_client, capsys):
    response = perm_client.get("/test/members-only")
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/login")
    assert '"event": "access_denied"' in capsys.readouterr().out


def test_owner_may_edit(perm_client):
    login(perm_client, "alice")
    assert post(perm_client, "/test/edit").status_code == 200


def test_other_user_may_not_edit_or_delete(perm_client, capsys):
    login(perm_client, "bob")
    assert post(perm_client, "/test/edit").status_code == 403
    assert post(perm_client, "/test/delete").status_code == 403
    assert post(perm_client, "/test/moderate").status_code == 403
    assert '"reason": "not_owner"' in capsys.readouterr().out


def test_moderator_may_delete_but_not_edit(perm_client, owner_db):
    assert manage.grant_moderator(owner_db, "Bob")
    login(perm_client, "bob")
    assert post(perm_client, "/test/delete").status_code == 200
    assert post(perm_client, "/test/moderate").status_code == 200
    assert post(perm_client, "/test/edit").status_code == 403


def test_grant_moderator_unknown_user(owner_db):
    assert manage.grant_moderator(owner_db, "nobody") is False
