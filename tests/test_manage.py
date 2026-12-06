"""Migration and the least-privilege app role."""

import psycopg
import pytest

from app import db, manage
from tests.conftest import TEST_APP_PASSWORD, TEST_APP_USER
from tests.helpers import assert_psycopg_error


def test_migrate_can_run_again(database_urls):
    with db.connect(database_urls["owner"]) as conn:
        manage.migrate(conn, TEST_APP_USER, TEST_APP_PASSWORD)
        manage.migrate(conn, TEST_APP_USER, TEST_APP_PASSWORD)


def test_app_role_has_no_extra_powers(database_urls):
    with db.connect(database_urls["owner"]) as conn:
        role = conn.execute(
            """
            SELECT rolsuper, rolcreaterole, rolcreatedb, rolcanlogin,
                   (SELECT count(*) FROM pg_auth_members m WHERE m.member = r.oid) AS m
            FROM pg_roles r WHERE rolname = %s
            """,
            (TEST_APP_USER,),
        ).fetchone()
    assert role["rolcanlogin"] is True
    assert role["rolsuper"] is False
    assert role["rolcreaterole"] is False
    assert role["rolcreatedb"] is False
    assert role["m"] == 0


def test_app_role_can_read_and_write_rows(database_urls, owner_db):
    with psycopg.connect(database_urls["app"], autocommit=True) as conn:
        conn.execute("INSERT INTO users (username, password_hash) VALUES ('x', 'y')")
        conn.execute("DELETE FROM users WHERE username = 'x'")


@pytest.mark.parametrize(
    "statement",
    [
        "DROP TABLE users",
        "CREATE TABLE evil (id int)",
        "ALTER TABLE users ADD COLUMN evil text",
        "TRUNCATE users",
        "CREATE ROLE evil",
    ],
)
def test_app_role_cannot_change_schema(database_urls, statement):
    assert_psycopg_error(
        psycopg.errors.InsufficientPrivilege, database_urls["app"], statement
    )


def test_check_app_role_rejects_powerful_role(database_urls):
    with db.connect(database_urls["owner"]) as conn:
        owner_name = conn.execute("SELECT current_user AS u").fetchone()["u"]
        with pytest.raises(RuntimeError):
            manage.check_app_role(conn, owner_name)  # the owner is a superuser locally


def test_main_needs_no_secret_key(database_urls, monkeypatch, capsys):
    monkeypatch.delenv("SECRET_KEY", raising=False)
    monkeypatch.setenv("DATABASE_URL", database_urls["owner"])
    monkeypatch.setenv("APP_DB_USER", TEST_APP_USER)
    monkeypatch.setenv("APP_DB_PASSWORD", TEST_APP_PASSWORD)
    assert manage.main(["manage", "migrate"]) == 0
    assert manage.main(["manage", "grant-moderator", "nobody"]) == 1
    assert manage.main(["manage"]) == 2


# --- Connection retry at job start-up (015) --------------------------------------


def test_unreachable_database_is_retried_then_fails_clearly(monkeypatch, capsys):
    waits = []
    monkeypatch.setattr(manage.time, "sleep", waits.append)  # do not really wait
    # Port 1 on this machine: nothing listens there, so every attempt fails.
    monkeypatch.setenv("DATABASE_URL", "postgresql://nobody@127.0.0.1:1/none")
    monkeypatch.setenv("APP_DB_USER", "x")
    monkeypatch.setenv("APP_DB_PASSWORD", "x")
    assert manage.main(["manage", "migrate"]) == 1
    assert waits == [2, 4, 8, 16, 30]  # 6 attempts, growing waits, then stop
    output = capsys.readouterr().out
    assert output.count("Database not reachable (attempt") == 5
    assert "still not reachable after 6 attempts" in output
    assert "Database error:" in output
    assert "Migration finished" not in output


def test_reachable_database_connects_at_the_first_attempt(
    database_urls, monkeypatch, capsys
):
    def no_waiting(seconds):
        raise AssertionError("should not wait")

    monkeypatch.setattr(manage.time, "sleep", no_waiting)
    attempts = []
    original_connect = manage.db.connect

    def counting_connect(url, connect_timeout=None):
        attempts.append(connect_timeout)
        return original_connect(url, connect_timeout=connect_timeout)

    monkeypatch.setattr(manage.db, "connect", counting_connect)
    monkeypatch.setenv("DATABASE_URL", database_urls["owner"])
    monkeypatch.setenv("APP_DB_USER", TEST_APP_USER)
    monkeypatch.setenv("APP_DB_PASSWORD", TEST_APP_PASSWORD)
    assert manage.main(["manage", "migrate"]) == 0
    assert attempts == [10]  # one attempt, with the 10-second connect timeout
    assert "Migration finished." in capsys.readouterr().out


def test_connection_comes_back_after_a_few_failures(database_urls, monkeypatch):
    waits = []
    monkeypatch.setattr(manage.time, "sleep", waits.append)
    original_connect = manage.db.connect
    calls = []

    def fails_twice(url, connect_timeout=None):
        calls.append(url)
        if len(calls) <= 2:
            raise psycopg.OperationalError("network not ready yet")
        return original_connect(url, connect_timeout=connect_timeout)

    monkeypatch.setattr(manage.db, "connect", fails_twice)
    with manage.connect_with_retry(database_urls["owner"]) as conn:
        assert conn.execute("SELECT 1 AS one").fetchone()["one"] == 1
    assert waits == [2, 4]
