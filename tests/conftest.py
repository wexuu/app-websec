"""Shared test fixtures.

Tests that need PostgreSQL use the `db_app` / `db_client` fixtures and are
skipped unless TEST_DATABASE_URL is set to an OWNER connection, e.g. the
compose superuser:
    TEST_DATABASE_URL=postgresql://forum:localdevownerpassword@127.0.0.1:55432/forum

They never touch that database's data: a separate database "forum_test" is
created, migrated like production, and the app under test logs in with the
least-privilege role "forum_test_app" - so the tests also prove the role split.
"""

import os

import pytest
from psycopg.conninfo import make_conninfo

from app import create_app, db, manage

TEST_SECRET_KEY = "test-secret-key-only-for-tests"
TEST_TOTP_KEY = "test-totp-encryption-key-only-for-tests-0123456789"


def app_config(**extra):
    """Settings every test app needs, plus the given extra settings."""
    config = {"SECRET_KEY": TEST_SECRET_KEY, "TOTP_ENCRYPTION_KEY": TEST_TOTP_KEY}
    config.update(extra)
    return config


TEST_DB_NAME = "forum_test"
TEST_APP_USER = "forum_test_app"
TEST_APP_PASSWORD = "testapppassword"


@pytest.fixture
def app():
    """App without a database (pages that do not query it)."""
    return create_app(app_config(DATABASE_URL=""))


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture(scope="session")
def database_urls():
    """Create and migrate the test database once per test run."""
    owner_url = os.environ.get("TEST_DATABASE_URL")
    if not owner_url:
        pytest.skip("TEST_DATABASE_URL not set")

    with db.connect(owner_url) as conn:
        exists = conn.execute(
            "SELECT 1 FROM pg_database WHERE datname = %s", (TEST_DB_NAME,)
        ).fetchone()
        if not exists:
            conn.execute(f"CREATE DATABASE {TEST_DB_NAME}")  # noqa: S608 (constant)

    test_owner_url = make_conninfo(owner_url, dbname=TEST_DB_NAME)
    with db.connect(test_owner_url) as conn:
        manage.migrate(conn, TEST_APP_USER, TEST_APP_PASSWORD)

    test_app_url = make_conninfo(
        owner_url, dbname=TEST_DB_NAME, user=TEST_APP_USER, password=TEST_APP_PASSWORD
    )
    return {"owner": test_owner_url, "app": test_app_url}


@pytest.fixture
def owner_db(database_urls):
    """Owner connection for test setup/inspection. Empties all tables first."""
    with db.connect(database_urls["owner"]) as conn:
        # Every table is named, so nothing depends on CASCADE. Keep this list
        # in sync with app/schema.sql.
        conn.execute(
            "TRUNCATE users, sessions, login_failures, posts, comments,"
            " recovery_codes RESTART IDENTITY"
        )
        yield conn


@pytest.fixture
def db_app(database_urls, owner_db):
    return create_app(app_config(DATABASE_URL=database_urls["app"]))


@pytest.fixture
def db_client(db_app):
    return db_app.test_client()
