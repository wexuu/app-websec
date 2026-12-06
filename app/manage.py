"""Admin commands, run as the Cloud Run job (or locally with docker compose):

    python -m app.manage migrate
    python -m app.manage grant-moderator <username>
    python -m app.manage reset-2fa <username>

They connect as the schema OWNER (PG* variables in the cloud, DATABASE_URL
locally) and do NOT need SECRET_KEY: they never start the web app.
"""

import os
import sys
import time
from pathlib import Path

import psycopg
from psycopg import sql

from app import db
from app.security_log import WARNING, log_event

SCHEMA_FILE = Path(__file__).parent / "schema.sql"

# Connecting at job start-up. Google documents that with Direct VPC egress "you
# might experience connection establishment delays of a minute or more on
# instance startup", and Cloud SQL recommends waiting with an exponential
# backoff between first connection attempts. So: each attempt gives up after
# 10 seconds, and the waits between attempts grow 2, 4, 8, 16, 30 seconds.
# Worst case about 2 minutes (6 attempts), well inside the job's 10-minute
# timeout. Only CONNECTING is retried - never SQL: if the migration itself
# fails, its transaction is rolled back and the job fails.
CONNECT_TIMEOUT = 10  # seconds per attempt
WAITS_BETWEEN_ATTEMPTS = [2, 4, 8, 16, 30]  # seconds; 6 attempts in total


def connect_with_retry(database_url):
    """Open a connection, retrying a few times while the network starts up.
    Raises psycopg.OperationalError if the last attempt fails too."""
    attempts = len(WAITS_BETWEEN_ATTEMPTS) + 1
    for attempt in range(1, attempts + 1):
        try:
            return db.connect(database_url, connect_timeout=CONNECT_TIMEOUT)
        except psycopg.OperationalError as error:
            if attempt == attempts:
                print(f"Database still not reachable after {attempts} attempts.")
                raise
            wait = WAITS_BETWEEN_ATTEMPTS[attempt - 1]
            # libpq's message names host and port, never the password.
            print(
                f"Database not reachable (attempt {attempt} of {attempts}): "
                f"{str(error).strip()} - trying again in {wait} s."
            )
            time.sleep(wait)


def migrate(conn, app_user, app_password):
    """Apply the schema and create/limit the app's database role.

    Everything runs in ONE transaction: if any step fails, nothing changes.
    Safe to run repeatedly.
    """
    with conn.transaction():
        # 1. Tables (all statements use IF NOT EXISTS).
        conn.execute(SCHEMA_FILE.read_text())

        # 2. The app's login role. CREATE ROLE cannot take query parameters,
        #    so names and the password are quoted by psycopg's sql module.
        role_exists = conn.execute(
            "SELECT 1 FROM pg_roles WHERE rolname = %s", (app_user,)
        ).fetchone()
        if role_exists:
            statement = "ALTER ROLE {} WITH LOGIN PASSWORD {}"
        else:
            # Defaults of CREATE ROLE: NOSUPERUSER NOCREATEDB NOCREATEROLE
            # NOREPLICATION NOBYPASSRLS. Checked below, not just assumed.
            statement = "CREATE ROLE {} WITH LOGIN PASSWORD {}"
        conn.execute(
            sql.SQL(statement).format(
                sql.Identifier(app_user), sql.Literal(app_password)
            )
        )

        # 3. Least privilege: connect to THIS database, read/write rows, nothing else.
        database = conn.execute("SELECT current_database() AS name").fetchone()["name"]
        grants = [
            # Only the roles granted below may connect to this database.
            "REVOKE ALL ON DATABASE {database} FROM PUBLIC",
            "GRANT CONNECT ON DATABASE {database} TO {app}",
            "GRANT USAGE ON SCHEMA public TO {app}",
            "GRANT SELECT, INSERT, UPDATE, DELETE"
            " ON ALL TABLES IN SCHEMA public TO {app}",
            "GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {app}",
        ]
        for grant in grants:
            conn.execute(
                sql.SQL(grant).format(
                    database=sql.Identifier(database), app=sql.Identifier(app_user)
                )
            )

        # 4. Fail loudly if the app role can do more than it should.
        check_app_role(conn, app_user)


def check_app_role(conn, app_user):
    """Raise an error if the app role is a superuser, may create roles or
    databases, or is a member of any other role (e.g. cloudsqlsuperuser)."""
    role = conn.execute(
        """
        SELECT rolsuper, rolcreaterole, rolcreatedb, rolreplication, rolbypassrls,
               (SELECT count(*) FROM pg_auth_members m WHERE m.member = r.oid)
                   AS memberships
        FROM pg_roles r
        WHERE rolname = %s
        """,
        (app_user,),
    ).fetchone()
    too_powerful = (
        role["rolsuper"]
        or role["rolcreaterole"]
        or role["rolcreatedb"]
        or role["rolreplication"]
        or role["rolbypassrls"]
        or role["memberships"] > 0
    )
    if too_powerful:
        raise RuntimeError(f"Role {app_user} has more privileges than allowed: {role}")
    print(f"Role {app_user}: login only, no extra attributes, no role memberships.")


def grant_moderator(conn, username):
    """Give an existing user the moderator role. Returns True if a user was found."""
    changed = conn.execute(
        "UPDATE users SET role = 'moderator' WHERE username = %s",
        (username.strip().lower(),),
    ).rowcount
    return changed == 1


def reset_two_factor(conn, username):
    """Last resort when a user lost the phone AND the recovery codes: turn 2FA
    off and end the user's sessions. Only someone with access to the migration
    job (the team, via the pipeline) can run it, after checking the person's
    identity outside the app. Returns True if a user was found."""
    with conn.transaction():
        row = conn.execute(
            "UPDATE users SET totp_secret = NULL, totp_last_step = NULL"
            " WHERE username = %s RETURNING id",
            (username.strip().lower(),),
        ).fetchone()
        if row is None:
            return False
        conn.execute("DELETE FROM recovery_codes WHERE user_id = %s", (row["id"],))
        conn.execute("DELETE FROM sessions WHERE user_id = %s", (row["id"],))
    return True


def main(argv):
    try:
        return run_command(argv)
    except psycopg.OperationalError as error:
        # Connection problems (also a connection lost during a migration, whose
        # transaction is then rolled back). A clear line and exit code 1.
        print(f"Database error: {str(error).strip()}")
        return 1


def run_command(argv):
    database_url = os.environ.get("DATABASE_URL", "")

    if len(argv) == 2 and argv[1] == "migrate":
        app_user = os.environ["APP_DB_USER"]
        app_password = os.environ["APP_DB_PASSWORD"]
        # The connection is fully open BEFORE the migration transaction starts.
        with connect_with_retry(database_url) as conn:
            migrate(conn, app_user, app_password)
        print("Migration finished.")
        return 0

    if len(argv) == 3 and argv[1] == "grant-moderator":
        with connect_with_retry(database_url) as conn:
            found = grant_moderator(conn, argv[2])
        if not found:
            print(f"No user named {argv[2]!r}.")
            return 1
        log_event("role_granted", WARNING, "moderator role granted", username=argv[2])
        return 0

    if len(argv) == 3 and argv[1] == "reset-2fa":
        with connect_with_retry(database_url) as conn:
            found = reset_two_factor(conn, argv[2])
        if not found:
            print(f"No user named {argv[2]!r}.")
            return 1
        log_event(
            "2fa_reset", WARNING, "2FA reset by an administrator", username=argv[2]
        )
        return 0

    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
