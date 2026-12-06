import psycopg
from flask import current_app, g
from psycopg.rows import dict_row


def connect(database_url, connect_timeout=None):
    """Open a connection.

    database_url set   -> use it (local docker compose and tests).
    database_url empty -> psycopg reads PGHOST, PGPORT, PGDATABASE, PGUSER,
                          PGPASSWORD, PGSSLMODE and PGSSLROOTCERT from the
                          environment (how Cloud Run is configured).

    autocommit=True: every statement is committed on its own. When several
    statements must succeed or fail together, wrap them in transaction().

    connect_timeout (seconds): give up on one connection attempt after this
    long. None = libpq's default (wait indefinitely).
    """
    return psycopg.connect(
        database_url,
        row_factory=dict_row,
        autocommit=True,
        connect_timeout=connect_timeout,
    )


def get_db():
    """Return this request's database connection, opening it on first use."""
    if "db" not in g:
        g.db = connect(current_app.config["DATABASE_URL"])
    return g.db


def close_db(error=None):
    """Close the connection at the end of the request (registered in create_app)."""
    db = g.pop("db", None)
    if db is not None:
        db.close()


def query_all(sql, params=()):
    """Run a SELECT and return all rows. Values go in params, not in the sql text."""
    with get_db().cursor() as cur:
        cur.execute(sql, params)
        return cur.fetchall()


def query_one(sql, params=()):
    """Run a SELECT (or INSERT ... RETURNING) and return the first row, or None."""
    with get_db().cursor() as cur:
        cur.execute(sql, params)
        return cur.fetchone()


def execute(sql, params=()):
    """Run an INSERT/UPDATE/DELETE. Returns the number of rows it changed."""
    with get_db().cursor() as cur:
        cur.execute(sql, params)
        return cur.rowcount


def transaction():
    """Group statements so they are all committed, or all rolled back on error.

    Usage:
        with db.transaction():
            db.execute("DELETE ...", (...))
            db.execute("INSERT ...", (...))
    """
    return get_db().transaction()
