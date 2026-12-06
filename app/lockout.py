"""Brute-force protection, stored in the database so that all Cloud Run
instances see the same counters.

Rules (numbers in app/config.py):
  - LOCKOUT_MAX_PER_ACCOUNT (5) failures for one username, or
  - LOCKOUT_MAX_PER_IP (20) failures from one client IP
within the last LOCKOUT_WINDOW (15 minutes) -> further attempts are refused.

How one attempt works (called through app/auth.py):
  1. reserve_attempt(): if not blocked, an attempt row is written FIRST, as if
     the attempt had already failed. This happens while holding two
     PostgreSQL advisory locks (one for the username, one for the IP), so
     parallel requests are counted one after another: with 15 requests at the
     same moment, exactly 5 get a row and 10 are refused.
  2. The password or code is checked (outside the locks: Argon2 is slow and
     must not make other requests wait).
  3. On success, attempt_succeeded() deletes that one row again and marks the
     account's older failures as no longer counting for the ACCOUNT. They still
     count for the IP, so a success never resets an IP's budget.

The lock lifts by itself when old failures fall out of the window, so an
attacker can never lock an account permanently. Attempts made while blocked
are NOT recorded, otherwise an attacker could keep the lock alive forever.

`kind` separates the counters: "password" or "totp" (second factor).
"""

import hashlib

from flask import current_app

from app import db

# First number of a two-number advisory lock: which kind of thing is locked.
LOCK_USERNAME = 1
LOCK_IP = 2


def _lock_number(text):
    """A 32-bit number for a username or IP, for pg_advisory_xact_lock."""
    digest = hashlib.sha256(text.encode()).digest()
    return int.from_bytes(digest[:4], "big", signed=True)


def is_blocked(kind, username, client_ip):
    window = current_app.config["LOCKOUT_WINDOW"]
    account_failures = db.query_one(
        """
        SELECT count(*) AS n FROM login_failures
        WHERE kind = %s AND username = %s AND counts_for_account
          AND failed_at > now() - make_interval(secs => %s)
        """,
        (kind, username, window),
    )["n"]
    ip_failures = db.query_one(
        """
        SELECT count(*) AS n FROM login_failures
        WHERE kind = %s AND client_ip = %s
          AND failed_at > now() - make_interval(secs => %s)
        """,
        (kind, client_ip, window),
    )["n"]
    return (
        account_failures >= current_app.config["LOCKOUT_MAX_PER_ACCOUNT"]
        or ip_failures >= current_app.config["LOCKOUT_MAX_PER_IP"]
    )


def reserve_attempt(kind, username, client_ip):
    """Count an attempt before it is checked. Returns the row id, or None if
    the username or IP is blocked. Must NOT run inside another transaction
    (the row has to be visible to other requests immediately)."""
    with db.transaction():
        # Held until the end of this short transaction. Always username first,
        # then IP, so two requests can never wait for each other in a circle.
        db.execute(
            "SELECT pg_advisory_xact_lock(%s, %s)",
            (LOCK_USERNAME, _lock_number(username)),
        )
        db.execute(
            "SELECT pg_advisory_xact_lock(%s, %s)", (LOCK_IP, _lock_number(client_ip))
        )
        if is_blocked(kind, username, client_ip):
            return None
        row = db.query_one(
            "INSERT INTO login_failures (kind, username, client_ip)"
            " VALUES (%s, %s, %s) RETURNING id",
            (kind, username, client_ip),
        )
    # Housekeeping, after the locks are released: rows older than a day are
    # useless, keep the table small.
    db.execute("DELETE FROM login_failures WHERE failed_at < now() - interval '1 day'")
    return row["id"]


def forget_attempt(attempt_id):
    """The reserved attempt did not happen after all (e.g. nothing to check)."""
    db.execute("DELETE FROM login_failures WHERE id = %s", (attempt_id,))


def attempt_succeeded(attempt_id, kind, username):
    """The password/code was right: remove the reserved row, and stop counting
    the account's earlier failures for the ACCOUNT (the IP keeps them)."""
    forget_attempt(attempt_id)
    db.execute(
        "UPDATE login_failures SET counts_for_account = false"
        " WHERE kind = %s AND username = %s",
        (kind, username),
    )
