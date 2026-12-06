"""Brute-force protection: per account and per IP, temporary only."""

from tests.helpers import login, logout, register, session_cookie

GOOD = "correct horse battery"


def fail_logins(client, username, count):
    for _ in range(count):
        login(client, username, "wrong password guess")


def test_account_locked_after_5_failures_even_with_right_password(db_client, capsys):
    register(db_client)
    fail_logins(db_client, "alice", 5)
    response = login(db_client, "alice", GOOD)
    assert response.status_code == 429
    assert b"Too many failed attempts" in response.data
    assert session_cookie(db_client) is None
    assert '"event": "lockout"' in capsys.readouterr().out


def test_four_failures_do_not_lock(db_client):
    register(db_client)
    fail_logins(db_client, "alice", 4)
    assert login(db_client, "alice", GOOD).status_code == 302


def test_lockout_expires(db_client, owner_db):
    register(db_client)
    fail_logins(db_client, "alice", 5)
    assert login(db_client, "alice", GOOD).status_code == 429
    owner_db.execute(
        "UPDATE login_failures SET failed_at = now() - interval '16 minutes'"
    )
    assert login(db_client, "alice", GOOD).status_code == 302


def test_attempts_while_locked_are_not_counted(db_client, owner_db):
    # Otherwise an attacker could keep an account locked forever.
    register(db_client)
    fail_logins(db_client, "alice", 10)
    count = owner_db.execute("SELECT count(*) AS n FROM login_failures").fetchone()["n"]
    assert count == 5


def test_unknown_usernames_are_locked_too(db_client):
    # Same behaviour for existing and non-existing accounts: no enumeration.
    fail_logins(db_client, "nobody", 5)
    assert login(db_client, "nobody", GOOD).status_code == 429


def test_ip_blocked_after_20_failures_across_accounts(db_client):
    register(db_client, username="victim")
    for number in range(20):
        login(db_client, f"guess{number}", "wrong password guess")
    # A different, valid account from the same IP is now refused as well.
    assert login(db_client, "victim", GOOD).status_code == 429


def test_success_clears_account_failures(db_client, owner_db):
    # The rows stay (they still count for the IP) but no longer for the account.
    register(db_client)
    fail_logins(db_client, "alice", 4)
    login(db_client, "alice", GOOD)
    count = owner_db.execute(
        "SELECT count(*) AS n FROM login_failures"
        " WHERE username = 'alice' AND counts_for_account"
    ).fetchone()["n"]
    assert count == 0
    logout(db_client)
    fail_logins(db_client, "alice", 4)  # a fresh budget of 5 for the account
    assert login(db_client, "alice", GOOD).status_code == 302
