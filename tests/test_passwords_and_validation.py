"""Password hashing, policy and input validation."""

import pytest

from app import passwords
from app.validation import check_length, check_username, normalize_username, parse_id


def test_hash_is_argon2id_with_owasp_parameters():
    password_hash = passwords.hash_password("correct horse battery")
    assert password_hash.startswith("$argon2id$")
    assert "m=19456,t=2,p=1" in password_hash
    assert "correct horse battery" not in password_hash


def test_same_password_gives_different_hashes():
    # Random salt per hash.
    assert passwords.hash_password("same password") != passwords.hash_password(
        "same password"
    )


def test_verify_password():
    password_hash = passwords.hash_password("correct horse battery")
    assert passwords.verify_password(password_hash, "correct horse battery")
    assert not passwords.verify_password(password_hash, "wrong password")
    assert not passwords.verify_password(None, "anything")
    assert not passwords.verify_password("not a hash", "anything")


@pytest.mark.parametrize(
    "password",
    ["password1", "Password123", "qwertyuiop", "iloveyou1", "12345678"],
)
def test_common_passwords_are_rejected(password):
    assert "too common" in passwords.check_password_policy(password, "alice")


def test_common_list_was_loaded():
    assert len(passwords.COMMON_PASSWORDS) > 2000


def test_length_rules():
    assert "at least 8" in passwords.check_password_policy("short1!", "alice")
    assert "at most 128" in passwords.check_password_policy("x" * 129, "alice")
    assert passwords.check_password_policy("x" * 128, "alice") is None


def test_no_composition_rules():
    # Only lowercase letters and spaces is fine (ASVS: no forced special characters).
    assert passwords.check_password_policy("my cat likes long walks", "alice") is None
    # Any Unicode is allowed.
    assert passwords.check_password_policy("zażółć gęślą jaźń", "alice") is None


def test_password_must_not_equal_username():
    assert "same as the username" in passwords.check_password_policy(
        "alicealice", "AliceAlice"
    )


def test_username_rules():
    assert check_username("alice_01") is None
    assert check_username("al") is not None
    assert check_username("a" * 31) is not None
    assert check_username("alice smith") is not None
    assert check_username("<script>") is not None
    assert normalize_username("  Alice ") == "alice"


def test_check_length():
    assert check_length("", "Title", 1, 10) == "Title is required."
    assert check_length("abc", "Title", 5, 10) is not None
    assert check_length("x" * 11, "Title", 1, 10) is not None
    assert check_length("hello", "Title", 1, 10) is None


@pytest.mark.parametrize(
    ("value", "expected"),
    [("42", 42), ("0", None), ("-1", None), ("abc", None), ("", None), ("1e3", None)],
)
def test_parse_id(value, expected):
    assert parse_id(value) == expected
