"""Password hashing and the password policy."""

from pathlib import Path

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

# Argon2id with the OWASP Password Storage Cheat Sheet minimum: 19 MiB memory,
# 2 iterations, 1 thread. (argon2-cffi's own default uses 64 MiB per hash; with
# 8 gunicorn threads in a 512 MiB Cloud Run instance that could run out of memory.)
_hasher = PasswordHasher(time_cost=2, memory_cost=19456, parallelism=1)

MIN_LENGTH = 8
# Long passphrases are welcome; the cap only stops someone from sending
# megabytes of "password" to keep the server busy hashing.
MAX_LENGTH = 128

_COMMON_PASSWORDS_FILE = Path(__file__).parent / "common_passwords.txt"


def _load_common_passwords():
    lines = _COMMON_PASSWORDS_FILE.read_text(encoding="utf-8").splitlines()
    return {line for line in lines if line and not line.startswith("#")}


COMMON_PASSWORDS = _load_common_passwords()

# Used when the username does not exist: we still run one full verification,
# so a wrong username takes as long as a wrong password (no enumeration
# through timing).
_DUMMY_HASH = _hasher.hash("dummy password used only for timing")


def hash_password(password):
    return _hasher.hash(password)


def verify_password(password_hash, password):
    """True if the password matches. Pass password_hash=None for an unknown user."""
    if password_hash is None:
        _check(_DUMMY_HASH, password)  # same work as a real check, result ignored
        return False
    return _check(password_hash, password)


def _check(password_hash, password):
    try:
        return _hasher.verify(password_hash, password)
    except (VerificationError, InvalidHashError):
        return False


def needs_rehash(password_hash):
    """True when the hash was made with older, weaker parameters."""
    return _hasher.check_needs_rehash(password_hash)


def check_password_policy(password, username):
    """Return an error message, or None if the password is acceptable.

    Rules (ASVS V6.2): at least 8 characters, at most 128, any characters
    allowed, no "must contain a digit/symbol" rules, not a common password,
    not the username.
    """
    if len(password) < MIN_LENGTH:
        return f"The password must have at least {MIN_LENGTH} characters."
    if len(password) > MAX_LENGTH:
        return f"The password must have at most {MAX_LENGTH} characters."
    if password.lower() in COMMON_PASSWORDS:
        return "This password is too common. Please choose another one."
    if password.lower() == username.lower():
        return "The password must not be the same as the username."
    return None
