"""Two-factor authentication with time-based one-time codes (TOTP).

TOTP (RFC 6238): the server and the phone app share a random secret. Every
30 seconds both compute a 6-digit code from the secret and the current time.

Parameters: SHA-1, 6 digits, 30-second steps - the values every authenticator
app (Google Authenticator, Aegis, 1Password, ...) supports. The secret is 160
random bits (the size RFC 4226 recommends).

Protection built in here:
  - clock drift: codes of the previous and the next 30-second step are
    accepted too (so a code is valid for about 90 seconds);
  - replay: the step of the last accepted code is stored per user, and a code
    from the same or an older step is refused. The check-and-store is one SQL
    UPDATE, so two simultaneous requests with the same code cannot both win;
  - the secret is stored encrypted (Fernet = AES + HMAC from the
    "cryptography" library) with a key that is NOT in the database
    (TOTP_ENCRYPTION_KEY, from Secret Manager in the cloud);
  - wrong codes are counted by app/lockout.py (kind "totp").

Recovery codes (lost phone): 8 one-time codes, shown once when 2FA is turned
on. Each has 80 random bits, so a plain SHA-256 hash is enough to store them.
"""

import base64
import hashlib
import hmac
import io
import secrets
from datetime import UTC, datetime

import pyotp
import segno
from cryptography.fernet import Fernet
from flask import current_app

from app import db

DIGITS = 6
ALLOWED_DRIFT_STEPS = 1  # accept one 30-second step before and after "now"
RECOVERY_CODE_COUNT = 8
ISSUER = "Forum"  # name shown in the authenticator app


# --- The secret ----------------------------------------------------------------


def new_secret():
    """A new random secret: 32 base32 characters = 160 bits."""
    return pyotp.random_base32()


def _fernet():
    # Fernet needs a 32-byte key in URL-safe base64. TOTP_ENCRYPTION_KEY is a
    # long random string (64 characters from Secret Manager); SHA-256 turns it
    # into exactly 32 bytes.
    key_text = current_app.config["TOTP_ENCRYPTION_KEY"]
    key = base64.urlsafe_b64encode(hashlib.sha256(key_text.encode()).digest())
    return Fernet(key)


def encrypt_secret(secret):
    return _fernet().encrypt(secret.encode()).decode()


def decrypt_secret(encrypted_secret):
    return _fernet().decrypt(encrypted_secret.encode()).decode()


def provisioning_uri(secret, username):
    """The otpauth:// link that the QR code contains."""
    return pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name=ISSUER)


def qr_code_svg(text):
    """The QR code as an SVG image (bytes). Served from our own URL, so the
    strict Content-Security-Policy (img-src 'self') allows it."""
    buffer = io.BytesIO()
    segno.make(text, error="m").save(
        buffer, kind="svg", scale=5, dark="#000", light="#fff"
    )
    return buffer.getvalue()


def secret_for_display(secret):
    """Groups of 4 characters, easier to type by hand: ABCD EFGH ..."""
    return " ".join(secret[i : i + 4] for i in range(0, len(secret), 4))


# --- Checking codes ------------------------------------------------------------


def looks_like_totp_code(code):
    """Exactly six ASCII digits 0-9. (Python's isdigit()/isdecimal() alone would
    also accept e.g. Arabic-Indic or full-width digits.)"""
    return len(code) == DIGITS and code.isascii() and code.isdigit()


def matching_step(secret, code):
    """Return the time step (a number) the code belongs to, or None.

    Tries the current step and one step on each side (clock drift).
    hmac.compare_digest compares in constant time.
    """
    if not looks_like_totp_code(code):
        return None
    totp = pyotp.TOTP(secret)
    now_step = totp.timecode(datetime.now(UTC))
    first = now_step - ALLOWED_DRIFT_STEPS
    last = now_step + ALLOWED_DRIFT_STEPS
    for step in range(first, last + 1):
        if hmac.compare_digest(totp.generate_otp(step), code):
            return step
    return None


def use_totp_code(user_id, secret, code):
    """True if the code is valid now AND newer than the last accepted code.

    The UPDATE only succeeds if the code's step is newer than the stored one;
    it stores the new step at the same time. This is the replay protection.
    """
    step = matching_step(secret, code)
    if step is None:
        return False
    row = db.query_one(
        """
        UPDATE users SET totp_last_step = %s
        WHERE id = %s AND (totp_last_step IS NULL OR totp_last_step < %s)
        RETURNING id
        """,
        (step, user_id, step),
    )
    return row is not None


def check_second_factor(user_id, encrypted_secret, typed_code):
    """Check what the user typed in a "code" field: a 6-digit TOTP code or a
    recovery code. Returns "totp", "recovery", or None if neither is valid."""
    code = typed_code.replace(" ", "").replace("-", "").lower()
    if looks_like_totp_code(code):
        if use_totp_code(user_id, decrypt_secret(encrypted_secret), code):
            return "totp"
        return None
    if use_recovery_code(user_id, code):
        return "recovery"
    return None


# --- Recovery codes ------------------------------------------------------------


def _hash_recovery_code(code):
    normalized = code.replace(" ", "").replace("-", "").lower()
    return hashlib.sha256(normalized.encode()).hexdigest()


def new_recovery_codes(user_id):
    """Replace the user's recovery codes with new ones and return them (to be
    shown ONCE). Format: xxxx-xxxx-xxxx-xxxx, 16 base32 characters = 80 bits."""
    codes = []
    for _ in range(RECOVERY_CODE_COUNT):
        raw = base64.b32encode(secrets.token_bytes(10)).decode().lower()
        codes.append("-".join(raw[i : i + 4] for i in range(0, 16, 4)))
    db.execute("DELETE FROM recovery_codes WHERE user_id = %s", (user_id,))
    for code in codes:
        db.execute(
            "INSERT INTO recovery_codes (user_id, code_hash) VALUES (%s, %s)",
            (user_id, _hash_recovery_code(code)),
        )
    return codes


def use_recovery_code(user_id, code):
    """True if the code was one of the user's unused codes. Deleting the row is
    the check: a second use finds nothing."""
    row = db.query_one(
        "DELETE FROM recovery_codes WHERE user_id = %s AND code_hash = %s RETURNING id",
        (user_id, _hash_recovery_code(code)),
    )
    return row is not None


def recovery_codes_left(user_id):
    row = db.query_one(
        "SELECT count(*) AS n FROM recovery_codes WHERE user_id = %s", (user_id,)
    )
    return row["n"]
