"""Server-side input validation helpers.

The browser's checks (maxlength, required) are only a convenience; every
value is checked again here, on the server.

Pattern in a view:
    title = get_text(request.form, "title")
    error = check_length(title, "Title", 1, 200)
"""

import re

from flask import abort, request

USERNAME_PATTERN = re.compile(r"[a-z0-9_]{3,30}")


def reject_nul_characters():
    """Runs before every request (registered in create_app).

    PostgreSQL cannot store the NUL character (\x00) in text; a query with one
    fails with an error -> HTTP 500. No legitimate form field or URL parameter
    ever contains it, so any request with a NUL anywhere in the query string
    or form fields is refused with a clean 400 before a view runs. This covers
    every field of every form, including ones added later.
    """
    for values in (request.args, request.form):
        for name, value in values.items(multi=True):
            if "\x00" in name or "\x00" in value:
                abort(400)


def get_text(form, name):
    """Return a form field as a string with surrounding spaces removed.
    A missing field becomes "" (never None), so the checks below always work."""
    return form.get(name, "").strip()


def check_length(value, label, min_length, max_length):
    """Return an error message, or None if the length is within the limits."""
    if len(value) < min_length:
        if min_length == 1:
            return f"{label} is required."
        return f"{label} must have at least {min_length} characters."
    if len(value) > max_length:
        return f"{label} must have at most {max_length} characters."
    return None


def normalize_username(value):
    """Usernames are case-insensitive: always compare and store them in lowercase."""
    return value.strip().lower()


def check_username(username):
    """Return an error message, or None. Expects an already normalized username."""
    if not USERNAME_PATTERN.fullmatch(username):
        return "The username must be 3-30 characters: letters, digits or _."
    return None


def parse_id(value):
    """Turn an id from a URL or form into a positive int, or None if invalid.
    Example: post_id = parse_id(request.form.get("post_id", ""))"""
    if not (value.isascii() and value.isdecimal()) or len(value) > 18:
        return None
    number = int(value)
    return number if number > 0 else None
