"""Security event log.

Every event is ONE line of JSON on stdout. Cloud Run sends stdout to Cloud
Logging, which turns a JSON line into the entry's jsonPayload and reads the
"severity" and "message" fields. The login-failure alert counts lines with
"event": "login_failed".

Never pass passwords, session tokens, cookies or request headers to
log_event(). Only the fixed fields below and short, explicit extra fields.
"""

import json
import sys
import threading
from datetime import UTC, datetime

from flask import g, has_request_context, request

from app.client_ip import get_client_ip

# Severity names that Cloud Logging understands.
INFO = "INFO"
WARNING = "WARNING"
ERROR = "ERROR"

# gunicorn runs several threads; the lock keeps two lines from mixing.
_write_lock = threading.Lock()


def log_event(event, severity=INFO, message="", **fields):
    """Write one security event, for example:

    log_event("login_failed", WARNING, "wrong password", username="alice")
    """
    entry = {
        "time": datetime.now(UTC).isoformat(),
        "severity": severity,
        "event": event,
        "message": message or event,
    }
    if has_request_context():
        user = g.get("user")
        entry["user_id"] = user["id"] if user else None
        entry["username"] = user["username"] if user else None
        entry["client_ip"] = get_client_ip()
        entry["method"] = request.method
        entry["path"] = request.path  # path only: no query string
    # Explicit extra fields win, e.g. the username typed into a failed login.
    entry.update(fields)

    line = json.dumps(entry, default=str)
    with _write_lock:
        sys.stdout.write(line + "\n")
        sys.stdout.flush()
