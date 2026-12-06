import os


def load_config():
    """Read settings from environment variables. No secrets live in the code."""
    return {
        # Debug stays off unless FLASK_DEBUG is exactly "1".
        # (Debug mode would show stack traces in the browser.)
        "DEBUG": os.environ.get("FLASK_DEBUG") == "1",
        # Database: locally DATABASE_URL is set (docker compose, tests).
        # In the cloud it is NOT set; then psycopg reads the standard libpq
        # variables PGHOST, PGUSER, PGPASSWORD, PGSSLMODE, ... (see app/db.py).
        "DATABASE_URL": os.environ.get("DATABASE_URL", ""),
        # Signs Flask's small cookie that holds the CSRF token. Required:
        # create_app() refuses to start without it.
        "SECRET_KEY": os.environ.get("SECRET_KEY", ""),
        # The only host name this app answers to, e.g. "staging.example.org".
        # Empty = no host check (local development and tests).
        "APP_HOST": os.environ.get("APP_HOST", ""),
        # "1" only when the app runs behind Cloudflare + the load balancer.
        # Then the client IP is taken from the CF-Connecting-IP header,
        # otherwise from the TCP connection (see app/client_ip.py).
        "BEHIND_CLOUDFLARE": os.environ.get("BEHIND_CLOUDFLARE") == "1",
        # Session lifetime, in seconds.
        "SESSION_IDLE_TIMEOUT": 30 * 60,  # 30 minutes without a request
        "SESSION_ABSOLUTE_TIMEOUT": 12 * 60 * 60,  # 12 hours after login
        # Brute-force protection.
        "LOCKOUT_WINDOW": 15 * 60,  # look at failures of the last 15 minutes
        "LOCKOUT_MAX_PER_ACCOUNT": 5,  # 5 failures for one username -> blocked
        "LOCKOUT_MAX_PER_IP": 20,  # 20 failures from one IP -> blocked
        # Two-factor authentication and re-authentication.
        # Key that encrypts the TOTP secrets in the database (app/totp.py).
        # Required: create_app() refuses to start without it.
        "TOTP_ENCRYPTION_KEY": os.environ.get("TOTP_ENCRYPTION_KEY", ""),
        "SECOND_FACTOR_TIMEOUT": 5 * 60,  # time to type the code after the password
        "REAUTH_WINDOW": 5 * 60,  # "password typed recently" = within 5 minutes
        # Flask's own session cookie holds ONLY the CSRF token (Flask-WTF).
        # "__Host-" makes browsers require Secure, Path=/ and no Domain.
        "SESSION_COOKIE_NAME": "__Host-csrf",
        "SESSION_COOKIE_SECURE": True,
        "SESSION_COOKIE_HTTPONLY": True,
        "SESSION_COOKIE_SAMESITE": "Lax",
        # A CSRF token stays valid as long as a login session can last.
        "WTF_CSRF_TIME_LIMIT": 12 * 60 * 60,
    }
