# Base image pinned by digest (multi-platform index of python:3.13-slim, Python
# 3.13.18, checked 2026-11-13), so every build uses exactly the same image.
# Dependabot (the "docker" ecosystem) opens a PR when the tag points to a new
# digest, which keeps security fixes coming.
FROM python:3.13-slim@sha256:e48f59cdba69a3cbd9ed2cf0f348d90d45a8d350d98134cf1070bc106ee9ed90

# No .pyc files, and logs go straight to stdout (Cloud Run reads stdout).
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# A normal user with no shell and no home: the app must not run as root.
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin appuser

# Install Debian security fixes published after the base image was built.
# (The Trivy scan in CI fails on HIGH/CRITICAL issues that have a fix.)
RUN apt-get update \
    && apt-get upgrade -y \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /srv

COPY requirements.txt .
# Install the app's packages, then remove pip itself: the running app never
# needs it, and pip carries its own copies of libraries (urllib3, msgpack, ...)
# that would otherwise show up as vulnerabilities in the image scan.
RUN pip install --no-cache-dir -r requirements.txt \
    && pip uninstall --yes pip

COPY app ./app

USER appuser

# Cloud Run sets PORT. 8080 is the default for local use.
# One worker with several threads is the setup Cloud Run's docs suggest.
# "exec" makes gunicorn the main process so it receives stop signals.
# --forwarder-headers= (empty): gunicorn would otherwise accept SCRIPT_NAME and
# PATH_INFO headers from any trusted front end (FORWARDED_ALLOW_IPS, set to "*"
# in the cloud). No proxy of ours sets them, so a client could inject them.
CMD ["sh", "-c", "exec gunicorn --bind 0.0.0.0:${PORT:-8080} --workers 1 --threads 8 --forwarder-headers= 'app:create_app()'"]
