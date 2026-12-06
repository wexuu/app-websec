"""The real client IP address.

Behind our setup a request travels: visitor -> Cloudflare -> Google load
balancer -> Cloud Run. The TCP connection the app sees does not come from the
visitor, so the address must come from a header. Cloudflare puts the
visitor's address in CF-Connecting-IP.

A header can be forged by anyone who reaches the app directly. That is why the
header is trusted ONLY when BEHIND_CLOUDFLARE=1 is set, which is only true in
the cloud, where Cloud Armor lets in nothing but Cloudflare's address ranges.
X-Forwarded-For is never used: its first values come from the client.
"""

import ipaddress

from flask import current_app, request


def get_client_ip():
    if current_app.config["BEHIND_CLOUDFLARE"]:
        # Trusting this header is safe ONLY because nothing but Cloudflare can
        # reach the app: Cloud Armor allows only Cloudflare's address ranges
        # (Cloudflare sets this header itself), and Cloud Run accepts traffic
        # only from the load balancer (no run.app URL). If either changes,
        # anyone could forge this header.
        header_value = request.headers.get("CF-Connecting-IP", "")
        if is_ip_address(header_value):
            return header_value
    # Not behind Cloudflare (local, tests), or the header is missing/garbage.
    return request.remote_addr or "unknown"


def is_ip_address(value):
    """True for a valid IPv4 or IPv6 address. Rejects anything else, so a
    strange header value never ends up in the logs or the lockout table."""
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True
