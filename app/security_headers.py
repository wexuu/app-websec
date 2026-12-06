"""Security headers added to every response."""

from flask import request

# Strict Content-Security-Policy: no inline scripts or styles at all, no
# 'unsafe-inline', no 'unsafe-eval'. Everything else is denied by default.
CONTENT_SECURITY_POLICY = "; ".join(
    [
        "default-src 'none'",  # deny every kind of resource unless allowed below
        "script-src 'self'",  # JavaScript only from our own static files
        "style-src 'self'",  # CSS only from our own static files
        "img-src 'self'",
        "font-src 'self'",
        "connect-src 'self'",
        "form-action 'self'",  # forms may only post to our own site
        "frame-ancestors 'none'",  # no other site may put us in a frame
        "base-uri 'none'",  # stops <base> tag injection
    ]
)


def add_security_headers(response):
    # Browsers must use HTTPS for a year, also for subdomains (staging.).
    response.headers["Strict-Transport-Security"] = (
        "max-age=31536000; includeSubDomains"
    )
    response.headers["Content-Security-Policy"] = CONTENT_SECURITY_POLICY
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"  # for old browsers without CSP
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    # Other sites may not load our pages, images or files into their pages...
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    # ...and our pages load nothing from other sites. Harmless for us: every
    # image, style sheet and script comes from our own origin.
    response.headers["Cross-Origin-Embedder-Policy"] = "require-corp"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"

    # Pages may contain personal data: never store them in Cloudflare's cache
    # or the browser cache. Static files (CSS, JS) may be cached.
    if request.endpoint != "static":
        response.headers["Cache-Control"] = "no-store"
    return response
