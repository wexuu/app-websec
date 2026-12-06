"""Client IP: CF-Connecting-IP is trusted only when BEHIND_CLOUDFLARE is set."""

from app import create_app
from app.client_ip import get_client_ip
from tests.conftest import app_config


def client_ip_for(behind_cloudflare, headers):
    app = create_app(app_config(BEHIND_CLOUDFLARE=behind_cloudflare))
    with app.test_request_context(
        "/", headers=headers, environ_base={"REMOTE_ADDR": "198.51.100.7"}
    ):
        return get_client_ip()


def test_forged_cf_header_ignored_when_not_behind_cloudflare():
    assert client_ip_for(False, {"CF-Connecting-IP": "1.2.3.4"}) == "198.51.100.7"


def test_x_forwarded_for_is_never_used():
    headers = {"X-Forwarded-For": "1.2.3.4", "X-Real-IP": "5.6.7.8"}
    assert client_ip_for(False, headers) == "198.51.100.7"
    assert client_ip_for(True, headers) == "198.51.100.7"


def test_cf_header_used_behind_cloudflare():
    assert client_ip_for(True, {"CF-Connecting-IP": "203.0.113.9"}) == "203.0.113.9"
    assert client_ip_for(True, {"CF-Connecting-IP": "2001:db8::1"}) == "2001:db8::1"


def test_garbage_cf_header_is_not_trusted():
    headers = {"CF-Connecting-IP": '1.2.3.4", "event": "fake'}
    assert client_ip_for(True, headers) == "198.51.100.7"
