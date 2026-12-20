"""First-party recognition on the employee login page."""

import re
import secrets

from django.conf import settings
from django.core.signing import BadSignature, TimestampSigner
from django.utils.crypto import salted_hmac
from django.views.debug import SafeExceptionReporterFilter
from django.views.decorators.debug import sensitive_variables

_TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")
DEVICE_ID = re.compile(r"portal-v1-[0-9a-f]{64}")


class PortalExceptionReporterFilter(SafeExceptionReporterFilter):
    def is_active(self, request):
        # The loopback debug page also handles genuine authentication requests.
        return True

    def cleanse_setting(self, key, value):
        if key in {"sentinel_employee_browser", "__Host-sentinel_employee_browser"}:
            return self.cleansed_substitute
        return super().cleanse_setting(key, value)


@sensitive_variables("key", "cookie", "token", "replacement", "signer")
def recognize(request):
    key = settings.PORTAL_RECOGNITION_KEY
    if not key:
        return None, None
    signer = TimestampSigner(key=key, salt="employees.browser.cookie.v1", fallback_keys=[])
    cookie = request.COOKIES.get(cookie_name(), "")
    replacement = None
    try:
        if not cookie or len(cookie) > 128:
            raise BadSignature
        token = signer.unsign(cookie, max_age=settings.PORTAL_RECOGNITION_AGE)
        if not _TOKEN.fullmatch(token):
            raise BadSignature
    except (BadSignature, ValueError):
        token = secrets.token_urlsafe(32)
        replacement = signer.sign(token)

    config = settings.PORTAL_SENTINEL
    scope = config.binding if config is not None else ""
    digest = salted_hmac("employees.browser.device.v1", f"{scope}\0{token}",
                         secret=key, algorithm="sha256").hexdigest()
    return f"portal-v1-{digest}", replacement


def cookie_name():
    prefix = "__Host-" if settings.PORTAL_RECOGNITION_SECURE else ""
    return f"{prefix}sentinel_employee_browser"


@sensitive_variables("value")
def set_recognition_cookie(response, value):
    response.set_cookie(cookie_name(), value, max_age=settings.PORTAL_RECOGNITION_AGE,
                        secure=settings.PORTAL_RECOGNITION_SECURE, httponly=True,
                        samesite="Lax", path="/")
