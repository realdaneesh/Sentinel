"""Independent settings for the employee authentication demonstration."""

import os
import re
from pathlib import Path

from django.core.exceptions import ImproperlyConfigured

from employees.telemetry_config import load_queue_policy, load_sentinel_config

BASE_DIR = Path(__file__).resolve().parent.parent

SECRET_KEY = os.environ.get("PORTAL_SECRET_KEY", "")
if len(SECRET_KEY) < 50 or len(set(SECRET_KEY)) < 16 or SECRET_KEY.startswith("django-insecure-"):
    raise ImproperlyConfigured("Set PORTAL_SECRET_KEY to a random value of at least 50 characters.")

debug = os.environ.get("PORTAL_DEBUG", "0")
if debug not in {"0", "1"}:
    raise ImproperlyConfigured("PORTAL_DEBUG must be 0 or 1.")
DEBUG = debug == "1"

loopback_hosts = {"127.0.0.1", "localhost", "[::1]"}
default_hosts = "127.0.0.1,localhost,[::1]" if DEBUG else ""
ALLOWED_HOSTS = [
    host.strip() for host in os.environ.get("PORTAL_ALLOWED_HOSTS", default_hosts).split(",")
    if host.strip()
]
if not ALLOWED_HOSTS or any(host.startswith(".") or "*" in host for host in ALLOWED_HOSTS):
    raise ImproperlyConfigured("Set PORTAL_ALLOWED_HOSTS to explicit host names.")
if DEBUG and not set(ALLOWED_HOSTS).issubset(loopback_hosts):
    raise ImproperlyConfigured("Debug mode requires loopback hosts.")

database_name = os.environ.get("PORTAL_DB_NAME", "employee-portal.sqlite3")
if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,80}\.sqlite3", database_name):
    raise ImproperlyConfigured("PORTAL_DB_NAME must be a plain .sqlite3 filename.")
data_dir = BASE_DIR / "var"
database_path = data_dir / database_name
if data_dir.resolve() != data_dir or database_path.resolve() != database_path:
    raise ImproperlyConfigured("The portal database directory and file must be local, direct paths.")
if database_path.exists() and (not database_path.is_file() or database_path.stat().st_nlink > 1):
    raise ImproperlyConfigured("The portal database must be an independent file.")
data_dir.mkdir(exist_ok=True)

DATABASES = {
    "default": {"ENGINE": "django.db.backends.sqlite3", "NAME": database_path}
}

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "employees",
]
MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]
ROOT_URLCONF = "portal.urls"
WSGI_APPLICATION = "portal.wsgi.application"
ASGI_APPLICATION = "portal.asgi.application"
TEMPLATES = [{
    "BACKEND": "django.template.backends.django.DjangoTemplates",
    "DIRS": [BASE_DIR / "templates"],
    "APP_DIRS": True,
    "OPTIONS": {"context_processors": [
        "django.template.context_processors.request",
        "django.contrib.auth.context_processors.auth",
        "django.contrib.messages.context_processors.messages",
    ]},
}]

AUTH_USER_MODEL = "employees.Employee"
AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator",
     "OPTIONS": {"user_attributes": ["username", "display_name", "email"]}},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator",
     "OPTIONS": {"min_length": 12}},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]
PASSWORD_HASHERS = ["django.contrib.auth.hashers.Argon2PasswordHasher"]
LOGIN_URL = "employees:login"
LOGIN_REDIRECT_URL = "admin:index"
LOGOUT_REDIRECT_URL = "employees:login"

try:
    SESSION_COOKIE_AGE = int(os.environ.get("PORTAL_SESSION_AGE", "3600"))
except ValueError:
    raise ImproperlyConfigured("PORTAL_SESSION_AGE must be an integer number of seconds.") from None
if not 60 <= SESSION_COOKIE_AGE <= 86400:
    raise ImproperlyConfigured("PORTAL_SESSION_AGE must be between 60 and 86400 seconds.")
SESSION_EXPIRE_AT_BROWSER_CLOSE = True
SESSION_COOKIE_NAME = "sentinel_employee_session"
CSRF_COOKIE_NAME = "sentinel_employee_csrf"
SESSION_COOKIE_HTTPONLY = True
CSRF_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
CSRF_COOKIE_SAMESITE = "Lax"
SESSION_COOKIE_SECURE = not DEBUG
CSRF_COOKIE_SECURE = not DEBUG
SECURE_SSL_REDIRECT = not DEBUG
SECURE_HSTS_SECONDS = 0 if DEBUG else 31536000
SECURE_REFERRER_POLICY = "same-origin"
X_FRAME_OPTIONS = "DENY"
DATA_UPLOAD_MAX_MEMORY_SIZE = 32 * 1024

CACHES = {
    "default": {
        "BACKEND": "django.core.cache.backends.locmem.LocMemCache",
        "LOCATION": "employee-login",
        "OPTIONS": {"MAX_ENTRIES": 512},
    }
}
EMPLOYEE_LOGIN_LIMIT = 30
EMPLOYEE_LOGIN_WINDOW = 60

PORTAL_SENTINEL = load_sentinel_config(os.environ)
PORTAL_OUTBOX = load_queue_policy(os.environ)
PORTAL_RECOGNITION_KEY = os.environ.get("PORTAL_RECOGNITION_KEY", "")
if PORTAL_RECOGNITION_KEY and (
    len(PORTAL_RECOGNITION_KEY) < 50 or len(set(PORTAL_RECOGNITION_KEY)) < 16
    or PORTAL_RECOGNITION_KEY == SECRET_KEY
):
    raise ImproperlyConfigured("Set PORTAL_RECOGNITION_KEY to a separate random value of at least 50 characters.")
try:
    PORTAL_RECOGNITION_AGE = int(os.environ.get("PORTAL_RECOGNITION_AGE", "2592000"))
except ValueError:
    PORTAL_RECOGNITION_AGE = 0
if not 60 <= PORTAL_RECOGNITION_AGE <= 7776000:
    raise ImproperlyConfigured("PORTAL_RECOGNITION_AGE must be between 60 and 7776000 seconds.")
PORTAL_RECOGNITION_SECURE = not DEBUG
DEFAULT_EXCEPTION_REPORTER_FILTER = "employees.browser.PortalExceptionReporterFilter"
PORTAL_FAILURE_RESPONSE_FLOOR = 0.1
LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "handlers": {"portal_telemetry": {"class": "logging.StreamHandler"}},
    "loggers": {
        "employees.telemetry": {"handlers": ["portal_telemetry"], "level": "INFO", "propagate": False},
    },
}

STATIC_URL = "/static/"
STATICFILES_DIRS = [BASE_DIR / "static"]
STATIC_ROOT = data_dir / "static"
TIME_ZONE = "UTC"
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"
