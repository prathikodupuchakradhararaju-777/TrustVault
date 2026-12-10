"""Django settings for TrustVault."""
import os
import sys
from pathlib import Path

import dj_database_url
from django.core.exceptions import ImproperlyConfigured
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _require_secret(name: str) -> str:
    val = os.environ.get(name, "").strip()
    if not val:
        raise ImproperlyConfigured(
            f"Required secret environment variable '{name}' is not set. "
            "Run scripts/generate_secrets.py or provide it via environment."
        )
    return val


SECRET_KEY = _require_secret("DJANGO_SECRET_KEY")
DEBUG = _env_bool("DJANGO_DEBUG", default=False)

if not DEBUG and (len(SECRET_KEY) < 32 or SECRET_KEY.startswith("change-me")):
    raise ImproperlyConfigured("DJANGO_SECRET_KEY must be at least 32 non-placeholder characters in production.")

ALLOWED_HOSTS = [
    h.strip()
    for h in os.environ.get("DJANGO_ALLOWED_HOSTS", "localhost,127.0.0.1").split(",")
    if h.strip()
]

RENDER_EXTERNAL_HOSTNAME = os.environ.get("RENDER_EXTERNAL_HOSTNAME", "").strip()
if RENDER_EXTERNAL_HOSTNAME:
    if "*" in RENDER_EXTERNAL_HOSTNAME:
        raise ImproperlyConfigured("RENDER_EXTERNAL_HOSTNAME must not contain wildcards.")
    if RENDER_EXTERNAL_HOSTNAME not in ALLOWED_HOSTS:
        ALLOWED_HOSTS.append(RENDER_EXTERNAL_HOSTNAME)

if not DEBUG and "*" in ALLOWED_HOSTS:
    raise ImproperlyConfigured("Wildcard '*' is prohibited in ALLOWED_HOSTS in production.")


# Audit HMAC secret MUST reside outside PostgreSQL
def _load_audit_hmac_secret() -> bytes:
    raw = os.environ.get("TRUSTVAULT_AUDIT_HMAC_SECRET", "").strip()
    if raw:
        if not DEBUG and (len(raw) < 32 or raw.startswith("change-me")):
            raise ImproperlyConfigured(
                "TRUSTVAULT_AUDIT_HMAC_SECRET must be at least 32 non-placeholder characters in production."
            )
        return raw.encode("utf-8")
    key_file = os.environ.get("TRUSTVAULT_AUDIT_HMAC_KEY_FILE", "").strip()
    if key_file:
        p = Path(key_file)
        if not p.is_absolute():
            p = BASE_DIR / p
        if p.exists():
            content = p.read_text(encoding="utf-8").strip()
            if content:
                if not DEBUG and len(content) < 32:
                    raise ImproperlyConfigured("Audit HMAC key file must be at least 32 characters in production.")
                return content.encode("utf-8")
    raise ImproperlyConfigured(
        "TRUSTVAULT_AUDIT_HMAC_SECRET or TRUSTVAULT_AUDIT_HMAC_KEY_FILE must be configured."
    )


AUDIT_HMAC_SECRET: bytes = _load_audit_hmac_secret()
AUDIT_CHECKPOINT_FILE = Path(
    os.environ.get("TRUSTVAULT_AUDIT_CHECKPOINT_FILE", str(BASE_DIR / ".secrets" / "audit_checkpoint.json"))
)
if not AUDIT_CHECKPOINT_FILE.is_absolute():
    AUDIT_CHECKPOINT_FILE = BASE_DIR / AUDIT_CHECKPOINT_FILE
AUDIT_CHECKPOINT_URL = os.environ.get("TRUSTVAULT_AUDIT_CHECKPOINT_URL", "").strip()

INSTALLED_APPS = [
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "apps.common",
    "apps.accounts",
    "apps.documents",
    "apps.permissions",
    "apps.audit",
    "apps.dashboard",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "whitenoise.middleware.WhiteNoiseMiddleware",
    "apps.common.middleware.RequestIdMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "apps.accounts.middleware.SessionValidityMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
    "apps.common.middleware.SecurityHeadersMiddleware",
]

ROOT_URLCONF = "config.urls"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [BASE_DIR / "templates"],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.debug",
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ],
        },
    },
]

WSGI_APPLICATION = "config.wsgi.application"
ASGI_APPLICATION = "config.asgi.application"

# Database configuration: PostgreSQL ONLY (never silently fall back to SQLite)
_MIGRATION_COMMANDS = {"migrate", "makemigrations", "showmigrations", "sqlmigrate", "flush", "test"}
_is_migration_or_test = (
    any(cmd in sys.argv for cmd in _MIGRATION_COMMANDS)
    or "pytest" in sys.modules
    or "PYTEST_CURRENT_TEST" in os.environ
)

_runtime_db_url = os.environ.get("DATABASE_URL", "").strip()
_migration_db_url = os.environ.get("MIGRATION_DATABASE_URL", "").strip()
_provisioning_db_url = os.environ.get("PROVISIONING_DATABASE_URL", "").strip()

if not DEBUG and _provisioning_db_url and _runtime_db_url and _runtime_db_url == _provisioning_db_url:
    raise ImproperlyConfigured(
        "DATABASE_URL must use the restricted runtime role rather than PROVISIONING_DATABASE_URL."
    )

_selected_db_url = (_migration_db_url or _runtime_db_url) if _is_migration_or_test else _runtime_db_url
if not _selected_db_url:
    raise ImproperlyConfigured(
        "DATABASE_URL is required and must point to PostgreSQL. SQLite fallback is disabled."
    )

_db_config = dj_database_url.parse(_selected_db_url, conn_max_age=60, conn_health_checks=True)
if _db_config.get("ENGINE") != "django.db.backends.postgresql":
    raise ImproperlyConfigured("TrustVault requires a PostgreSQL database engine.")
_db_config.setdefault("OPTIONS", {})
_db_config["OPTIONS"]["connect_timeout"] = 5

DATABASES = {
    "default": _db_config,
}

# Expose parsed runtime URL for database-role verification and health utilities
RUNTIME_DATABASE_URL = _runtime_db_url
MIGRATION_DATABASE_URL = _migration_db_url or _runtime_db_url

AUTH_USER_MODEL = "accounts.User"

PASSWORD_HASHERS = [
    "django.contrib.auth.hashers.Argon2PasswordHasher",
]

AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator", "OPTIONS": {"min_length": 10}},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
    {"NAME": "apps.accounts.validators.PasswordComplexityValidator"},
]

LANGUAGE_CODE = "en-us"
TIME_ZONE = "UTC"
USE_I18N = True
USE_TZ = True

STATIC_URL = "/static/"
STATICFILES_DIRS = [BASE_DIR / "static"]
STATIC_ROOT = BASE_DIR / "staticfiles"
if DEBUG or "pytest" in sys.modules:
    STORAGES = {
        "staticfiles": {
            "BACKEND": "whitenoise.storage.StaticFilesStorage",
        }
    }
else:
    STORAGES = {
        "staticfiles": {
            "BACKEND": "whitenoise.storage.CompressedStaticFilesStorage",
        }
    }

DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

# Session & Cookie Security
SESSION_ENGINE = "django.contrib.sessions.backends.db"
SESSION_COOKIE_NAME = "tv_sessionid"
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
SESSION_COOKIE_AGE = int(os.environ.get("TRUSTVAULT_SESSION_AGE", 3600))
SESSION_SAVE_EVERY_REQUEST = True

CSRF_COOKIE_NAME = "tv_csrftoken"
CSRF_COOKIE_HTTPONLY = True
CSRF_COOKIE_SAMESITE = "Lax"

SECURE_COOKIES = _env_bool("TRUSTVAULT_SECURE_COOKIES", default=not DEBUG)
SESSION_COOKIE_SECURE = SECURE_COOKIES
CSRF_COOKIE_SECURE = SECURE_COOKIES

TRUSTED_PROXY_HEADERS = _env_bool("TRUSTVAULT_TRUSTED_PROXY_HEADERS", default=False)
if TRUSTED_PROXY_HEADERS:
    SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")

CSRF_TRUSTED_ORIGINS = []
for origin in os.environ.get("DJANGO_CSRF_TRUSTED_ORIGINS", "").split(","):
    cleaned = origin.strip()
    if cleaned:
        if "*" in cleaned:
            raise ImproperlyConfigured("Wildcard '*' is prohibited in DJANGO_CSRF_TRUSTED_ORIGINS.")
        CSRF_TRUSTED_ORIGINS.append(cleaned)

if RENDER_EXTERNAL_HOSTNAME:
    render_origin = f"https://{RENDER_EXTERNAL_HOSTNAME}"
    if render_origin not in CSRF_TRUSTED_ORIGINS:
        CSRF_TRUSTED_ORIGINS.append(render_origin)

if SECURE_COOKIES:
    SECURE_HSTS_SECONDS = 31536000
    SECURE_HSTS_INCLUDE_SUBDOMAINS = True
    SECURE_HSTS_PRELOAD = False
    SECURE_SSL_REDIRECT = _env_bool("TRUSTVAULT_FORCE_HTTPS", default=True)
    SECURE_REDIRECT_EXEMPT = [r"^health/$"]

SECURE_CONTENT_TYPE_NOSNIFF = True
X_FRAME_OPTIONS = "DENY"

LOGIN_URL = "/auth/login/"
LOGIN_REDIRECT_URL = "/dashboard/"
LOGOUT_REDIRECT_URL = "/"

# Upload & Preview Configuration
MAX_UPLOAD_BYTES = int(os.environ.get("TRUSTVAULT_MAX_UPLOAD_BYTES", 20 * 1024 * 1024))
MAX_PDF_PAGES = int(os.environ.get("TRUSTVAULT_MAX_PDF_PAGES", 200))
PREVIEW_DPI = int(os.environ.get("TRUSTVAULT_PREVIEW_DPI", 150))
PREVIEW_RENDER_TIMEOUT_SECONDS = int(os.environ.get("TRUSTVAULT_PREVIEW_TIMEOUT", 15))
FILE_UPLOAD_MAX_MEMORY_SIZE = MAX_UPLOAD_BYTES + (2 * 1024 * 1024)
DATA_UPLOAD_MAX_MEMORY_SIZE = MAX_UPLOAD_BYTES + (2 * 1024 * 1024)

# Login Rate Limiting (database-backed)
LOGIN_RATE_LIMIT_MAX_ATTEMPTS = int(os.environ.get("TRUSTVAULT_LOGIN_MAX_ATTEMPTS", 5))
LOGIN_RATE_LIMIT_WINDOW_SECONDS = int(os.environ.get("TRUSTVAULT_LOGIN_WINDOW_SECONDS", 900))

LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "standard": {
            "format": "%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        },
    },
    "handlers": {
        "console": {
            "class": "logging.StreamHandler",
            "formatter": "standard",
        },
    },
    "root": {
        "handlers": ["console"],
        "level": "INFO",
    },
}
