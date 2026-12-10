"""Pytest fixtures, test file builders, and multi-actor helpers backed by real PostgreSQL."""
import io
from urllib.parse import urlparse, urlunparse

from PIL import Image
import pytest
from reportlab.pdfgen import canvas

from django.conf import settings
from django.test import Client

from apps.accounts.models import User


def build_valid_pdf_bytes(text: str = "TrustVault Confidential Test PDF", pages: int = 2) -> bytes:
    buf = io.BytesIO()
    c = canvas.Canvas(buf)
    for idx in range(1, pages + 1):
        c.drawString(72, 720, f"{text} — Page {idx}")
        c.showPage()
    c.save()
    return buf.getvalue()


def build_valid_png_bytes(width: int = 120, height: int = 80, color: tuple[int, int, int] = (15, 34, 61)) -> bytes:
    buf = io.BytesIO()
    img = Image.new("RGB", (width, height), color=color)
    img.save(buf, format="PNG")
    return buf.getvalue()


def build_valid_jpeg_bytes(width: int = 120, height: int = 80, color: tuple[int, int, int] = (15, 118, 110)) -> bytes:
    buf = io.BytesIO()
    img = Image.new("RGB", (width, height), color=color)
    img.save(buf, format="JPEG")
    return buf.getvalue()


@pytest.fixture(scope="session", autouse=True)
def allow_test_flush_with_audit_triggers():
    """Allow pytest-django transactional_db teardown flush while keeping triggers active during tests."""
    from django.core.management.commands.flush import Command as FlushCommand
    from django.db import connection

    original_handle = FlushCommand.handle

    def _test_flush_handle(self, *args, **options):
        with connection.cursor() as cur:
            cur.execute("ALTER TABLE audit_auditlog DISABLE TRIGGER trg_audit_log_no_truncate")
            cur.execute("ALTER TABLE audit_auditcheckpoint DISABLE TRIGGER trg_audit_checkpoint_no_truncate")
        try:
            return original_handle(self, *args, **options)
        finally:
            with connection.cursor() as cur:
                cur.execute("ALTER TABLE audit_auditlog ENABLE TRIGGER trg_audit_log_no_truncate")
                cur.execute("ALTER TABLE audit_auditcheckpoint ENABLE TRIGGER trg_audit_checkpoint_no_truncate")

    FlushCommand.handle = _test_flush_handle
    try:
        yield
    finally:
        FlushCommand.handle = original_handle


@pytest.fixture(autouse=True)
def non_https_test_server_settings(settings):
    """Django test Client and live_server use local HTTP; production HTTPS flags are tested in subprocesses."""
    settings.SECURE_SSL_REDIRECT = False
    settings.SESSION_COOKIE_SECURE = False
    settings.CSRF_COOKIE_SECURE = False


@pytest.fixture(autouse=True)
def isolated_audit_checkpoint(tmp_path, settings):
    """Ensure every test uses an isolated external checkpoint file."""
    ckpt_file = tmp_path / "audit_checkpoint.json"
    settings.AUDIT_CHECKPOINT_FILE = ckpt_file
    return ckpt_file


@pytest.fixture
def strong_password() -> str:
    return "VaultTest!2026#Secure"


@pytest.fixture
def actors(db, strong_password):
    """Create independent persistent user actors matching specification Section 14."""
    user_a = User.objects.create_user(email="owner.a@trustvault.test", username="Owner A", password=strong_password)
    user_b = User.objects.create_user(email="view.b@trustvault.test", username="Viewer B", password=strong_password)
    user_c = User.objects.create_user(email="download.c@trustvault.test", username="Downloader C", password=strong_password)
    user_d = User.objects.create_user(email="outsider.d@trustvault.test", username="Outsider D", password=strong_password)
    user_e = User.objects.create_user(email="revoked.e@trustvault.test", username="Revoked E", password=strong_password)
    admin = User.objects.create_admin_user(email="admin@trustvault.test", username="Audit Admin", password=strong_password)
    return {
        "user_a": user_a,
        "user_b": user_b,
        "user_c": user_c,
        "user_d": user_d,
        "user_e": user_e,
        "admin": admin,
    }


@pytest.fixture
def make_client(strong_password):
    def _factory(user: User | None = None, *, enforce_csrf: bool = False) -> Client:
        client = Client(enforce_csrf_checks=enforce_csrf)
        if user is not None:
            resp = client.post(
                "/auth/login/",
                data={"email": user.email, "password": strong_password},
                content_type="application/json",
            )
            assert resp.status_code == 200, f"Login failed for {user.email}: {resp.content}"
        return client

    return _factory


def get_runtime_db_dsn_for_current_db() -> str:
    """Build a psycopg DSN connecting as the restricted trustvault_app role against the active DB."""
    from django.db import connection

    active_db_name = connection.settings_dict["NAME"]
    parsed = urlparse(settings.RUNTIME_DATABASE_URL)
    return urlunparse(parsed._replace(path=f"/{active_db_name}"))
