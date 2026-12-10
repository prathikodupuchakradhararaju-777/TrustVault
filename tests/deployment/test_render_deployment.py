"""Regression tests for Render free deployment, managed PostgreSQL role separation, and production settings."""
import base64
import importlib.util
import os
from pathlib import Path
import secrets
import subprocess
import sys

from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client
import psycopg
from psycopg import sql
import pytest

from apps.accounts.models import User
from apps.audit.models import AuditLog
from apps.audit.services import verify_audit_integrity
from scripts.bootstrap_prod_db import (
    _build_role_dsn,
    apply_managed_runtime_restrictions,
    provision_managed_roles,
    run_migrations_with_migrator,
    verify_runtime_role_restrictions,
)
from tests.conftest import build_valid_pdf_bytes

ROOT_DIR = Path(__file__).resolve().parent.parent.parent


def test_render_blueprint_consistency_and_free_plan():
    root_bp = (ROOT_DIR / "render.yaml").read_text(encoding="utf-8")
    deploy_bp = (ROOT_DIR / "deploy" / "render.yaml").read_text(encoding="utf-8")
    assert root_bp == deploy_bp, "render.yaml and deploy/render.yaml must stay identical"

    assert "plan: free" in root_bp
    assert "plan: starter" not in root_bp
    assert "runtime: docker" in root_bp
    assert "healthCheckPath: /health/" in root_bp
    assert 'postgresMajorVersion: "17"' in root_bp
    assert "ipAllowList: []" in root_bp
    assert "PROVISIONING_DATABASE_URL" in root_bp
    # Privileged DB connection string must never be mapped directly to runtime DATABASE_URL
    assert "- key: DATABASE_URL" not in root_bp
    assert "- key: MIGRATION_DATABASE_URL" not in root_bp


def test_dockerfile_entrypoint_lf_and_gunicorn_dynamic_port():
    entrypoint_bytes = (ROOT_DIR / "scripts" / "docker_entrypoint.sh").read_bytes()
    assert b"\r" not in entrypoint_bytes, "scripts/docker_entrypoint.sh must use LF line endings"
    entrypoint_text = entrypoint_bytes.decode("utf-8")
    assert "bootstrap_prod_db.py" in entrypoint_text
    assert "unset PROVISIONING_DATABASE_URL" in entrypoint_text
    assert "unset MIGRATION_DATABASE_URL" in entrypoint_text
    assert "exec gunicorn -c deploy/gunicorn.conf.py config.wsgi:application" in entrypoint_text

    dockerignore = (ROOT_DIR / ".dockerignore").read_text(encoding="utf-8")
    for excluded in (".env", ".secrets", ".pgdata", ".git", "tests"):
        assert excluded in dockerignore

    # Verify gunicorn binds dynamic PORT and defaults to 8000 with free-tier safe worker count
    spec = importlib.util.spec_from_file_location("gunicorn_conf", ROOT_DIR / "deploy" / "gunicorn.conf.py")
    env_backup = os.environ.get("PORT")
    workers_backup = os.environ.get("WEB_CONCURRENCY")
    try:
        os.environ.pop("WEB_CONCURRENCY", None)
        os.environ["PORT"] = "10000"
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        assert mod.bind == "0.0.0.0:10000"
        assert mod.workers == 1

        os.environ.pop("PORT", None)
        mod_default = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod_default)
        assert mod_default.bind == "0.0.0.0:8000"
    finally:
        if env_backup is not None:
            os.environ["PORT"] = env_backup
        else:
            os.environ.pop("PORT", None)
        if workers_backup is not None:
            os.environ["WEB_CONCURRENCY"] = workers_backup
        else:
            os.environ.pop("WEB_CONCURRENCY", None)


def test_render_hostname_csrf_base64_secrets_and_deploy_check():
    # Simulate Render generateValue Base64 secrets (~32+ chars)
    b64_django_secret = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
    b64_hmac_secret = base64.b64encode(secrets.token_bytes(32)).decode("ascii")

    env = os.environ.copy()
    env.update(
        {
            "DJANGO_DEBUG": "False",
            "DJANGO_SECRET_KEY": b64_django_secret,
            "TRUSTVAULT_AUDIT_HMAC_SECRET": b64_hmac_secret,
            "RENDER_EXTERNAL_HOSTNAME": "trustvault-demo.onrender.com",
            "TRUSTVAULT_SECURE_COOKIES": "True",
            "TRUSTVAULT_TRUSTED_PROXY_HEADERS": "True",
            "TRUSTVAULT_FORCE_HTTPS": "True",
            "DATABASE_URL": "postgresql://trustvault_app:safe_pw@127.0.0.1:5432/trustvault",
        }
    )
    env.pop("MIGRATION_DATABASE_URL", None)
    env.pop("PROVISIONING_DATABASE_URL", None)

    probe = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import os; os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'config.settings'); "
                "import django; django.setup(); from django.conf import settings; "
                "assert 'trustvault-demo.onrender.com' in settings.ALLOWED_HOSTS; "
                "assert '*' not in settings.ALLOWED_HOSTS; "
                "assert settings.CSRF_TRUSTED_ORIGINS == ['https://trustvault-demo.onrender.com']; "
                "assert settings.SECURE_SSL_REDIRECT is True; "
                "assert settings.SECURE_REDIRECT_EXEMPT == [r'^health/$']; "
                "assert settings.SESSION_COOKIE_SECURE is True; "
                "assert settings.CSRF_COOKIE_SECURE is True; "
                "assert settings.SECURE_HSTS_SECONDS == 31536000; "
                "print('PROD_SETTINGS_OK')"
            ),
        ],
        cwd=str(ROOT_DIR),
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    assert "PROD_SETTINGS_OK" in probe.stdout

    deploy_check = subprocess.run(
        [sys.executable, str(ROOT_DIR / "manage.py"), "check", "--deploy", "--fail-level", "ERROR"],
        cwd=str(ROOT_DIR),
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    assert deploy_check.returncode == 0


def test_production_settings_reject_wildcard_and_unseparated_credentials():
    base_env = os.environ.copy()
    base_env.update(
        {
            "DJANGO_DEBUG": "False",
            "DJANGO_SECRET_KEY": base64.b64encode(secrets.token_bytes(32)).decode("ascii"),
            "TRUSTVAULT_AUDIT_HMAC_SECRET": base64.b64encode(secrets.token_bytes(32)).decode("ascii"),
            "DATABASE_URL": "postgresql://trustvault_app:pw@127.0.0.1:5432/trustvault",
        }
    )

    # 1. Wildcard ALLOWED_HOSTS rejected
    bad_host_env = dict(base_env, DJANGO_ALLOWED_HOSTS="*")
    res_host = subprocess.run(
        [sys.executable, "-c", "import config.settings"],
        cwd=str(ROOT_DIR),
        env=bad_host_env,
        capture_output=True,
        text=True,
    )
    assert res_host.returncode != 0

    # 2. Same PROVISIONING_DATABASE_URL and DATABASE_URL rejected
    same_db_env = dict(
        base_env,
        PROVISIONING_DATABASE_URL="postgresql://prov:pw@127.0.0.1:5432/trustvault",
        DATABASE_URL="postgresql://prov:pw@127.0.0.1:5432/trustvault",
    )
    res_db = subprocess.run(
        [sys.executable, "-c", "import config.settings"],
        cwd=str(ROOT_DIR),
        env=same_db_env,
        capture_output=True,
        text=True,
    )
    assert res_db.returncode != 0


def test_managed_postgres_non_superuser_bootstrap_idempotency_and_failure():
    """Verify full managed-PostgreSQL provisioning using a non-superuser CREATEROLE owner (Render model)."""
    pg_host = os.environ.get("PGHOST", "127.0.0.1")
    pg_port = int(os.environ.get("PGPORT", "5432"))
    pg_super_user = os.environ.get("POSTGRES_USER", "postgres")
    pg_super_pw = os.environ.get("POSTGRES_PASSWORD", "")

    prov_role = "render_prov_sim"
    prov_pw = "Prov!Special@#123/pw"
    unpriv_role = "render_no_createrole_sim"
    unpriv_pw = "NoCreateRole!123"
    sim_migrator = "render_sim_migrator"
    sim_app = "render_sim_app"
    managed_db = "test_render_managed_sim"

    super_kwargs = {
        "host": pg_host,
        "port": pg_port,
        "user": pg_super_user,
        "password": pg_super_pw,
        "dbname": "postgres",
        "autocommit": True,
    }

    with psycopg.connect(**super_kwargs) as sconn:
        with sconn.cursor() as cur:
            cur.execute(f"DROP DATABASE IF EXISTS {managed_db} WITH (FORCE)")
            for r in (sim_app, sim_migrator, prov_role, unpriv_role):
                cur.execute(f"DROP ROLE IF EXISTS {r}")
            cur.execute(
                sql.SQL("CREATE ROLE {} WITH LOGIN PASSWORD {} NOSUPERUSER CREATEROLE CREATEDB").format(
                    sql.Identifier(prov_role), sql.Literal(prov_pw)
                )
            )
            cur.execute(
                sql.SQL("CREATE ROLE {} WITH LOGIN PASSWORD {} NOSUPERUSER NOCREATEROLE NOCREATEDB").format(
                    sql.Identifier(unpriv_role), sql.Literal(unpriv_pw)
                )
            )
            cur.execute(
                sql.SQL("CREATE DATABASE {} OWNER {}").format(
                    sql.Identifier(managed_db), sql.Identifier(prov_role)
                )
            )

    try:
        base_url = f"postgresql://{prov_role}:placeholder@{pg_host}:{pg_port}/{managed_db}"
        prov_dsn = _build_role_dsn(base_url, prov_role, prov_pw)
        unpriv_dsn = _build_role_dsn(base_url, unpriv_role, unpriv_pw)

        old_secret = os.environ.get("DJANGO_SECRET_KEY")
        os.environ["DJANGO_SECRET_KEY"] = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
        old_app_pw = os.environ.pop("TRUSTVAULT_APP_DB_PASSWORD", None)
        old_mig_pw = os.environ.pop("TRUSTVAULT_MIGRATOR_DB_PASSWORD", None)
        try:
            # Failed initialization with non-CREATEROLE user must raise cleanly (never fall back)
            with pytest.raises(RuntimeError, match="CREATEROLE"):
                provision_managed_roles(unpriv_dsn, migrator_role=sim_migrator, runtime_role=sim_app)

            # First deployment provisioning as non-superuser Render owner
            migrator_dsn, runtime_dsn, prov_user = provision_managed_roles(
                prov_dsn, migrator_role=sim_migrator, runtime_role=sim_app
            )
            run_migrations_with_migrator(migrator_dsn, runtime_dsn)
            apply_managed_runtime_restrictions(migrator_dsn, runtime_role=sim_app)
            verify_runtime_role_restrictions(runtime_dsn, privileged_users=(sim_migrator, prov_user))

            # Insert persistent user row via restricted runtime role
            with psycopg.connect(runtime_dsn, autocommit=True) as rconn:
                with rconn.cursor() as cur:
                    cur.execute(
                        "INSERT INTO accounts_user (password, last_login, username, email, role, is_active, session_version, created_at) "
                        "VALUES ('argon2$dummy', NULL, 'Persist User', 'persist@render.test', 'USER', true, 1, NOW())"
                    )

            # Simulate second deployment / restart: re-run bootstrap idempotently (exercises ALTER ROLE as non-superuser)
            migrator_dsn2, runtime_dsn2, _ = provision_managed_roles(
                prov_dsn, migrator_role=sim_migrator, runtime_role=sim_app
            )
            run_migrations_with_migrator(migrator_dsn2, runtime_dsn2)
            apply_managed_runtime_restrictions(migrator_dsn2, runtime_role=sim_app)
            verify_runtime_role_restrictions(runtime_dsn2, privileged_users=(sim_migrator, prov_user))

            # Persistent record survives repeated deployment without data loss
            with psycopg.connect(runtime_dsn2, autocommit=True) as rconn2:
                with rconn2.cursor() as cur:
                    cur.execute("SELECT email FROM accounts_user WHERE email = 'persist@render.test'")
                    assert cur.fetchone() == ("persist@render.test",)
        finally:
            if old_secret is not None:
                os.environ["DJANGO_SECRET_KEY"] = old_secret
            if old_app_pw is not None:
                os.environ["TRUSTVAULT_APP_DB_PASSWORD"] = old_app_pw
            if old_mig_pw is not None:
                os.environ["TRUSTVAULT_MIGRATOR_DB_PASSWORD"] = old_mig_pw
    finally:
        with psycopg.connect(**super_kwargs) as sconn:
            with sconn.cursor() as cur:
                cur.execute(f"DROP DATABASE IF EXISTS {managed_db} WITH (FORCE)")
                for r in (sim_app, sim_migrator, prov_role, unpriv_role):
                    cur.execute(f"DROP ROLE IF EXISTS {r}")


@pytest.mark.django_db(transaction=True)
def test_required_end_to_end_abc_workflow_and_ephemeral_checkpoint(strong_password, tmp_path, settings):
    """Test Register A/B/C -> Login A -> Upload -> Share B(View) -> C denied -> Upgrade B -> Revoke -> Audit."""
    anon = Client()
    assert anon.get("/health/").status_code == 200

    # Register User A, User B, User C
    for uname, email in [
        ("User A", "workflow.a@trustvault.test"),
        ("User B", "workflow.b@trustvault.test"),
        ("User C", "workflow.c@trustvault.test"),
    ]:
        r = anon.post(
            "/auth/register/",
            data={
                "username": uname,
                "email": email,
                "password": strong_password,
                "password_confirm": strong_password,
            },
            content_type="application/json",
        )
        assert r.status_code == 201

    client_a, client_b, client_c = Client(), Client(), Client()
    assert client_a.post(
        "/auth/login/", data={"email": "workflow.a@trustvault.test", "password": strong_password}, content_type="application/json"
    ).status_code == 200
    assert client_b.post(
        "/auth/login/", data={"email": "workflow.b@trustvault.test", "password": strong_password}, content_type="application/json"
    ).status_code == 200
    assert client_c.post(
        "/auth/login/", data={"email": "workflow.c@trustvault.test", "password": strong_password}, content_type="application/json"
    ).status_code == 200

    # User A uploads confidential PDF
    pdf_bytes = build_valid_pdf_bytes("Render Regression Deck", pages=1)
    up = SimpleUploadedFile("deck.pdf", pdf_bytes, content_type="application/pdf")
    up_resp = client_a.post("/api/documents/upload/", {"title": "Regression Deck", "file": up})
    assert up_resp.status_code == 201
    doc_id = up_resp.json()["document"]["id"]

    # Share with User B as VIEW
    user_b = User.objects.get(email="workflow.b@trustvault.test")
    assert (
        client_a.post(
            f"/api/documents/{doc_id}/share/",
            data={"email": user_b.email, "permission_level": "VIEW"},
            content_type="application/json",
        ).status_code
        == 201
    )

    # User B can preview, CANNOT download; User C CANNOT access at all
    assert client_b.get(f"/api/documents/{doc_id}/preview/").status_code == 200
    assert client_b.get(f"/api/documents/{doc_id}/preview/1/").status_code == 200
    assert client_b.get(f"/api/documents/{doc_id}/download/").status_code == 403
    assert client_c.get(f"/api/documents/{doc_id}/").status_code == 404
    assert client_c.get(f"/api/documents/{doc_id}/preview/").status_code == 404
    assert client_c.get(f"/api/documents/{doc_id}/download/").status_code == 404

    # Upgrade User B to DOWNLOAD -> download works
    assert (
        client_a.patch(
            f"/api/documents/{doc_id}/permissions/{user_b.id}/",
            data={"permission_level": "DOWNLOAD"},
            content_type="application/json",
        ).status_code
        == 200
    )
    dl = client_b.get(f"/api/documents/{doc_id}/download/")
    assert dl.status_code == 200
    assert dl.content == pdf_bytes

    # Revoke User B -> old URLs immediately fail
    assert client_a.delete(f"/api/documents/{doc_id}/permissions/{user_b.id}/").status_code == 200
    assert client_b.get(f"/api/documents/{doc_id}/").status_code == 404
    assert client_b.get(f"/api/documents/{doc_id}/preview/").status_code == 404
    assert client_b.get(f"/api/documents/{doc_id}/preview/1/").status_code == 404
    assert client_b.get(f"/api/documents/{doc_id}/download/").status_code == 404

    # Verify audit records & hash-chain integrity (even if container restarted with missing ephemeral checkpoint file)
    assert AuditLog.objects.filter(document_id=doc_id).count() >= 5
    assert verify_audit_integrity()["valid"] is True

    # Simulate ephemeral Render container spin-up where local /tmp checkpoint file is absent,
    # while stable AUDIT_HMAC_SECRET and persistent PostgreSQL AuditCheckpoint remain
    settings.AUDIT_CHECKPOINT_FILE = tmp_path / "missing_ephemeral_checkpoint.json"
    ephemeral_report = verify_audit_integrity()
    assert ephemeral_report["valid"] is True
    assert ephemeral_report["checkpoint_verified"] is True
    assert ephemeral_report["external_checkpoint_present"] is False
