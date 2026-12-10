# TrustVault — Deployment Guide (`DEPLOYMENT.md`)

## 1. Local Windows One-Command Startup (Automated PostgreSQL 17)
No manual database creation or `.env` editing is required:
```powershell
powershell -ExecutionPolicy Bypass -File scripts\start_local.ps1
```
This automatically:
1. Generates cryptographically random local secrets in `.env` and `.secrets/audit_hmac.key` (if missing).
2. Initializes PostgreSQL 17 in `.pgdata` and starts PostgreSQL on `127.0.0.1:5432`.
3. Creates `trustvault` DB plus `trustvault_migrator` and `trustvault_app` roles.
4. Runs Django migrations (`audit.0002_audit_immutability` installs triggers and least-privilege grants).
5. Collects static assets and starts TrustVault at `http://127.0.0.1:8000`.

Stop local PostgreSQL cleanly with:
```powershell
powershell -ExecutionPolicy Bypass -File scripts\stop_local.ps1
```

## 2. Docker Compose Deployment (One-Command Cross-Platform)
```bash
docker compose up --build -d
```
- `db` runs `postgres:17-alpine` with persistent volume `trustvault_pgdata` and `pg_isready` healthchecks.
- `web` waits for `db`, runs `scripts/init_db_roles.py init`, applies migrations, enforces least-privilege audit grants (`init_db_roles.py restrict`), runs `collectstatic`, and starts Gunicorn (`deploy/gunicorn.conf.py`) on port `8000`.
- For production Docker Compose, override `DJANGO_SECRET_KEY`, `TRUSTVAULT_AUDIT_HMAC_SECRET`, `POSTGRES_PASSWORD`, `TRUSTVAULT_APP_DB_PASSWORD`, and `TRUSTVAULT_MIGRATOR_DB_PASSWORD` via environment or secret manager, and set `TRUSTVAULT_SECURE_COOKIES=True` behind TLS.

## 3. Public Cloud Deployment (Render / Railway / Fly / VPS)
Included cloud configurations:
- `deploy/render.yaml` (Render Blueprint with managed persistent PostgreSQL + Docker web service + `/health/` check)
- `deploy/Procfile` and `deploy/gunicorn.conf.py`

Required production environment variables:
- `DJANGO_SECRET_KEY` (64+ random chars)
- `DJANGO_DEBUG=False`
- `DJANGO_ALLOWED_HOSTS=<your-domain>`
- `TRUSTVAULT_AUDIT_HMAC_SECRET` (64+ random hex chars, kept outside PostgreSQL)
- `TRUSTVAULT_SECURE_COOKIES=True`
- `TRUSTVAULT_TRUSTED_PROXY_HEADERS=True` (when behind Render/Cloudflare/Nginx TLS proxy)
- `DJANGO_CSRF_TRUSTED_ORIGINS=https://<your-domain>`
- `DATABASE_URL` (using least-privilege `trustvault_app` role)
- `MIGRATION_DATABASE_URL` (used only in release/migration step as `trustvault_migrator`)

## 4. Creating an Initial Audit Administrator
Standard signup intentionally blocks admin role assignment. Provision an Audit Administrator from a trusted shell:
```bash
python manage.py shell -c "from apps.accounts.models import User; User.objects.create_admin_user('admin@org.example', 'Security Admin', 'StrongAdminPass!2026')"
```

## 5. Dependency Security Checks
Run `pip check` (or `pip-audit` in CI/dev with network access) and `python manage.py check --deploy` before releasing.
