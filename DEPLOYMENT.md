# TrustVault — Deployment Guide (`DEPLOYMENT.md`)

## 1. Free Render Blueprint Deployment (Recommended Cloud Setup)
TrustVault includes synchronized Blueprint configurations at [render.yaml](render.yaml) and [deploy/render.yaml](deploy/render.yaml) configured exclusively with Render Free tier resources (`plan: free`):
- **Web Service (`trustvault-web`):** Docker runtime (`./Dockerfile`), `healthCheckPath: /health/`, `WEB_CONCURRENCY=1` (fits Render Free 512 MB RAM), `DJANGO_DEBUG=False`, `TRUSTVAULT_SECURE_COOKIES=True`, `TRUSTVAULT_TRUSTED_PROXY_HEADERS=True`, `TRUSTVAULT_FORCE_HTTPS=True`.
- **PostgreSQL (`trustvault-db`):** `plan: free`, `postgresMajorVersion: "17"`, `ipAllowList: []` (blocks public internet access to PostgreSQL; allows internal Render private network connections only).
- **Auto-Generated Secrets:** `DJANGO_SECRET_KEY` and `TRUSTVAULT_AUDIT_HMAC_SECRET` use Render `generateValue: true` (Base64-encoded random tokens, persisted by Render across redeploys).

### Render Dashboard Blueprint Steps
1. Ensure your private GitHub repository (`prathikodupuchakradhararaju-777/TrustVault`) is pushed up to date on `main`.
2. In the **Render Dashboard**, select **New + → Blueprint**.
3. Authorize/connect the private GitHub repository (`TrustVault`) and branch `main`.
4. Render automatically detects root `render.yaml`, previews `trustvault-web` (Free) and `trustvault-db` (Free PostgreSQL 17), and generates secrets automatically.
5. Click **Apply** — zero manual source edits, `.env` editing, or manual SQL commands are required.

---

## 2. Automatic Managed PostgreSQL Role Separation & Startup Flow
Render's `fromDatabase.connectionString` is mapped ONLY to `PROVISIONING_DATABASE_URL` (never `DATABASE_URL`). On container boot (`scripts/docker_entrypoint.sh`):
1. `scripts/bootstrap_prod_db.py` retries PostgreSQL readiness and acquires `pg_advisory_lock(7772026)` to serialize concurrent restarts.
2. Using `PROVISIONING_DATABASE_URL`, it verifies `CREATEROLE` capability, creates/updates:
   - `trustvault_migrator` (`NOSUPERUSER NOCREATEDB NOCREATEROLE`) — owns `public` schema and TrustVault tables.
   - `trustvault_app` (`NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT`) — restricted runtime role.
3. Runs `manage.py migrate --noinput` in a subprocess using `MIGRATION_DATABASE_URL` (`trustvault_migrator`).
4. Enforces `SELECT, INSERT` only on `audit_auditlog` and `audit_auditcheckpoint` for `trustvault_app`, revoking `UPDATE`, `DELETE`, `TRUNCATE`, `CREATE` on `public`, and `django_migrations` mutations.
5. Connects as `trustvault_app` and **verifies** `rolsuper=False, rolinherit=False, rolcreaterole=False, rolcreatedb=False`, zero membership in privileged roles, and live SQL rejection of `UPDATE`/`DELETE`/`TRUNCATE`/`CREATE TABLE` before proceeding.
6. Writes restricted `DATABASE_URL` (`trustvault_app`) to an ephemeral `0600` file, sources it in `scripts/docker_entrypoint.sh`, deletes the file, and **unsets** `PROVISIONING_DATABASE_URL`, `MIGRATION_DATABASE_URL`, and password env vars before running `collectstatic`, `manage.py check --deploy --fail-level ERROR`, and `exec gunicorn`.

---

## 3. Automatic Hostname, CSRF, Dynamic PORT & TLS Handling
- **Hostname & CSRF:** `config/settings.py` automatically reads Render's injected `RENDER_EXTERNAL_HOSTNAME` (`<service>.onrender.com`), appends it to `ALLOWED_HOSTS`, and configures `CSRF_TRUSTED_ORIGINS = ["https://<hostname>"]` without wildcards.
- **HTTPS & Health Check:** `SECURE_SSL_REDIRECT=True` redirects external HTTP traffic to HTTPS while `SECURE_REDIRECT_EXEMPT=[r"^health/$"]` keeps Render's internal `/health/` probe returning `200 OK`.
- **Dynamic Port:** `deploy/gunicorn.conf.py` binds `0.0.0.0:${PORT:-8000}` and `Dockerfile` `HEALTHCHECK` probes `http://127.0.0.1:${PORT:-8000}/health/`.

---

## 4. Free Hosting Limitations & Backup / Migration Procedure
1. **30-Day Free PostgreSQL Expiration:** Render Free PostgreSQL databases have 1 GB storage and **expire 30 days after creation** (with a 14-day grace period to upgrade before permanent deletion).
   - **Mitigation / Backup:** Before day 30, run `pg_dump -Fc` using an allowlisted administrative session (temporarily adding your IP to `ipAllowList` in Render if restoring externally, or upgrading in-place) and follow [deploy/backup_restore.md](deploy/backup_restore.md) to migrate to a new PostgreSQL instance without losing documents or audit history.
2. **Spin-Down on Idle:** Render Free web services spin down after ~15 minutes of inactivity; the first request after idle takes ~30–60 seconds to cold-start.
3. **Ephemeral Web Filesystem:** Render Free web containers have no persistent disk. All documents, sessions, and `AuditCheckpoint` rows persist in PostgreSQL; optional remote WORM checkpoint shipping is supported via `TRUSTVAULT_AUDIT_CHECKPOINT_URL`.
4. **Memory Limit (512 MB):** `WEB_CONCURRENCY=1` with 4 threads (`gthread`) keeps worker RSS within 512 MB.
5. **Process Env Isolation Boundary:** Unsetting `PROVISIONING_DATABASE_URL` prior to `exec gunicorn` prevents accidental disclosure through Django/app introspection, but cannot defend against a compromise of the underlying Render control plane or container root environment.

---

## 5. Local Windows & Docker Compose Startup
- **Windows (Local PostgreSQL 17):**
  ```powershell
  powershell -ExecutionPolicy Bypass -File scripts\start_local.ps1
  ```
- **Docker Compose (Cross-Platform):**
  ```bash
  docker compose up --build -d
  ```

---

## 6. Post-Deployment Verification & Troubleshooting
1. Check `https://<your-service>.onrender.com/health/` → expects `200 {"status": "ok", "database": "connected"}`.
2. Register two users at `/auth/register/`, upload a PDF, share as `VIEW`, confirm `/download/` returns `403`, upgrade to `DOWNLOAD`, confirm download succeeds, revoke access, confirm `404` on prior URLs.
3. Provision an Audit Admin via Render Shell:
   ```bash
   python manage.py shell -c "from apps.accounts.models import User; User.objects.create_admin_user('admin@org.example', 'Security Admin', 'StrongAdminPass!2026')"
   ```
   Sign in and open `/admin-audit/verify/` to confirm `VERIFIED (VALID)`.
4. **Troubleshooting:**
   - *Boot fails with `CREATEROLE privilege required`*: Ensure the Render database provisioning user has `CREATEROLE` (default for Render DB owners).
   - *`400 Bad Request` or CSRF failure*: Confirm `RENDER_EXTERNAL_HOSTNAME` is set by Render and `TRUSTVAULT_TRUSTED_PROXY_HEADERS=True`.
   - *`503` on `/health/`*: Check Render logs to verify PostgreSQL connectivity and that migrations finished.
