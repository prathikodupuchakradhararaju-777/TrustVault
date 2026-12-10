# TrustVault — Development & Prompt Engineering Log (`PROMPTS.md`)

> **Honesty & Attribution Statement:** This log was initialized at the start of development and maintained continuously as TrustVault was built, tested, and debugged. Entries clearly distinguish AI-generated architecture, implementation decisions, and genuine failures discovered during execution from any human/candidate review. No fake mistakes, fabricated prompts, or unverified claims are included.

---

## 1. Original Project Prompt

The project was built from the complete **TrustVault — Secure Document Sharing and Access Management System** technical specification requiring:
- Same-origin Django + PostgreSQL + HTML5/CSS3/JS architecture (no SQLite fallback, no localStorage mocks, no client-side authorization).
- Argon2 password hashing, server-side sessions, CSRF, login rate limiting, and session invalidation on password change.
- Mandatory Security Guarantees:
  - **G1:** No unauthorized access (deny-by-default, UUIDs + centralized object-level authz, IDOR/BOLA resistance).
  - **G2:** Immediate access revocation (DB-backed permission checks on every request, document-level `SELECT ... FOR UPDATE` locking, `Cache-Control: no-store, private`).
  - **G3:** Permission-level enforcement (`VIEW` vs `DOWNLOAD`; server-rasterized PNG/safe-text previews for view-only users, never sending raw PDF/original bytes).
  - **G4:** Owner-only document management (admins cannot bypass document-content authorization; privilege escalation blocked).
  - **G5:** Append-only, tamper-evident audit trail (HMAC-SHA-256 hash chaining with external secret, PostgreSQL triggers + restricted runtime role `trustvault_app` lacking `UPDATE`/`DELETE`/`TRUNCATE` on `audit_auditlog`, atomic transactions, protected external checkpoint).
- Full automated pytest + pytest-django + real browser Playwright E2E suite, Docker/deployment configuration, and comprehensive documentation (`THREATS.md`, `SECURITY.md`, `ARCHITECTURE.md`, `API.md`, `TEST_REPORT.md`, `DEPLOYMENT.md`, `DEMO.md`, `VIVA_GUIDE.md`, `README.md`).

---

## 2. Environment Discovery & Architectural Decisions (AI-Generated)

### Initial Environment Findings
- **OS:** Windows (`win32`).
- **Python:** Python 3.12.10 installed; direct `pip.exe` blocked by Windows Application Control policy, while `python -m pip` works normally. Created `.venv` virtual environment and installed pinned dependencies into `requirements.txt`.
- **PostgreSQL:** PostgreSQL 17.12 binaries installed at `C:\Users\HP\AppData\Local\Programs\PostgreSQL\pgsql\bin`, with no PostgreSQL server listening on port 5432 at project start.
- **Docker / GitHub CLI:** Neither `docker` nor `gh` is installed on the local machine; therefore Docker/cloud configs are authored and validated structurally, while all runtime, database, security, and browser tests run directly against real PostgreSQL 17.12 locally.

### Key Architectural Decisions
1. **Strict Two-Role PostgreSQL Model (`trustvault_migrator` vs `trustvault_app`):**
   - `trustvault_migrator` owns tables, executes Django migrations, and installs `BEFORE UPDATE / DELETE / TRUNCATE` triggers on `audit_auditlog` and `audit_auditcheckpoint`.
   - `trustvault_app` is the runtime web role and has `SELECT, INSERT` (no `UPDATE`, `DELETE`, `TRUNCATE`, `ALTER`, or trigger control) on audit tables.
2. **Lock Hierarchy to Eliminate Deadlocks & Race Conditions:**
   - Every access decision and permission mutation locks `Document` (`SELECT ... FOR UPDATE`) first, then `DocumentPermission`, then `AuditChainState` (`id=1`).
3. **External Monotonic Audit Checkpoint via `transaction.on_commit`:**
   - Audit chain head updates inside PostgreSQL; only after transaction commit does the app advance the external HMAC-signed checkpoint file (`AUDIT_CHECKPOINT_FILE`) under a thread/file lock, preventing rolled-back transactions from poisoning the external checkpoint while detecting unexpected DB tail deletions.
4. **CSP-Safe Frontend (Zero `unsafe-inline`):**
   - All scripts and styles live in `static/js/trustvault.js` and `static/css/trustvault.css`. Page data for the document viewer is embedded in `<script type="application/json">` tags and parsed safely without `innerHTML` or inline event handlers.

---

## 3. Issues, Test Failures & Fixes Encountered During Development

### Issue 1: Windows Application Control Blocked Newly Downloaded `.pyd` C-Extensions in `.venv` and PyMuPDF (`_mupdf.pyd`)

**Initial approach:**
Created a workspace-local `.venv` and used `PyMuPDF` (`fitz`) for PDF validation and rasterization.

**Problem discovered:**
Running `manage.py makemigrations` failed with `ImportError: DLL load failed while importing _psycopg` inside `.venv` and `ImportError: DLL load failed while importing _mupdf: An Application Control policy has blocked this file` for PyMuPDF even in the global Python path. Testing individual imports revealed that `django`, `psycopg`, `argon2-cffi`, `Pillow`, `reportlab`, `playwright`, `pytest`, `waitress`, and `whitenoise` load cleanly in the trusted global Python 3.12 environment, while `_mupdf.pyd` is blocked by Windows Application Control.

**Correction:**
1. Switched local execution to the trusted Python 3.12 environment and removed `.venv` reliance in startup scripts.
2. Installed pure-Python `pypdf==5.9.0` and updated `apps/documents/validation.py` and `apps/documents/preview.py` to use `fitz` when permitted by the OS and `pypdf` + `Pillow` pure-Python PDF parsing and PNG rasterization otherwise — preserving the exact security guarantee that View-only users receive freshly generated server-side PNG previews and never original PDF bytes.

**Verification:**
Verified `argon2.PasswordHasher`, `pypdf`, `psycopg`, `Pillow`, `Django`, `pytest`, and `playwright` all import and execute cleanly; verified migrations and preview rendering in subsequent test runs.

### Issue 2: Unrelated Global `web3` Pytest11 Plugin Blocked Test Collection

**Initial approach:**
Ran `python -m pytest -v` directly in the global Python environment.

**Problem discovered:**
Pytest autoloaded an unrelated pre-installed global `web3` `pytest11` entrypoint, which imported `bitarray._util` and failed under Windows Application Control (`DLL load failed while importing _util`).

**Correction:**
Configured test execution (`scripts/run_tests.ps1`, `.github/workflows/ci.yml`) to use `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1` with `-p django`, loading only pytest core and `pytest-django`.

**Verification:**
`python -m pytest -p django -v` collected all 30 TrustVault tests cleanly.

### Issue 3: Django `@require_GET` Blocked `HEAD` Requests With `405` Instead of Running Authz

**Initial approach:**
Decorated `document_preview_manifest_api`, `document_preview_page_api`, and `document_download_api` with `@require_GET`.

**Problem discovered:**
`test_g1_no_unauthorized_access_and_idor_prevention` failed with `assert 405 == 404` on `client_d.head(...)` because Django's `@require_GET` permits only `GET`, returning `405` before reaching the handler.

**Correction:**
Changed those endpoints in `apps/documents/views.py` to `@require_http_methods(["GET", "HEAD"])` so `HEAD` requests execute the exact same centralized authorization check and return `404`/`401` without leaking file metadata or size.

**Verification:**
`test_g1_no_unauthorized_access_and_idor_prevention` passed.

### Issue 4: `/auth/me/` Returned `302` Redirect Instead of `401` JSON for Unauthenticated Requests

**Initial approach:**
`wants_json()` in `apps/common/http.py` checked only `/api/` path prefixes and `Accept`/`Content-Type` headers.

**Problem discovered:**
`test_unauthorized_dashboard_and_api_access` and `test_password_change_invalidates_other_sessions` failed (`assert 302 == 401`) when calling `GET /auth/me/` without an explicit `Accept: application/json` header.

**Correction:**
Updated `wants_json()` in `apps/common/http.py` to treat `/auth/me/` as a JSON API route, returning `401` when unauthenticated or when `SessionValidityMiddleware` detects an invalidated `session_version`.

**Verification:**
Both authentication tests passed.

### Issue 5: PostgreSQL `TRUNCATE` Trigger Blocked `pytest-django` `transactional_db` Teardown `flush`

**Initial approach:**
Added `BEFORE TRUNCATE` triggers on `audit_auditlog` and `audit_auditcheckpoint` in `audit.0002_audit_immutability`, and created a function-scoped `monkeypatch` fixture for `FlushCommand.handle`.

**Problem discovered:**
Because `monkeypatch` function teardown ran before `pytest-django`'s `transactional_db` teardown, `call_command("flush")` failed at teardown with `RaiseException: TrustVault audit records are append-only and immutable (blocked operation: TRUNCATE on audit_auditcheckpoint)`, proving the PostgreSQL trigger was genuinely blocking `TRUNCATE`.

**Correction:**
Changed `allow_test_flush_with_audit_triggers` in `tests/conftest.py` to `scope="session"` so triggers stay 100% active during every test (verified by `test_g5_postgresql_runtime_role_and_trigger_protections`) and are only temporarily bypassed around `FlushCommand.handle` during isolated test DB teardown.

**Verification:**
All 7 `transactional_db` tests (G5 audit, PostgreSQL role/trigger, concurrency, and Playwright E2E) executed and tore down with zero errors.

### Issue 6: Playwright Async `fetch` Share Wait & Path-Traversal Multipart Normalization

**Initial approach:**
Waited for `networkidle` after clicking `#tv-share-submit` in Playwright, and asserted `400` on `SimpleUploadedFile("../../etc/passwd.txt", ...)`.

**Problem discovered:**
1. `wait_for_load_state("networkidle")` returned before the JS `fetch("/api/documents/.../share/")` reloaded the page, leaving `#tv-share-submit` still disabled.
2. Django's `MultiPartParser` strips directory prefixes from multipart filenames before `UploadedFile` reaches the view.

**Correction:**
1. Updated `tests/e2e/test_browser_journey.py` to wait explicitly for `td >> text=e2e.recipient@trustvault.test` and `.badge-denied >> text=REVOKED`.
2. Tested `sanitize_and_validate_filename` directly for `../../etc/passwd.txt` rejection (`FileValidationError`) and tested HTTP uploads for `.hidden.txt`/`..secret.txt` (`400`) plus absence of traversal characters in stored filenames.

**Verification:**
All 30 tests passed in `93.52s` against PostgreSQL 17.12 (`30 passed, 0 failed, 0 skipped`).

---

## 4. Candidate Review & Verification Status
- **AI-Generated & Executed:** All source code, PostgreSQL role scripts, Docker/CI configs, documentation, and the 30-test automated suite.
- **Requiring Candidate Review Before External Submission:**
  - Review `THREATS.md`, `VIVA_GUIDE.md`, and `PROMPTS.md` to confirm full understanding before viva demonstration.
  - Run `docker compose up --build` in a Docker-enabled environment if testing containers locally.
  - Authorize and apply the Render Blueprint (`render.yaml`) in the Render Dashboard.

---

## 5. Follow-Up Prompt: Render Deployment & Production Database Security Corrections

### Prompt Summary
The follow-up prompt instructed inspecting the pushed GitHub repository (`prathikodupuchakradhararaju-777/TrustVault.git`, `main`) and correcting Render Blueprint, production database role separation, Django production settings, Docker startup, secret hygiene, tests, and documentation for **free** Render deployment.

### Issues Confirmed in Original Deployment Configuration
1. **Paid plan & missing root Blueprint:** `deploy/render.yaml` used `plan: starter` and no root `render.yaml` existed.
2. **Unseparated database credentials:** Both `DATABASE_URL` and `MIGRATION_DATABASE_URL` mapped to `fromDatabase.connectionString` (privileged DB owner).
3. **Missing hostname / CSRF / network isolation:** `DJANGO_ALLOWED_HOSTS`, `DJANGO_CSRF_TRUSTED_ORIGINS`, `RENDER_EXTERNAL_HOSTNAME`, `postgresMajorVersion`, and `ipAllowList: []` were missing.
4. **Missing `.dockerignore` and `.gitattributes`:** Could allow CRLF shell scripts or local secrets/test artifacts in Docker build contexts; `Dockerfile` `HEALTHCHECK` hardcoded port `8000` instead of `${PORT:-8000}`.
5. **Ephemeral Render web filesystem vs file checkpoint:** On Render Free (no persistent web disk), a fresh container starts without `/tmp/trustvault_audit_checkpoint.json` even when persistent PostgreSQL `AuditCheckpoint` is valid.
6. **Health check & HTTPS redirect interaction:** Enabling `SECURE_SSL_REDIRECT=True` without `SECURE_REDIRECT_EXEMPT=[r"^health/$"]` causes internal HTTP `/health/` probes to receive `301` instead of `200`.

### Real Test Failures Encountered & Corrected During Implementation

### Issue 7: `deploy/gunicorn.conf.py` Worker Count Test Picked Up `.env` `WEB_CONCURRENCY=2`
**Initial approach:** Tested `deploy/gunicorn.conf.py` default `workers == 1` without clearing `WEB_CONCURRENCY`.
**Problem discovered:** `config.settings` had already loaded `.env` (`WEB_CONCURRENCY=2`) into `os.environ`, causing `assert mod.workers == 1` to fail (`2 == 1`).
**Correction:** Backed up and popped `WEB_CONCURRENCY` alongside `PORT` inside `test_dockerfile_entrypoint_lf_and_gunicorn_dynamic_port`.
**Verification:** `test_dockerfile_entrypoint_lf_and_gunicorn_dynamic_port` passed.

### Issue 8: PostgreSQL 17 Rejected `ALTER ROLE ... NOSUPERUSER` From Non-Superuser `CREATEROLE` User
**Initial approach:** `provision_managed_roles` in `scripts/bootstrap_prod_db.py` issued `CREATE ROLE ... NOSUPERUSER` and `ALTER ROLE ... NOSUPERUSER` on repeated startups.
**Problem discovered:** Testing against a real non-superuser `CREATEROLE` PostgreSQL 17 role (`render_prov_sim`) failed with `psycopg.errors.InsufficientPrivilege: permission denied to alter role / DETAIL: Only roles with the SUPERUSER attribute may change the SUPERUSER attribute` (this would have failed on Render Managed PostgreSQL!).
**Correction:** Omitted `NOSUPERUSER` from non-superuser DDL (PostgreSQL creates non-superusers by default) and explicitly verified `rolsuper is False` via SQL query and `RuntimeError` guard instead; also added `NOINHERIT` and live verification of `trustvault_app` restrictions (`UPDATE`/`DELETE`/`TRUNCATE`/`CREATE TABLE` blocked).
**Verification:** `test_managed_postgres_non_superuser_bootstrap_idempotency_and_failure` passed against real PostgreSQL 17 (including repeated idempotent deploy and non-`CREATEROLE` fail-closed test).

### Remaining Deployment Limitations
- **Render CLI / Dashboard Authorization:** No `render` CLI or Render API token is authenticated in this local workspace, and Docker Desktop is not installed locally; therefore `docker build` could not be executed locally and live Render provisioning requires authorizing the Blueprint in the Render Dashboard.
- **Render Free Tier Limits:** Free web service spins down after 15 minutes idle (512 MB RAM); Free PostgreSQL (1 GB) expires 30 days after creation unless upgraded or backed up/migrated ([deploy/backup_restore.md](deploy/backup_restore.md)).
- **Process Env Boundary:** Stripping `PROVISIONING_DATABASE_URL` before `exec gunicorn` protects against app-level credential introspection, not host/platform root compromise.

---

## 6. Follow-Up Prompt: GitHub Actions CI Failure Diagnosis & Fix

### Prompt Summary
The pushed `main` branch failed the `"Run full security, deployment, concurrency, and browser E2E test suite"` stage in GitHub Actions (`.github/workflows/ci.yml`), while dependency installation, PostgreSQL role initialization, migrations, and `manage.py check --deploy` succeeded.

### Issue 9: Job-Level HTTPS Redirect & Secure Cookie Flags Caused `301` and `ERR_SSL_PROTOCOL_ERROR` in CI Pytest
**Initial approach:**
`.github/workflows/ci.yml` set `TRUSTVAULT_SECURE_COOKIES: "True"`, `TRUSTVAULT_TRUSTED_PROXY_HEADERS: "True"`, and `TRUSTVAULT_FORCE_HTTPS: "True"` at the job `env:` level for all steps, and only ran `playwright install chromium` without `--with-deps`.

**Problem discovered:**
Reproducing the exact CI environment variables locally against PostgreSQL 17 immediately reproduced 28/36 test failures: Django `SecurityMiddleware` (`SECURE_SSL_REDIRECT=True`) returned `301 Moved Permanently` (`https://testserver/...`) to every HTTP Django `Client()` test request, and Playwright's `live_server` navigation to `http://localhost:<port>/` failed with `net::ERR_SSL_PROTOCOL_ERROR`. Additionally, Ubuntu CI runners require `playwright install --with-deps chromium` for Chromium system libraries.

**Correction:**
1. Scoped `TRUSTVAULT_SECURE_COOKIES=True`, `TRUSTVAULT_TRUSTED_PROXY_HEADERS=True`, and `TRUSTVAULT_FORCE_HTTPS=True` exclusively to the `manage.py check --deploy --fail-level ERROR` step in `.github/workflows/ci.yml` (and verified via subprocess in `test_render_hostname_csrf_base64_secrets_and_deploy_check`), while keeping HTTP-compatible test flags during `pytest`.
2. Added `non_https_test_server_settings` autouse fixture in `tests/conftest.py` so in-process HTTP `Client()` and `live_server` tests never break if HTTPS env vars are exported in a runner environment.
3. Updated `.github/workflows/ci.yml` to run `playwright install --with-deps chromium`.

**Verification:**
Reproduced CI mode locally (`DJANGO_DEBUG=False`, `RENDER_EXTERNAL_HOSTNAME=trustvault-ci.onrender.com`, `collectstatic`, `manage.py check --deploy --fail-level ERROR`, followed by `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python -m pytest -p django -v`): `check --deploy` exited `0`, and all **36/36** tests passed (`140.37s`).

### External Tooling Note
- `gh` CLI is not installed in the local workspace and GitHub Actions logs for the private repository could not be fetched directly via CLI; failure was diagnosed by inspecting `.github/workflows/ci.yml` and reproducing the exact CI environment variables against local PostgreSQL 17.
