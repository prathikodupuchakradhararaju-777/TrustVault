# TrustVault — Secure Document Sharing & Access Management System

**Confidential by default. Controlled by you.**

TrustVault is a full-stack, security-first document sharing platform built with **Django**, **PostgreSQL**, and **HTML5/CSS3/JavaScript**. Every authorization decision, file validation, safe preview rendering, access revocation, and tamper-evident audit record is enforced strictly on the server and backed by real persistent PostgreSQL transactions.

---

## Core Features
- **Server-Side Authentication:** Registration, login, POST-only logout, password change, Argon2id hashing, DB-backed login rate limiting (`429`), session fixation rotation, and immediate invalidation of prior sessions on password change.
- **Private Encrypted-Transit PostgreSQL Storage:** Supports `PDF`, `TXT`, `PNG`, `JPG`, and `JPEG` (up to `20 MB`), validated with magic bytes, MIME checks, `pypdf` / `Pillow` parser checks, decompression-bomb limits, path-traversal rejection, and SHA-256 integrity checksums.
- **Permission Levels (`VIEW` vs `DOWNLOAD`):**
  - `VIEW` recipients receive server-generated raster PNG previews (or escaped JSON text rendered via `textContent`), never raw PDF or original image bytes.
  - `DOWNLOAD` recipients can preview and download the original file with SHA-256 verification.
- **Immediate Revocation (G2):** Owner revocations execute under PostgreSQL row-level locking (`Document.objects.select_for_update()`), immediately rejecting all subsequent preview, metadata, and download requests and emitting `Cache-Control: no-store, private`.
- **Owner-Only Management (G4):** Only document owners can share, change permissions, revoke, delete, or view document-level audit records. Audit administrators can inspect system security events and verify audit integrity without bypassing document-content authorization.
- **Tamper-Evident Audit Trail (G5):** Append-only `AuditLog` chained with HMAC-SHA-256 using an external secret (`TRUSTVAULT_AUDIT_HMAC_SECRET`), protected by PostgreSQL triggers (`BEFORE UPDATE/DELETE/TRUNCATE`), restricted runtime role (`trustvault_app`), atomic commits, and an external HMAC-signed checkpoint (`AUDIT_CHECKPOINT_FILE`).

---

## Technology Stack
- **Backend:** Python 3.12, Django 5.1.15, Gunicorn / Waitress, WhiteNoise
- **Database:** PostgreSQL 17 (`psycopg` 3.3.10) with `trustvault_migrator` + `trustvault_app` role separation
- **Password Hashing:** `argon2-cffi` (`Argon2PasswordHasher`)
- **Document Processing:** `pypdf` 5.9.0, `Pillow` 12.3.0
- **Frontend:** Same-origin HTML5, CSS3, Vanilla JavaScript (strict CSP, zero `unsafe-inline`)
- **Testing:** `pytest` 9.2.0, `pytest-django` 4.14.0, `playwright` 1.65.3

---

## Application Screenshots (Captured from Live Running App)

### Landing Page
![TrustVault Landing Page](docs/screenshots/landing.png)

### Overview Dashboard
![TrustVault Dashboard](docs/screenshots/dashboard.png)

### Document Details & Sharing Controls
![Document Details](docs/screenshots/document_details.png)
![Manage Document Sharing](docs/screenshots/sharing.png)

### View-Only Safe Preview & Admin Audit Integrity Verification
![View-Only Safe Preview](docs/screenshots/viewer_view_only.png)
![Admin Audit Console](docs/screenshots/admin_audit.png)
![Cryptographic Integrity Verification](docs/screenshots/audit_verify.png)

---

## Quick Start (Automated Local Startup — Zero Manual DB Setup)

### Option A: Windows One-Command Startup (PostgreSQL 17 Local Cluster)
```powershell
powershell -ExecutionPolicy Bypass -File scripts\start_local.ps1
```
Open `http://127.0.0.1:8000/`.
To stop the local PostgreSQL server:
```powershell
powershell -ExecutionPolicy Bypass -File scripts\stop_local.ps1
```

### Option B: Render Free Blueprint & Docker Compose
- **Render Blueprint (Free Tier):** Connect this private repository in Render (**New + → Blueprint**). Root [render.yaml](render.yaml) provisions a Free Docker Web Service (`trustvault-web`), Free PostgreSQL 17 (`trustvault-db` with `ipAllowList: []`), auto-generated secrets, `RENDER_EXTERNAL_HOSTNAME` host/CSRF binding, and automated role separation (`trustvault_migrator` vs least-privilege `trustvault_app`). See [DEPLOYMENT.md](DEPLOYMENT.md) for 30-day free DB backup/migration notes.
- **Docker Compose (Cross-Platform):**
  ```bash
  docker compose up --build -d
  ```
  Open `http://localhost:8000/`.

---

## Mandatory Security Guarantees
- **G1 — No Unauthorized Access:** Centralized object-level authorization (`apps/permissions/services.py`) with uniform `404` concealment for unauthorized/unknown UUIDs.
- **G2 — Immediate Revocation:** Row-level `SELECT FOR UPDATE` locking + no authz caching + `no-store, private` headers.
- **G3 — Permission-Level Enforcement:** Strict `VIEW` vs `DOWNLOAD` separation with server-rendered previews.
- **G4 — Owner-Only Management:** Owners control sharing/deletion; admins cannot read unshared confidential documents.
- **G5 — Tamper-Evident Audit Trail:** HMAC-SHA-256 hash chain + PostgreSQL triggers + least-privilege `trustvault_app` DB role + external checkpoint verification.

See [THREATS.md](THREATS.md) and [SECURITY.md](SECURITY.md) for complete threat modeling, traceability, and audit semantics.

---

## Running the Automated Test Suite
```powershell
powershell -ExecutionPolicy Bypass -File scripts\run_tests.ps1
```
All **36** automated tests (Authentication, File Security, G1–G4, G5 PostgreSQL role/trigger/tamper/checkpoint verification, multi-threaded concurrency, Render deployment & managed PostgreSQL bootstrap, and Playwright multi-browser E2E) run against real PostgreSQL 17. See [TEST_REPORT.md](TEST_REPORT.md).

---

## Deployment & Known Limitations
- See [DEPLOYMENT.md](DEPLOYMENT.md) and [deploy/backup_restore.md](deploy/backup_restore.md) for production Docker/Render setup and backup procedures.
- **Known Limitations:** View-only controls cannot stop OS screenshots or manual transcription of displayed text/images; revocation cannot erase files already downloaded prior to revocation or responses already flushed to the network before revocation commits; an infrastructure root admin controlling DB, secrets, and backups simultaneously sits outside the DB-level threat boundary unless external WORM checkpoint shipping (`TRUSTVAULT_AUDIT_CHECKPOINT_URL`) is enabled.

---

## Project Directory Structure
```text
TrustVault/
├── config/                  # Django settings, URLs, WSGI/ASGI
├── apps/
│   ├── accounts/            # Custom User, Argon2, login rate limiting, session middleware
│   ├── audit/               # AuditLog, AuditChainState, HMAC chain, DB triggers & verifier
│   ├── common/              # Security headers, request ID, health check, error views
│   ├── dashboard/           # Dashboard, document viewer, sharing UI, admin audit pages
│   ├── documents/           # PostgreSQL bytea storage, upload validation, PNG/TXT preview
│   └── permissions/         # Centralized authz engine, DocumentPermission, sharing/revocation
├── templates/               # Public, authenticated dashboard, and admin audit HTML templates
├── static/                  # CSP-safe CSS, JS, and SVG logo
├── tests/                   # Authentication, documents, authorization, audit, concurrency, E2E
├── scripts/                 # Automated PostgreSQL init, role setup, startup, test runners
├── deploy/                  # Gunicorn config, Render blueprint, Procfile, backup guide
├── docs/screenshots/        # Real browser-captured screenshots
├── .github/workflows/ci.yml # GitHub Actions CI with PostgreSQL 17
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
└── README.md / THREATS.md / PROMPTS.md / SECURITY.md / ARCHITECTURE.md / API.md / TEST_REPORT.md / DEPLOYMENT.md / DEMO.md / VIVA_GUIDE.md
```
