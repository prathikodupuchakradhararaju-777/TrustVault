# TrustVault — Technical Interview & Viva Guide (`VIVA_GUIDE.md`)

This guide explains how TrustVault works in clear, plain English so you can present, defend, and modify any part of the system in a live technical evaluation.

---

## 1. Complete Application Architecture (How Everything Connects)
TrustVault is a **single-origin Django 5.1 web application** backed by **PostgreSQL 17**.
- The HTML5/CSS3/Vanilla JS frontend is rendered by Django templates and communicates with the backend over same-origin HTTP endpoints (`/auth/`, `/api/`, `/dashboard/`, `/documents/`, `/admin-audit/`).
- There is **no separate frontend server**, **no localStorage fake state**, **no SQLite fallback**, and **no public `/media/` folder**.
- Confidential documents are stored directly inside PostgreSQL (`documents_document.file_content` binary column) so permissions and file bytes live in one transactional database.

## 2. Authentication & Session Flow
- **Registration (`apps/accounts/views.py` -> `register_view`):** Validates display name, unique email, password confirmation, and strong password rules (10+ chars, upper, lower, digit, symbol). Any client-supplied `role` or `is_admin` field is explicitly rejected, and `UserManager.create_user` forces `role = USER`.
- **Password Hashing:** Uses **Argon2** (`Argon2PasswordHasher` in `config/settings.py`), which is memory-hard and resists GPU brute-forcing. Plaintext passwords are never stored.
- **Login (`login_view`) & Session Fixation:** Checks the PostgreSQL-backed rate limiter (`apps/accounts/rate_limit.py`, `LoginRateLimit` model). On success, calls `request.session.cycle_key()` so any pre-login session ID is discarded and replaced, then binds `tv_session_version = user.session_version`.
- **Password Change Invalidation (`SessionValidityMiddleware`):** Changing a password increments `user.session_version` in PostgreSQL. On every request, `SessionValidityMiddleware` (`apps/accounts/middleware.py`) compares the cookie's `tv_session_version` against `user.session_version`; any older/stolen session is immediately logged out and rejected.
- **Cookies & CSRF:** Session and CSRF cookies are `HttpOnly` and `SameSite=Lax`. JavaScript reads the CSRF token from `<meta name="csrf-token">` and sends it in `X-CSRFToken`.

## 3. Database Relationships
- `accounts_user` → owns many `documents_document` (`owner_id`, `ON DELETE PROTECT`).
- `documents_document` → has many `permissions_documentpermission` (`document_id`) linking a document to a `recipient` (`accounts_user`), with a database `UniqueConstraint(document, recipient)` preventing duplicate shares.
- `audit_auditlog` → stores `document_id` as a plain `UUIDField` (no cascading foreign key) and `actor_id_snapshot` / `actor_identity` text so deleting a document never deletes its audit history.
- `audit_auditchainstate` → single row (`id=1`) holding `last_sequence` and `last_hash`.

## 4. Document Upload Flow
1. User submits a file (`PDF`, `TXT`, `PNG`, `JPG`, `JPEG`, max 20 MB) to `POST /api/documents/upload/`.
2. `validate_uploaded_file` (`apps/documents/validation.py`) rejects empty files (`400`), oversized files (`413`), path traversal filenames (`..`, `/`, `\`, leading `.`), dangerous extensions (`.html`, `.svg`, `.exe`), MIME mismatches, decompression bombs (`MAX_IMAGE_PIXELS = 25,000,000`), and malformed PDFs/images (`pypdf` / `Pillow`).
3. Computes SHA-256 checksum, stores bytes in PostgreSQL, and logs `UPLOAD (SUCCESS)` inside the same `transaction.atomic()` block.

## 5. Server-Side Authorization, IDOR Prevention & Permission Checking
- **UUIDs are NOT security:** Guessing or swapping a UUID in a URL never grants access.
- **Centralized Authorization (`apps/permissions/services.py`):** Every document endpoint calls `_evaluate_access_locked` (via `authorize_document_action`, `authorize_and_fetch_download`, or `authorize_and_render_preview_page`).
- **Deny-by-default:**
  - Unauthenticated API call → `401`.
  - Stranger or revoked user → `404` (conceals whether the UUID even exists).
  - `VIEW` user trying `/download/` or owner-only `/share/` / `DELETE` → `403`.
  - `ADMIN` user trying to read someone else's document → `404` (G4: admins cannot bypass content authorization).

## 6. Immediate Revocation & Database Locking
- Why locking matters: Without locking, a recipient's `DOWNLOAD` request and the owner's `REVOKE` request arriving at the same millisecond could race (TOCTOU).
- TrustVault executes both inside `transaction.atomic()` starting with `Document.objects.select_for_update()`. PostgreSQL forces them to run sequentially on that document row. Once `REVOKE` commits `is_revoked=True`, every subsequent metadata, preview, or download request is immediately rejected.
- All protected responses send `Cache-Control: no-store, no-cache, must-revalidate, private` so browsers/proxies do not serve stale cached pages.

## 7. View-Only Document Rendering (G3)
- TrustVault never enforces view-only access by merely hiding a button.
- `/api/documents/<uuid>/download/` strictly requires `OWNER` or `DOWNLOAD` permission.
- `/api/documents/<uuid>/preview/<page>/` uses `apps/documents/preview.py` to generate a **fresh PNG image** (`image/png`) for PDFs/images or safely escaped JSON text rendered with `textContent` for `.txt` files. Original PDF/EXIF/container bytes are never sent to a view-only user.
- **Honest limitation:** View-only controls cannot stop OS screenshots or someone photographing their screen.

## 8. Tamper-Evident Audit Hash Chaining & HMAC-SHA-256 (G5)
- Inside `record_audit_event` (`apps/audit/services.py`), TrustVault locks `AuditChainState (id=1)` with `SELECT ... FOR UPDATE`, increments `sequence_number`, builds a canonical sorted JSON payload containing the event fields + `previous_hash`, and computes:
  `current_hash = HMAC-SHA256(AUDIT_HMAC_SECRET, canonical_json)`.
- `AUDIT_HMAC_SECRET` lives **outside PostgreSQL** (env var / `.secrets/audit_hmac.key`), so someone with only DB read/write access cannot forge valid HMACs.
- **Two-Role DB Defense + Triggers:** The web app runs as `trustvault_app`, which has only `SELECT, INSERT` on `audit_auditlog` (no `UPDATE`, `DELETE`, `TRUNCATE`, `ALTER`). PostgreSQL `BEFORE UPDATE/DELETE/TRUNCATE` triggers (`apps/audit/migrations/0002_audit_immutability.py`) also block mutation.
- **External Checkpoint:** After commit (`transaction.on_commit`), TrustVault updates `.secrets/audit_checkpoint.json` with an HMAC-signed `(sequence_number, event_hash)`. If someone deletes the newest tail rows from PostgreSQL, `verify_audit_integrity()` catches that the DB head is behind the external checkpoint.

## 9. Important Source Files & Functions
- `render.yaml` & `deploy/render.yaml` — Free Render Blueprint (`ipAllowList: []`, `PROVISIONING_DATABASE_URL`, `generateValue` secrets).
- `scripts/bootstrap_prod_db.py` & `scripts/docker_entrypoint.sh` — Advisory-locked managed PostgreSQL role separation (`trustvault_migrator` vs `NOINHERIT` `trustvault_app`), live privilege verification, and credential stripping before `exec gunicorn`.
- `config/settings.py` — Argon2, DB role selection, `RENDER_EXTERNAL_HOSTNAME` auto-binding (`ALLOWED_HOSTS` + `CSRF_TRUSTED_ORIGINS`), HTTPS redirect exempting `/health/`, upload limits.
- `apps/common/middleware.py` — `RequestIdMiddleware`, `SecurityHeadersMiddleware`.
- `apps/accounts/views.py` & `middleware.py` & `rate_limit.py` — Auth, rate limit, session validity.
- `apps/documents/validation.py` & `preview.py` — Upload sanitization & safe PNG/TXT preview rendering.
- `apps/permissions/services.py` — `_evaluate_access_locked`, `authorize_and_fetch_download`, `share_document`, `revoke_permission`.
- `apps/audit/services.py` — `record_audit_event`, `verify_audit_integrity`.
- `apps/audit/migrations/0002_audit_immutability.py` — PostgreSQL triggers and `trustvault_app` least-privilege grants.

## 10. Common Interview Questions & Answers
1. **Why not store files on disk or S3 with signed URLs?**
   Signed URLs remain valid until expiry even after revocation (violating G2). Storing bytes in PostgreSQL `bytea` lets every read join/check `DocumentPermission` inside the same database transaction.
2. **How do you prevent an attacker from editing the last audit log row or deleting the last 5 rows?**
   Editing any field breaks `HMAC-SHA256` because the attacker lacks `AUDIT_HMAC_SECRET`, and breaks `previous_hash` links for all subsequent rows. Deleting the tail rows leaves PostgreSQL behind the external HMAC-signed checkpoint (`AUDIT_CHECKPOINT_FILE`), which `verify_audit_integrity()` immediately flags.
3. **Why did you separate `trustvault_migrator` and `trustvault_app`?**
   Principle of least privilege: if an attacker finds an application-layer vulnerability, the runtime DB connection `trustvault_app` still cannot `UPDATE`, `DELETE`, `TRUNCATE`, or `ALTER` audit tables.
4. **Can an Audit Administrator download confidential documents?**
   No (G4). `_evaluate_access_locked` never checks `user.is_admin`; an admin only sees documents they own or were explicitly shared with.

## 11. Examples of Small Live Coding Changes a Reviewer Might Request
- **Change max upload size from 20 MB to 10 MB:** Update `TRUSTVAULT_MAX_UPLOAD_BYTES` in `.env` (or default in `config/settings.py` line 183).
- **Add a new allowed file extension (e.g. `.csv`):** Add `"csv"` to `ALLOWED_EXTENSIONS` and `EXPECTED_MIME_BY_EXT` in `apps/documents/validation.py`, implement `_validate_csv_bytes`, and add a preview case in `apps/documents/preview.py`.
- **Tighten login rate limit from 5 to 3 attempts:** Change `LOGIN_RATE_LIMIT_MAX_ATTEMPTS` default in `config/settings.py` (or set `TRUSTVAULT_LOGIN_MAX_ATTEMPTS=3`).
- **Add a new audit action type:** Add enum member to `AuditAction` in `apps/audit/models.py`, create a migration (`python manage.py makemigrations`), and call `record_audit_event(...)` inside the target service transaction.
