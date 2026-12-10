# TrustVault — Security Architecture & Audit Semantics (`SECURITY.md`)

## 1. Security Design Principles
TrustVault enforces **server-side, deny-by-default security** across every layer:
- **Zero client trust:** UI hiding is strictly cosmetic; every API and HTML route independently authenticates the session and authorizes the action against PostgreSQL.
- **Same-origin isolation:** HTML5/CSS3/JS frontend and Django backend share one origin with no wildcard CORS.
- **No public storage:** Confidential files are stored as PostgreSQL `bytea` (`documents_document.file_content`), never exposed under `/media/`, `/uploads/`, or static directories.

## 2. Authentication & Session Controls
- **Hashing:** `Argon2PasswordHasher` exclusively (`PASSWORD_HASHERS` in `config/settings.py`).
- **Password policy:** Minimum 10 characters, similarity/common/numeric validators + `PasswordComplexityValidator` (uppercase, lowercase, digit, special character) + confirmation match.
- **Session cookies:** `HttpOnly=True`, `SameSite=Lax`, `Secure=True` when `TRUSTVAULT_SECURE_COOKIES=True`, server-side DB sessions (`SESSION_COOKIE_AGE=3600`).
- **Session fixation & invalidation:** `request.session.cycle_key()` executes on login. Password changes increment `User.session_version`, causing `SessionValidityMiddleware` to immediately reject all prior sessions (`401` for APIs, redirect to login for HTML).
- **Brute-force protection:** `LoginRateLimit` tracks failed attempts per `(IP, email)` and per `IP` in PostgreSQL using `SELECT ... FOR UPDATE`, returning `429 Too Many Requests` after `LOGIN_RATE_LIMIT_MAX_ATTEMPTS` (default 5 in 15 minutes).
- **CSRF:** Enabled globally with `CSRF_COOKIE_HTTPONLY = True` and `<meta name="csrf-token">` + `X-CSRFToken` header. Logout requires `POST`.

## 3. Document Validation & Preview Security
- Supported types: `PDF`, `TXT`, `PNG`, `JPG`, `JPEG` (default max 20 MB, configurable via `TRUSTVAULT_MAX_UPLOAD_BYTES`).
- Dangerous formats (`.html`, `.htm`, `.svg`, `.js`, `.exe`, `.sh`, etc.) and path traversal filenames (`..`, `/`, `\`, leading `.`) are rejected (`400`).
- Every upload undergoes magic-byte checks, MIME consistency checks, Pillow `MAX_IMAGE_PIXELS=25_000_000` decompression-bomb checks, or `pypdf` strict PDF parsing.
- **View-only preview rendering (`apps/documents/preview.py`):**
  - PDFs and images are rendered server-side into fresh PNG images (`image/png`), stripping original PDF structures and EXIF metadata.
  - Plain text is paginated and returned as JSON rendered via `element.textContent` (never `innerHTML`).
  - Rendering runs inside a bounded timeout (`PREVIEW_RENDER_TIMEOUT_SECONDS = 15`).

## 4. Exact Audit Event Semantics (G5)
All security-relevant operations are recorded in `audit_auditlog` with HMAC-SHA-256 chaining (`AUDIT_HMAC_SECRET` stored outside PostgreSQL).

| Situation | Audit Behavior |
|---|---|
| **Logical Preview Open** (`GET /documents/<id>/viewer/` or `GET /api/documents/<id>/preview/`) | Records **exactly 1** `VIEW` (`SUCCESS`) event when authorized. |
| **Per-Page Raster Fetch** (`GET /api/documents/<id>/preview/<page>/`) | Independently re-verifies DB authorization on every page request. Logs `VIEW` (`DENIED`) if unauthorized/revoked; does **not** multiply `VIEW` (`SUCCESS`) counts when paging through a multi-page document. |
| **Duplicate / Repeated Requests** | Each independent HTTP request to `LOGIN`, `DOWNLOAD`, `VIEW` (manifest/viewer), `UPLOAD`, `SHARE`, `PERMISSION_CHANGE`, `AUDIT_VIEW`, `PASSWORD_CHANGE` records one corresponding audit event. Repeated internal helper calls never double-log. |
| **Repeated Revoke** | Revoking an already-revoked permission returns `409 Conflict` and does **not** create a duplicate `REVOKE` (`SUCCESS`) entry. |
| **Rejected / Failed Requests** | `401`/`403`/`404` authorization rejections record `DENIED` outside any rolled-back mutation; validation/login failures record `FAILURE`. Rejected events never appear as `SUCCESS`. |
| **Atomic Failure / Audit Failure** | Successful mutations (`UPLOAD`, `SHARE`, `PERMISSION_CHANGE`, `REVOKE`, `DELETE`, `PASSWORD_CHANGE`) commit in the same `transaction.atomic()` block as their `SUCCESS` audit entry. If audit insertion fails, the entire business operation rolls back. |

## 5. HTTP Security Headers
Set by `apps/common/middleware.py`:
- `Content-Security-Policy`: `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; font-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'`
- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `Referrer-Policy: strict-origin-when-cross-origin`
- `Permissions-Policy: camera=(), microphone=(), geolocation=()`
- `Cache-Control: no-store, no-cache, must-revalidate, private, max-age=0` on all authenticated/protected/API responses.
- `Strict-Transport-Security: max-age=31536000; includeSubDomains` and `SECURE_SSL_REDIRECT = True` (with `SECURE_REDIRECT_EXEMPT = [r"^health/$"]`) when `TRUSTVAULT_SECURE_COOKIES=True`.
- `ALLOWED_HOSTS` and `CSRF_TRUSTED_ORIGINS` automatically incorporate `RENDER_EXTERNAL_HOSTNAME` (wildcard `*` explicitly rejected in production).
- Production runtime DB connection (`DATABASE_URL`) is verified on container boot to run as `trustvault_app` (`NOINHERIT`, non-superuser, append-only on audit tables), strictly separated from `PROVISIONING_DATABASE_URL` and `MIGRATION_DATABASE_URL`.
