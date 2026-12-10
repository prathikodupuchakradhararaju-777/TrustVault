# TrustVault — Threat Model & Security Traceability (`THREATS.md`)

> Every mitigation documented below corresponds directly to implemented code and executed automated tests in this repository. Known limitations and trust boundaries are stated explicitly without overclaiming.

---

## 1. Guarantee-to-Test Traceability Matrix

| Guarantee | Core Requirement | Primary Source Locations | Automated Verification Tests | Verified Result |
|---|---|---|---|---|
| **G1 — No Unauthorized Access** | Deny-by-default object-level authorization; UUIDs never act as capability tokens; no IDOR/BOLA; search & audit scoping | [apps/permissions/services.py](apps/permissions/services.py), [apps/documents/views.py](apps/documents/views.py), [apps/audit/views.py](apps/audit/views.py) | `test_g1_no_unauthorized_access_and_idor_prevention` | **PASSED** |
| **G2 — Immediate Access Revocation** | DB-backed check on every request; `Document.objects.select_for_update()` locking; no authz cache; `Cache-Control: no-store, private` | [apps/permissions/services.py](apps/permissions/services.py), [apps/common/middleware.py](apps/common/middleware.py) | `test_g2_immediate_revocation_and_cache_headers`, `test_g2_downgrade_download_to_view_takes_effect_immediately`, `test_concurrent_access_and_revocation_serialization` | **PASSED** |
| **G3 — Permission-Level Enforcement** | Strict `VIEW` vs `DOWNLOAD` separation; server-rendered PNG/JSON previews for `VIEW`; no raw PDF/image bytes to view-only users | [apps/permissions/services.py](apps/permissions/services.py), [apps/documents/preview.py](apps/documents/preview.py) | `test_g3_permission_levels_and_safe_preview_bytes` | **PASSED** |
| **G4 — Owner-Only Management** | Only owner can share, update permissions, revoke, delete, or view doc audit; admins cannot bypass content authz | [apps/permissions/services.py](apps/permissions/services.py), [apps/common/decorators.py](apps/common/decorators.py), [apps/accounts/models.py](apps/accounts/models.py) | `test_g4_ownership_and_admin_content_isolation`, `test_admin_privilege_manipulation_rejected` | **PASSED** |
| **G5 — Tamper-Evident Audit Trail** | Append-only HMAC-SHA-256 hash chain; external secret; DB triggers + restricted `trustvault_app` role; atomic commits; external & DB checkpoints | [apps/audit/services.py](apps/audit/services.py), [apps/audit/migrations/0002_audit_immutability.py](apps/audit/migrations/0002_audit_immutability.py), [scripts/init_db_roles.py](scripts/init_db_roles.py), [scripts/bootstrap_prod_db.py](scripts/bootstrap_prod_db.py) | `test_g5_exact_audit_counts_no_double_logging_and_survival`, `test_g5_audit_write_failure_prevents_protected_operations`, `test_g5_api_audit_mutation_and_deletion_rejected`, `test_g5_postgresql_runtime_role_and_trigger_protections`, `test_g5_tamper_detection_edit_remove_reorder_and_tail_deletion`, `test_g5_unexpected_tail_deletion_caught_by_protected_checkpoint`, `test_concurrent_audit_logging_preserves_hash_chain`, `test_managed_postgres_non_superuser_bootstrap_idempotency_and_failure` | **PASSED** |

### T11. Cloud Deployment Misconfiguration, Privileged DB Runtime & Hostname/CSRF Bypass
- **Attack scenario:** Deploying web runtime directly with Render's privileged `connectionString`, allowing wildcard `ALLOWED_HOSTS=*`, omitting `CSRF_TRUSTED_ORIGINS`, exposing PostgreSQL to public internet, or leaking provisioning passwords in startup logs/env.
- **Attacker capability:** Application-layer SSRF/SQLi or external network probing against managed PostgreSQL.
- **Potential impact:** Runtime app modifying/truncating audit tables, Host-header/CSRF bypass, or external brute-force on PostgreSQL.
- **Vulnerable approach:** Mapping `fromDatabase.connectionString` directly to `DATABASE_URL`, setting `ALLOWED_HOSTS=['*']`, or omitting `ipAllowList: []`.
- **Implemented mitigation:** `render.yaml` sets `ipAllowList: []`, `DJANGO_DEBUG=False`, `TRUSTVAULT_SECURE_COOKIES=True`, `TRUSTVAULT_TRUSTED_PROXY_HEADERS=True`, `TRUSTVAULT_FORCE_HTTPS=True`, and passes `PROVISIONING_DATABASE_URL` only to `scripts/bootstrap_prod_db.py`. Bootstrap separates `trustvault_migrator` and `trustvault_app` (`NOINHERIT`, non-superuser), verifies runtime audit immutability live, writes restricted `DATABASE_URL` for Gunicorn, and unsets privileged vars in `scripts/docker_entrypoint.sh`. `config/settings.py` auto-binds `RENDER_EXTERNAL_HOSTNAME` without wildcards and rejects `DATABASE_URL == PROVISIONING_DATABASE_URL`.
- **Source location:** `render.yaml`, `deploy/render.yaml`, `scripts/bootstrap_prod_db.py`, `scripts/docker_entrypoint.sh`, `config/settings.py`.
- **Automated test:** `test_render_blueprint_consistency_and_free_plan`, `test_dockerfile_entrypoint_lf_and_gunicorn_dynamic_port`, `test_render_hostname_csrf_base64_secrets_and_deploy_check`, `test_production_settings_reject_wildcard_and_unseparated_credentials`, `test_managed_postgres_non_superuser_bootstrap_idempotency_and_failure` (plus CI `manage.py check --deploy --fail-level ERROR` verification) -> **Actual: PASSED**.
- **Remaining limitations:** Unsetting env vars before `exec gunicorn` does not isolate against host/platform root compromise; Render Free PostgreSQL expires after 30 days and requires backup/migration before expiration; Render Free web filesystem is ephemeral unless `TRUSTVAULT_AUDIT_CHECKPOINT_URL` ships checkpoints externally.

---

## 2. Detailed Threat Analysis (Section 13 Coverage)

### T1. Insecure Direct Object References (IDOR) & Broken Object-Level Authorization (BOLA)
- **Attack scenario:** Authenticated User D enumerates or substitutes another user's document UUID into `/api/documents/<uuid>/`, `/preview/`, `/preview/1/`, `/download/`, `/sharing/`, or `/audit/`.
- **Attacker capability:** Authenticated account with valid session cookie and knowledge/guess of a document UUID.
- **Potential impact:** Confidentiality breach of arbitrary private documents and metadata.
- **Vulnerable approach:** Filtering only by `Document.objects.get(id=doc_id)` or treating UUID unguessability as authorization.
- **Implemented mitigation:** All document handlers call `_evaluate_access_locked` in `apps/permissions/services.py`, verifying `doc.owner_id == user.id` or active `DocumentPermission(document=doc, recipient=user, is_revoked=False)`. Unknown UUIDs and unauthorized users both receive uniform `404` responses without metadata leakage.
- **Source location:** `apps/permissions/services.py` (`authorize_document_action`, `_evaluate_access_locked`).
- **Automated test:** `test_g1_no_unauthorized_access_and_idor_prevention` -> Expected: all unauthorized requests return `401`/`404` -> **Actual: PASSED**.
- **Remaining limitations:** None for server API routes; relies on session secrecy on the client device.

### T2. Broken Access Control & Horizontal / Vertical Privilege Escalation
- **Attack scenario:** Standard user registers with `{"role": "ADMIN"}`, modifies client HTML/JS to reveal download/admin controls, or accesses `/admin-audit/`.
- **Attacker capability:** Intercepting HTTP proxy (e.g., Burp Suite) or browser DevTools.
- **Potential impact:** Unauthorized admin audit viewing or unauthorized document downloads/management.
- **Vulnerable approach:** Passing request dicts into `User.objects.create(**data)` or hiding buttons only in UI templates.
- **Implemented mitigation:** `register_view` (`apps/accounts/views.py`) explicitly rejects requests containing `role`, `is_admin`, `is_superuser`, or `is_staff`, and `UserManager.create_user` strips role fields and hardcodes `Role.USER`. Admin endpoints enforce `@admin_audit_required` (`apps/common/decorators.py`). Even `ADMIN` users are denied document content access (`_evaluate_access_locked`).
- **Source location:** `apps/accounts/views.py`, `apps/accounts/models.py`, `apps/common/decorators.py`.
- **Automated test:** `test_admin_privilege_manipulation_rejected`, `test_g4_ownership_and_admin_content_isolation` -> **Actual: PASSED**.
- **Remaining limitations:** Initial admin accounts must be provisioned out-of-band via `User.objects.create_admin_user`.

### T3. Replay of Previously Working URLs & Race Conditions During Revocation
- **Attack scenario:** Recipient keeps open preview/download URLs or fires concurrent download requests while the owner clicks Revoke.
- **Attacker capability:** Valid session before revocation, multiple parallel HTTP connections.
- **Potential impact:** Obtaining confidential files after access was revoked (TOCTOU race condition) or from browser/proxy caches.
- **Vulnerable approach:** Checking permissions without row locks, caching permissions in session/Redis, or issuing pre-signed storage URLs.
- **Implemented mitigation:** Every access and revocation acquires `Document.objects.select_for_update()` inside `transaction.atomic()` (`apps/permissions/services.py`). No signed URLs or authorization caches exist. `SecurityHeadersMiddleware` and document endpoints emit `Cache-Control: no-store, no-cache, must-revalidate, private, max-age=0`.
- **Source location:** `apps/permissions/services.py`, `apps/common/middleware.py`.
- **Automated test:** `test_g2_immediate_revocation_and_cache_headers`, `test_concurrent_access_and_revocation_serialization` -> **Actual: PASSED**.
- **Remaining limitations:** Bytes already transmitted over the network before the revocation transaction commits cannot be recalled remotely.

### T4. View-Only Bypass & Unsafe Content Rendering (Stored XSS / Original Bytes Exposure)
- **Attack scenario:** View-only user attempts to fetch original PDF via `/download/`, `/preview/`, or uploads malicious HTML/SVG/XSS text expecting script execution.
- **Attacker capability:** Authenticated upload or `VIEW` permission.
- **Potential impact:** Unauthorized download of original files or Cross-Site Scripting in the viewer.
- **Vulnerable approach:** Serving raw PDF bytes to a JS PDF viewer while hiding the download button, or rendering `.txt` via `innerHTML`.
- **Implemented mitigation:** View-only users receive `403` on `/download/`. Preview pages are server-rasterized PNG images (or JSON text chunks rendered strictly via `element.textContent` in `static/js/trustvault.js`). Dangerous extensions (`.html`, `.svg`, `.js`, `.exe`) are rejected on upload (`apps/documents/validation.py`).
- **Source location:** `apps/documents/preview.py`, `apps/documents/validation.py`, `static/js/trustvault.js`.
- **Automated test:** `test_g3_permission_levels_and_safe_preview_bytes`, `test_reject_unsupported_and_malicious_extensions` -> **Actual: PASSED**.
- **Remaining limitations:** View-only controls cannot stop OS-level screenshots or manual transcription of content displayed on screen.

### T5. SQL Injection, Mass Assignment & Parameter Tampering
- **Attack scenario:** Injecting SQL payloads in search/login fields or injecting `owner_id` / `permission_level="OWNER"` in JSON/multipart requests.
- **Attacker capability:** Crafted HTTP parameters.
- **Potential impact:** Database compromise or ownership hijacking.
- **Vulnerable approach:** String-formatted SQL queries or unpacking `request.POST` into ORM `.create()`.
- **Implemented mitigation:** All queries use Django ORM parameterized queries; raw SQL in `init_db_roles.py` uses `psycopg.sql.Identifier` / `Literal`. `upload_document_api` binds `owner=request.user`; `share_document` validates `permission_level in ("VIEW", "DOWNLOAD")`.
- **Source location:** `apps/documents/views.py`, `apps/permissions/services.py`, `scripts/init_db_roles.py`.
- **Automated test:** `test_g4_ownership_and_admin_content_isolation`, `test_g1_no_unauthorized_access_and_idor_prevention` -> **Actual: PASSED**.
- **Remaining limitations:** Standard ORM assumptions hold while PostgreSQL drivers remain patched.

### T6. Cross-Site Scripting (XSS), CSRF & Clickjacking
- **Attack scenario:** Malicious filename/title/text triggers script execution, third-party site submits forged state-changing POST, or attacker embeds TrustVault in an iframe.
- **Attacker capability:** Victim visits attacker webpage while authenticated.
- **Potential impact:** Unauthorized document sharing, password change, or UI redressing.
- **Vulnerable approach:** Using `|safe` in templates, inline `<script>` tags, GET logout, or missing `X-Frame-Options`.
- **Implemented mitigation:** Strict CSP (`script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `CSRF_COOKIE_HTTPONLY = True` with `<meta name="csrf-token">` + `X-CSRFToken`, `SameSite=Lax`, POST-only logout, Django auto-escaping + `json_script`.
- **Source location:** `apps/common/middleware.py`, `config/settings.py`, `templates/base.html`, `static/js/trustvault.js`.
- **Automated test:** `test_csrf_enforcement_rejects_missing_token`, `test_full_browser_security_journey` -> **Actual: PASSED**.
- **Remaining limitations:** Relies on modern browser enforcement of CSP and `SameSite`.

### T7. Session Fixation, Session Hijacking & Brute-Force Login
- **Attack scenario:** Attacker plants a known session ID prior to login, reuses a stale session after password change, or brute-forces passwords.
- **Attacker capability:** Network access to `/auth/login/` or pre-password-change stolen cookie.
- **Potential impact:** Account takeover.
- **Vulnerable approach:** Not cycling session keys at login, leaving old sessions valid after password change, or in-memory rate limits.
- **Implemented mitigation:** `login_view` calls `request.session.cycle_key()`. `change_password_view` increments `user.session_version`, enforced by `SessionValidityMiddleware` on every request. `LoginRateLimit` enforces PostgreSQL-backed sliding-window lockouts (`429`). Passwords use `Argon2PasswordHasher`.
- **Source location:** `apps/accounts/views.py`, `apps/accounts/middleware.py`, `apps/accounts/rate_limit.py`.
- **Automated test:** `test_session_fixation_protection_and_logout_invalidation`, `test_password_change_invalidates_other_sessions`, `test_login_rate_limiting` -> **Actual: PASSED**.
- **Remaining limitations:** Determined attackers rotating many IPs could slow brute-force against individual accounts up to the IP+email bucket limit; generic login errors avoid enumeration.

### T8. Malicious File Uploads, Path Traversal, Decompression Bombs & Direct Storage Access
- **Attack scenario:** Uploading `.svg`/`.html`/`.exe`, `../../etc/passwd.txt`, empty/oversized files, renamed HTML as `.pdf`, decompression-bomb PNGs, or guessing `/media/` paths.
- **Attacker capability:** Authenticated upload capability or unauthenticated HTTP GET.
- **Potential impact:** Server resource exhaustion, stored XSS, path traversal, or direct file leaks.
- **Vulnerable approach:** Saving uploads into `MEDIA_ROOT` on disk with `request.FILES['file'].name`.
- **Implemented mitigation:** `validate_uploaded_file` enforces 20 MB cap (`413`), non-empty check, path-traversal rejection, strict extension + MIME + magic-byte + full parser verification (`pypdf` / `Pillow` with `MAX_IMAGE_PIXELS = 25_000_000`), and SHA-256 hashing. Bytes live exclusively in PostgreSQL `documents_document.file_content` with no `/media/` or `/uploads/` route. Preview rendering executes inside a bounded `PREVIEW_RENDER_TIMEOUT_SECONDS` executor.
- **Source location:** `apps/documents/validation.py`, `apps/documents/preview.py`, `apps/documents/models.py`.
- **Automated test:** `test_valid_uploads_and_checksum_verification`, `test_reject_unsupported_and_malicious_extensions`, `test_reject_oversized_and_empty_files`, `test_reject_mime_mismatch_renamed_malicious_and_malformed_files`, `test_reject_path_traversal_filenames`, `test_file_integrity_tamper_detection_and_access_after_deletion` -> **Actual: PASSED**.
- **Remaining limitations:** Pure-Python `pypdf` rendering extracts text and embedded raster images rather than executing arbitrary PostScript/vector shaders.

### T9. Audit Log Tampering, Deletion, Tail Truncation & Race Corruption
- **Attack scenario:** Compromised app process or attacker issues `PUT`/`DELETE` on audit APIs, executes SQL `UPDATE`/`DELETE`/`TRUNCATE` as `trustvault_app`, races concurrent log writes, or truncates tail rows in PostgreSQL.
- **Attacker capability:** API access, compromised runtime DB credentials (`trustvault_app`), or concurrent requests.
- **Potential impact:** Erasing forensic evidence of unauthorized access.
- **Vulnerable approach:** Mutable audit table under a single superuser DB role without HMAC chaining or external checkpoints.
- **Implemented mitigation:** Audit APIs reject non-GET methods (`405`). Runtime DB role `trustvault_app` has only `SELECT, INSERT` on `audit_auditlog` and `audit_auditcheckpoint`. PostgreSQL `BEFORE UPDATE/DELETE/TRUNCATE` triggers block mutation even by `trustvault_migrator`. `AuditChainState` row lock (`SELECT ... FOR UPDATE`) serializes HMAC-SHA-256 chaining (`AUDIT_HMAC_SECRET` stored outside DB). Committed transactions advance an external HMAC-signed checkpoint (`AUDIT_CHECKPOINT_FILE`) via `transaction.on_commit`.
- **Source location:** `apps/audit/services.py`, `apps/audit/migrations/0002_audit_immutability.py`, `scripts/init_db_roles.py`.
- **Automated test:** `test_g5_api_audit_mutation_and_deletion_rejected`, `test_g5_postgresql_runtime_role_and_trigger_protections`, `test_g5_tamper_detection_edit_remove_reorder_and_tail_deletion`, `test_g5_unexpected_tail_deletion_caught_by_protected_checkpoint`, `test_concurrent_audit_logging_preserves_hash_chain` -> **Actual: PASSED**.
- **Remaining limitations:** See Threat Boundaries below regarding privileged infrastructure administrators.

### T10. Information Disclosure & Environment Exposure
- **Attack scenario:** Probing `/health/`, triggering 500 errors, or reading `.env` / secret files.
- **Attacker capability:** Unauthenticated HTTP access.
- **Potential impact:** Exposure of DB credentials, `DJANGO_SECRET_KEY`, or `AUDIT_HMAC_SECRET`.
- **Vulnerable approach:** `DEBUG = True` in production or verbose health checks.
- **Implemented mitigation:** Production defaults `DEBUG=False`, custom `403`/`404`/`500` handlers hide stack traces, `/health/` returns only `{"status": "ok", "database": "connected"}`, `.gitignore` excludes `.env` and `.secrets/`, proxy headers are disabled unless `TRUSTVAULT_TRUSTED_PROXY_HEADERS=True`.
- **Source location:** `config/settings.py`, `apps/common/views.py`, `.gitignore`.
- **Automated test:** Verified via `manage.py check`, `health_check`, and error handlers -> **Actual: PASSED**.
- **Remaining limitations:** Local development sets `DJANGO_DEBUG=True` in auto-generated `.env`; production deployments must keep `DJANGO_DEBUG=False`.

---

## 3. Documented Threat Boundaries & Unavoidable Limitations

1. **Screenshots and Copying Displayed Information:** View-only mode prevents downloading original file bytes through TrustVault, but once rendered pixels or text are displayed in a user's browser, TrustVault cannot prevent OS screenshots, camera capture, or manual transcription.
2. **Previously Downloaded Files:** Revoking a user with prior `DOWNLOAD` permission cannot delete or invalidate local copies the user already downloaded before revocation.
3. **In-Flight Responses During Revocation:** Transactional locking (`SELECT ... FOR UPDATE`) prevents any access decision *after* revocation commits from succeeding, but an HTTP response already authorized and serialized onto the network socket *before* revocation committed cannot be recalled mid-flight.
4. **Compromised User Devices:** If an authorized user's endpoint OS, browser, or session cookie is compromised by malware, the attacker inherits that user's active permissions until logout, password change, or revocation.
5. **Privileged Infrastructure Administrators:** A root/infrastructure administrator who simultaneously controls PostgreSQL superuser credentials, the host filesystem/environment holding `TRUSTVAULT_AUDIT_HMAC_SECRET`, external checkpoint storage, and backups could disable triggers, rewrite both database rows and external checkpoints, and recompute HMACs. Mitigating this requires shipping checkpoints to an independently administered append-only remote WORM/syslog sink (`TRUSTVAULT_AUDIT_CHECKPOINT_URL`).
6. **HMAC Secret Protection:** The tamper-evidence guarantee of HMAC-SHA-256 depends on keeping `TRUSTVAULT_AUDIT_HMAC_SECRET` confidential and external to PostgreSQL; anyone holding the HMAC secret can forge valid chain hashes.
7. **Database Backup and Recovery:** Restoring PostgreSQL from an older backup after newer audit events have been committed will create a mismatch against the external checkpoint (`checkpoint_sequence > db_head_sequence`), which is flagged as an unexpected tail truncation until reconciled with the backup restore point by an authorized operations procedure.
