# TrustVault — System Architecture (`ARCHITECTURE.md`)

## 1. High-Level Architecture

TrustVault is a modular, same-origin Django 5.1 + PostgreSQL 17 web application:

```text
Browser (HTML5 / CSS3 / Vanilla JS, CSP strict 'self')
   │  HTTPS / Same-Origin Session Cookies + CSRF Token
   ▼
WSGI Server (Gunicorn on Linux/Docker, Waitress on Windows)
   │
   ├── SecurityHeadersMiddleware + RequestIdMiddleware + SessionValidityMiddleware
   │
   ├── apps/accounts     (Custom User, Argon2id, DB LoginRateLimit, Auth API & Pages)
   ├── apps/documents    (Upload validation, PostgreSQL bytea storage, PNG/TXT safe preview)
   ├── apps/permissions  (Centralized DocumentAction authz, SELECT FOR UPDATE locking, Sharing)
   ├── apps/audit        (HMAC-SHA-256 hash chain, AuditChainState, Checkpoint & Verifier)
   └── apps/dashboard    (Overview metrics, Document tables, Viewer UI, Admin Audit Console)
   │
   ├──► PostgreSQL 17 (trustvault_app runtime role — least privilege)
   │      • accounts_user, accounts_loginratelimit, django_session
   │      • documents_document (UUID PK, bytea file_content, sha256)
   │      • permissions_documentpermission (UNIQUE(document, recipient))
   │      • audit_auditlog & audit_auditcheckpoint (INSERT+SELECT only + immutability triggers)
   │      • audit_auditchainstate (head lock row id=1)
   │
   └──► External Secrets & Protected Checkpoint (.secrets/ / env vars)
          • TRUSTVAULT_AUDIT_HMAC_SECRET (outside PostgreSQL)
          • TRUSTVAULT_AUDIT_CHECKPOINT_FILE (monotonic post-commit checkpoint)
```

## 2. Database Relationships

- `accounts_user` (1) ──▶ (N) `documents_document` (`owner_id`, `ON DELETE PROTECT`)
- `documents_document` (1) ──▶ (N) `permissions_documentpermission` (`document_id`)
- `accounts_user` (1) ──▶ (N) `permissions_documentpermission` (`recipient_id`, `granted_by_id`)
- Unique constraint `uq_document_recipient_permission` prevents duplicate permission rows per `(document_id, recipient_id)`.
- `audit_auditlog` stores `document_id` as an indexed `UUIDField` (no cascading foreign key) and `actor_id_snapshot` / `actor_identity` snapshots so deleting a document never cascades into deleting audit history.

## 3. Lock Ordering & Concurrency Safety
To prevent deadlocks and revocation-vs-access race conditions, all transactional operations acquire PostgreSQL row locks (`SELECT ... FOR UPDATE`) in a strict total order:
1. `documents_document` (`id = document_id`)
2. `permissions_documentpermission` (`document_id, recipient_id`) — when mutating shares
3. `audit_auditchainstate` (`id = 1`) — when appending an audit entry

After the transaction commits, `transaction.on_commit` monotonically updates the external HMAC-signed checkpoint file (`AUDIT_CHECKPOINT_FILE`).

## 4. Two-Role PostgreSQL Separation (Local & Render Managed)
- **`PROVISIONING_DATABASE_URL` (Bootstrap Only):** Used solely during container startup (`scripts/bootstrap_prod_db.py`) under PostgreSQL advisory lock `7772026` to provision roles idempotently, then unset before `exec gunicorn`.
- **`trustvault_migrator`:** Owns tables and runs `manage.py migrate` (including `audit.0002_audit_immutability` triggers).
- **`trustvault_app` (`NOINHERIT`):** Runtime application role granted `SELECT, INSERT, UPDATE, DELETE` on normal tables and strictly `SELECT, INSERT` on `audit_auditlog` and `audit_auditcheckpoint` (no `UPDATE`, `DELETE`, `TRUNCATE`, `CREATE`, or `ALTER`).
