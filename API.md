# TrustVault — HTTP & JSON API Reference (`API.md`)

All `/api/` endpoints require an authenticated session (`401` JSON if unauthenticated) and enforce `X-CSRFToken` on state-changing methods (`POST`, `PATCH`, `DELETE`). Protected responses include `Cache-Control: no-store, no-cache, must-revalidate, private, max-age=0`.

## 1. Authentication (`/auth/`)

| Method | Path | Description | Status Codes |
|---|---|---|---|
| `GET`, `POST` | `/auth/register/` | Register standard user (`USER` role forced; client role fields rejected) | `201`, `400`, `409` |
| `GET`, `POST` | `/auth/login/` | Authenticate with Argon2, cycle session key, DB rate-limited | `200`, `401`, `429` |
| `POST` | `/auth/logout/` | Log `LOGOUT` audit event and flush session | `200`, `401` |
| `POST` | `/auth/change-password/` | Verify current password, update Argon2 hash, invalidate prior sessions | `200`, `400`, `401` |
| `GET` | `/auth/me/` | Return authenticated user profile | `200`, `401` |

## 2. Documents (`/api/documents/`)

| Method | Path | Authorization | Description | Status Codes |
|---|---|---|---|---|
| `GET` | `/api/documents/` | Authenticated | List owned + active shared docs (`?q=`, `?type=`, `?permission=`, `?sort=`, `?page=`) | `200`, `401` |
| `POST` | `/api/documents/upload/` | Authenticated | Multipart upload (`title`, `description`, `file` ≤ 20 MB) | `201`, `400`, `413` |
| `GET` | `/api/documents/owned/` | Authenticated | List owned documents | `200`, `401` |
| `GET` | `/api/documents/shared/` | Authenticated | List actively shared documents | `200`, `401` |
| `GET`, `HEAD` | `/api/documents/<uuid>/` | Owner or Active Recipient | Fetch document metadata | `200`, `401`, `404` |
| `DELETE` | `/api/documents/<uuid>/` | Owner Only | Soft-delete, wipe stored bytes, revoke active shares, preserve audit | `200`, `401`, `403`, `404` |
| `GET`, `HEAD` | `/api/documents/<uuid>/preview/` | Owner or Active Recipient | Preview manifest + logs 1 logical `VIEW` audit event | `200`, `401`, `404` |
| `GET`, `HEAD` | `/api/documents/<uuid>/preview/<page>/` | Owner or Active Recipient | Recheck DB authz and return raster PNG or TXT JSON chunk | `200`, `400`, `401`, `404` |
| `GET`, `HEAD` | `/api/documents/<uuid>/download/` | Owner or `DOWNLOAD` Recipient | Verify SHA-256, log `DOWNLOAD`, return original file attachment | `200`, `401`, `403`, `404` |

## 3. Permissions & Sharing (`/api/documents/<uuid>/`)

| Method | Path | Authorization | Description | Status Codes |
|---|---|---|---|---|
| `GET` | `/api/documents/<uuid>/permissions/` | Owner Only | List recipient sharing records | `200`, `401`, `403`, `404` |
| `POST` | `/api/documents/<uuid>/share/` | Owner Only | Grant `VIEW` or `DOWNLOAD` to exact `email` | `201`, `400`, `403`, `404`, `409` |
| `PATCH` | `/api/documents/<uuid>/permissions/<user_id>/` | Owner Only | Update permission level (`VIEW` ↔ `DOWNLOAD`) | `200`, `400`, `403`, `404` |
| `DELETE` | `/api/documents/<uuid>/permissions/<user_id>/` | Owner Only | Immediately revoke recipient access | `200`, `403`, `404`, `409` |

## 4. Audit & Health

| Method | Path | Authorization | Description | Status Codes |
|---|---|---|---|---|
| `GET` | `/api/audit/` | Authenticated | User's own events + owned-document events (`POST/PUT/PATCH/DELETE` → `405`) | `200`, `401`, `405` |
| `GET` | `/api/documents/<uuid>/audit/` | Owner Only | Document-specific audit trail (`POST/PUT/PATCH/DELETE` → `405`) | `200`, `401`, `403`, `404`, `405` |
| `GET` | `/api/admin/audit/` | `ADMIN` Role Only | Global security audit trail (`POST/PUT/PATCH/DELETE` → `405`) | `200`, `401`, `403`, `405` |
| `GET` | `/api/admin/audit/verify/` | `ADMIN` Role Only | Verify full HMAC-SHA-256 chain & checkpoint | `200`, `401`, `403`, `409` |
| `GET` | `/health/` | Public | Minimal PostgreSQL connectivity check | `200`, `503` |
