# PostgreSQL Backup & Recovery Procedures

## Backup Procedure
Always back up PostgreSQL alongside the external audit checkpoint file (`TRUSTVAULT_AUDIT_CHECKPOINT_FILE`) from the same consistent snapshot window:

```bash
# Logical backup (custom format, compressed)
pg_dump -Fc -h "$PGHOST" -U trustvault_migrator -d trustvault -f "trustvault_$(date -u +%Y%m%dT%H%M%SZ).dump"

# Archive the matching external checkpoint file
cp .secrets/audit_checkpoint.json "audit_checkpoint_$(date -u +%Y%m%dT%H%M%SZ).json"
```

## Recovery Procedure
1. Stop the web application before restoring so no new audit events interleave.
2. Restore the database dump into a freshly initialized PostgreSQL instance as `postgres` / `trustvault_migrator`.
3. Re-run `python scripts/init_db_roles.py restrict` to ensure `trustvault_app` retains append-only audit restrictions.
4. Restore the matching `.secrets/audit_checkpoint.json` (and ensure `TRUSTVAULT_AUDIT_HMAC_SECRET` matches the original key).
5. Start TrustVault and run `/admin-audit/verify/` (`GET /api/admin/audit/verify/`) to confirm `VALID` integrity.

> **Note:** Restoring an older database dump while keeping a *newer* external checkpoint file will intentionally cause `verify_audit_integrity()` to report an unexpected tail-deletion mismatch until the matching checkpoint snapshot is restored or reconciled.
