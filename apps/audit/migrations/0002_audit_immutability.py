"""Enforce PostgreSQL-level append-only immutability on audit tables."""
from django.db import migrations

FORWARD_SQL = """
CREATE OR REPLACE FUNCTION prevent_audit_log_mutation()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'TrustVault audit records are append-only and immutable (blocked operation: % on %)', TG_OP, TG_TABLE_NAME;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_audit_log_no_update ON audit_auditlog;
CREATE TRIGGER trg_audit_log_no_update
    BEFORE UPDATE ON audit_auditlog
    FOR EACH ROW
    EXECUTE FUNCTION prevent_audit_log_mutation();

DROP TRIGGER IF EXISTS trg_audit_log_no_delete ON audit_auditlog;
CREATE TRIGGER trg_audit_log_no_delete
    BEFORE DELETE ON audit_auditlog
    FOR EACH ROW
    EXECUTE FUNCTION prevent_audit_log_mutation();

DROP TRIGGER IF EXISTS trg_audit_log_no_truncate ON audit_auditlog;
CREATE TRIGGER trg_audit_log_no_truncate
    BEFORE TRUNCATE ON audit_auditlog
    FOR EACH STATEMENT
    EXECUTE FUNCTION prevent_audit_log_mutation();

DROP TRIGGER IF EXISTS trg_audit_checkpoint_no_update ON audit_auditcheckpoint;
CREATE TRIGGER trg_audit_checkpoint_no_update
    BEFORE UPDATE ON audit_auditcheckpoint
    FOR EACH ROW
    EXECUTE FUNCTION prevent_audit_log_mutation();

DROP TRIGGER IF EXISTS trg_audit_checkpoint_no_delete ON audit_auditcheckpoint;
CREATE TRIGGER trg_audit_checkpoint_no_delete
    BEFORE DELETE ON audit_auditcheckpoint
    FOR EACH ROW
    EXECUTE FUNCTION prevent_audit_log_mutation();

DROP TRIGGER IF EXISTS trg_audit_checkpoint_no_truncate ON audit_auditcheckpoint;
CREATE TRIGGER trg_audit_checkpoint_no_truncate
    BEFORE TRUNCATE ON audit_auditcheckpoint
    FOR EACH STATEMENT
    EXECUTE FUNCTION prevent_audit_log_mutation();

REVOKE UPDATE, DELETE, TRUNCATE ON TABLE audit_auditlog FROM PUBLIC;
REVOKE UPDATE, DELETE, TRUNCATE ON TABLE audit_auditcheckpoint FROM PUBLIC;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'trustvault_app') THEN
        GRANT USAGE ON SCHEMA public TO trustvault_app;
        REVOKE ALL ON TABLE audit_auditlog FROM trustvault_app;
        GRANT SELECT, INSERT ON TABLE audit_auditlog TO trustvault_app;
        REVOKE ALL ON TABLE audit_auditcheckpoint FROM trustvault_app;
        GRANT SELECT, INSERT ON TABLE audit_auditcheckpoint TO trustvault_app;
        GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO trustvault_app;
    END IF;
END
$$;
"""

REVERSE_SQL = """
DROP TRIGGER IF EXISTS trg_audit_log_no_update ON audit_auditlog;
DROP TRIGGER IF EXISTS trg_audit_log_no_delete ON audit_auditlog;
DROP TRIGGER IF EXISTS trg_audit_log_no_truncate ON audit_auditlog;
DROP TRIGGER IF EXISTS trg_audit_checkpoint_no_update ON audit_auditcheckpoint;
DROP TRIGGER IF EXISTS trg_audit_checkpoint_no_delete ON audit_auditcheckpoint;
DROP TRIGGER IF EXISTS trg_audit_checkpoint_no_truncate ON audit_auditcheckpoint;
DROP FUNCTION IF EXISTS prevent_audit_log_mutation();
"""


class Migration(migrations.Migration):
    dependencies = [
        ("audit", "0001_initial"),
    ]

    operations = [
        migrations.RunSQL(sql=FORWARD_SQL, reverse_sql=REVERSE_SQL),
    ]
