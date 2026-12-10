"""Production & managed PostgreSQL bootstrap: role separation, migrations, and runtime verification."""
import hashlib
import hmac
import os
from pathlib import Path
import subprocess
import sys
import time
from urllib.parse import quote, unquote, urlparse, urlunparse

import psycopg
from psycopg import sql

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from scripts.init_db_roles import apply_runtime_audit_restrictions  # noqa: E402

ADVISORY_LOCK_ID = 7772026


def _derive_role_password(secret_material: str, role_label: str) -> str:
    """Derive a stable, URL-safe 32-char password for managed PostgreSQL restarts."""
    digest = hmac.new(
        secret_material.encode("utf-8"),
        f"trustvault-db-role:{role_label}:v1".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return digest[:32]


def _build_role_dsn(base_dsn: str, username: str, password: str) -> str:
    """Construct a PostgreSQL DSN with URL-encoded credentials while preserving host/port/db/TLS params."""
    parsed = urlparse(base_dsn)
    host = parsed.hostname or "127.0.0.1"
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = f"{quote(username, safe='')}:{quote(password, safe='')}@{host}"
    if parsed.port:
        netloc = f"{netloc}:{parsed.port}"
    return urlunparse(parsed._replace(netloc=netloc))


def wait_for_postgres(dsn: str, max_attempts: int = 30, delay_seconds: float = 2.0) -> None:
    """Retry PostgreSQL connection cleanly without printing credential strings."""
    for attempt in range(1, max_attempts + 1):
        try:
            with psycopg.connect(dsn, connect_timeout=5) as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT 1")
                    cur.fetchone()
            print("PostgreSQL connection ready.")
            return
        except Exception as exc:
            print(f"Waiting for PostgreSQL ({attempt}/{max_attempts}): {type(exc).__name__}")
            if attempt == max_attempts:
                raise RuntimeError("PostgreSQL did not become ready in time.") from exc
            time.sleep(delay_seconds)


def provision_managed_roles(
    provisioning_dsn: str,
    *,
    migrator_role: str = "trustvault_migrator",
    runtime_role: str = "trustvault_app",
) -> tuple[str, str, str]:
    """Create/update migration & runtime roles using managed provisioning credentials."""
    parsed_prov = urlparse(provisioning_dsn)
    prov_user = unquote(parsed_prov.username or "")
    prov_pw = unquote(parsed_prov.password or "")
    secret_key = os.environ.get("DJANGO_SECRET_KEY", "").strip()
    if not secret_key:
        raise RuntimeError("DJANGO_SECRET_KEY is required before provisioning database roles.")

    seed = f"{secret_key}:{prov_pw}"
    migrator_pw = os.environ.get("TRUSTVAULT_MIGRATOR_DB_PASSWORD", "").strip() or _derive_role_password(
        seed, migrator_role
    )
    app_pw = os.environ.get("TRUSTVAULT_APP_DB_PASSWORD", "").strip() or _derive_role_password(
        seed, runtime_role
    )

    migrator_dsn = _build_role_dsn(provisioning_dsn, migrator_role, migrator_pw)
    runtime_dsn = _build_role_dsn(provisioning_dsn, runtime_role, app_pw)

    with psycopg.connect(provisioning_dsn, autocommit=True) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT pg_advisory_lock(%s)", (ADVISORY_LOCK_ID,))
            try:
                cur.execute(
                    "SELECT rolsuper, rolcreaterole, rolcreatedb FROM pg_roles WHERE rolname = CURRENT_USER"
                )
                row = cur.fetchone()
                if not row:
                    raise RuntimeError("Unable to inspect provisioning database role.")
                is_super, can_create_role, _ = row
                if not is_super and not can_create_role:
                    raise RuntimeError(
                        "Provisioning PostgreSQL role lacks CREATEROLE privilege required to separate "
                        f"{runtime_role} from privileged migration credentials."
                    )

                # 1. Provision migration role (omit NOSUPERUSER on non-superuser DDL because PG defaults new roles to non-superuser and rejects NOSUPERUSER in non-superuser ALTER ROLE)
                cur.execute("SELECT rolsuper FROM pg_roles WHERE rolname = %s", (migrator_role,))
                mig_existing = cur.fetchone()
                if mig_existing is None:
                    cur.execute(
                        sql.SQL(
                            "CREATE ROLE {} WITH LOGIN PASSWORD {} NOCREATEDB NOCREATEROLE"
                        ).format(sql.Identifier(migrator_role), sql.Literal(migrator_pw))
                    )
                else:
                    if mig_existing[0]:
                        raise RuntimeError(f"Migration role '{migrator_role}' must not be SUPERUSER.")
                    cur.execute(
                        sql.SQL(
                            "ALTER ROLE {} WITH LOGIN PASSWORD {} NOCREATEDB NOCREATEROLE"
                        ).format(sql.Identifier(migrator_role), sql.Literal(migrator_pw))
                    )

                # 2. Provision restricted runtime role (NOINHERIT enforces strict isolation)
                cur.execute("SELECT rolsuper FROM pg_roles WHERE rolname = %s", (runtime_role,))
                app_existing = cur.fetchone()
                if app_existing is None:
                    cur.execute(
                        sql.SQL(
                            "CREATE ROLE {} WITH LOGIN PASSWORD {} NOCREATEDB NOCREATEROLE NOINHERIT"
                        ).format(sql.Identifier(runtime_role), sql.Literal(app_pw))
                    )
                else:
                    if app_existing[0]:
                        raise RuntimeError(f"Runtime role '{runtime_role}' must not be SUPERUSER.")
                    cur.execute(
                        sql.SQL(
                            "ALTER ROLE {} WITH LOGIN PASSWORD {} NOCREATEDB NOCREATEROLE NOINHERIT"
                        ).format(sql.Identifier(runtime_role), sql.Literal(app_pw))
                    )

                # Ensure runtime role is never a member of privileged roles
                cur.execute("SELECT pg_has_role(%s, %s, 'MEMBER')", (runtime_role, migrator_role))
                if cur.fetchone()[0]:
                    cur.execute(
                        sql.SQL("REVOKE {} FROM {}").format(
                            sql.Identifier(migrator_role), sql.Identifier(runtime_role)
                        )
                    )
                if prov_user and prov_user != runtime_role:
                    cur.execute("SELECT pg_has_role(%s, %s, 'MEMBER')", (runtime_role, prov_user))
                    if cur.fetchone()[0]:
                        cur.execute(
                            sql.SQL("REVOKE {} FROM {}").format(
                                sql.Identifier(prov_user), sql.Identifier(runtime_role)
                            )
                        )

                # Grant membership in migrator_role to provisioning role so schema ownership/defaults transfer cleanly on PG 16/17
                if prov_user and prov_user != migrator_role:
                    cur.execute(
                        sql.SQL("GRANT {} TO {}").format(
                            sql.Identifier(migrator_role), sql.Identifier(prov_user)
                        )
                    )

                cur.execute(
                    sql.SQL("GRANT USAGE, CREATE ON SCHEMA public TO {}").format(sql.Identifier(migrator_role))
                )
                cur.execute("REVOKE CREATE ON SCHEMA public FROM PUBLIC")
                cur.execute(
                    sql.SQL("REVOKE CREATE ON SCHEMA public FROM {}").format(sql.Identifier(runtime_role))
                )
                cur.execute(
                    sql.SQL("GRANT USAGE ON SCHEMA public TO {}").format(sql.Identifier(runtime_role))
                )

                # Set schema and any existing public tables owner to migrator_role
                cur.execute("SELECT schema_owner FROM information_schema.schemata WHERE schema_name = 'public'")
                owner_row = cur.fetchone()
                if owner_row and owner_row[0] != migrator_role:
                    cur.execute(
                        sql.SQL("ALTER SCHEMA public OWNER TO {}").format(sql.Identifier(migrator_role))
                    )

                cur.execute(
                    "SELECT tablename FROM pg_tables WHERE schemaname = 'public' AND tableowner = CURRENT_USER"
                )
                for (tbl_name,) in cur.fetchall():
                    cur.execute(
                        sql.SQL("ALTER TABLE public.{} OWNER TO {}").format(
                            sql.Identifier(tbl_name), sql.Identifier(migrator_role)
                        )
                    )

                cur.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(migrator_role)))
                try:
                    cur.execute(
                        sql.SQL(
                            "ALTER DEFAULT PRIVILEGES FOR ROLE {} IN SCHEMA public "
                            "GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO {}"
                        ).format(sql.Identifier(migrator_role), sql.Identifier(runtime_role))
                    )
                    cur.execute(
                        sql.SQL(
                            "ALTER DEFAULT PRIVILEGES FOR ROLE {} IN SCHEMA public "
                            "GRANT USAGE, SELECT ON SEQUENCES TO {}"
                        ).format(sql.Identifier(migrator_role), sql.Identifier(runtime_role))
                    )
                finally:
                    cur.execute("RESET ROLE")
            finally:
                cur.execute("SELECT pg_advisory_unlock(%s)", (ADVISORY_LOCK_ID,))

    print(f"Managed PostgreSQL roles ({migrator_role}, {runtime_role}) provisioned safely.")
    return migrator_dsn, runtime_dsn, prov_user


def apply_managed_runtime_restrictions(migrator_dsn: str, runtime_role: str = "trustvault_app") -> None:
    """Enforce least-privilege grants and append-only audit restrictions for runtime_role."""
    with psycopg.connect(migrator_dsn, autocommit=True) as conn:
        with conn.cursor() as cur:
            cur.execute("REVOKE CREATE ON SCHEMA public FROM PUBLIC")
            cur.execute(sql.SQL("REVOKE CREATE ON SCHEMA public FROM {}").format(sql.Identifier(runtime_role)))
            cur.execute(sql.SQL("GRANT USAGE ON SCHEMA public TO {}").format(sql.Identifier(runtime_role)))
            cur.execute(
                sql.SQL("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {}").format(
                    sql.Identifier(runtime_role)
                )
            )
            cur.execute(
                sql.SQL("GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {}").format(
                    sql.Identifier(runtime_role)
                )
            )
            for table in ("audit_auditlog", "audit_auditcheckpoint"):
                cur.execute(
                    "SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = %s",
                    (table,),
                )
                if cur.fetchone():
                    cur.execute(
                        sql.SQL("REVOKE ALL ON TABLE {} FROM {}").format(
                            sql.Identifier(table), sql.Identifier(runtime_role)
                        )
                    )
                    cur.execute(sql.SQL("REVOKE ALL ON TABLE {} FROM PUBLIC").format(sql.Identifier(table)))
                    cur.execute(
                        sql.SQL("GRANT SELECT, INSERT ON TABLE {} TO {}").format(
                            sql.Identifier(table), sql.Identifier(runtime_role)
                        )
                    )
            cur.execute(
                "SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'django_migrations'"
            )
            if cur.fetchone():
                cur.execute(
                    sql.SQL("REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE django_migrations FROM {}").format(
                        sql.Identifier(runtime_role)
                    )
                )


def verify_runtime_role_restrictions(runtime_dsn: str, privileged_users: tuple[str, ...] = ("trustvault_migrator",)) -> None:
    """Verify the runtime DB connection cannot elevate privileges, alter schema, or mutate audit logs."""
    with psycopg.connect(runtime_dsn, autocommit=True, connect_timeout=5) as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT CURRENT_USER, rolsuper, rolinherit, rolcreaterole, rolcreatedb "
                "FROM pg_roles WHERE rolname = CURRENT_USER"
            )
            role_name, is_super, can_inherit, can_createrole, can_createdb = cur.fetchone()
            if is_super or can_inherit or can_createrole or can_createdb:
                raise RuntimeError(
                    f"Runtime DB role '{role_name}' has forbidden attributes: "
                    f"super={is_super}, inherit={can_inherit}, createrole={can_createrole}, createdb={can_createdb}"
                )

            for priv in privileged_users:
                if priv and priv != role_name:
                    cur.execute("SELECT pg_has_role(CURRENT_USER, %s, 'MEMBER')", (priv,))
                    if cur.fetchone()[0]:
                        raise RuntimeError(f"Runtime role '{role_name}' must not be a member of '{priv}'.")

            # Read access on audit_auditlog must work
            cur.execute("SELECT COUNT(*) FROM audit_auditlog")
            cur.fetchone()

            # Mutation / DDL attempts must be rejected by PostgreSQL
            blocked_statements = [
                "UPDATE audit_auditlog SET detail = 'tamper_probe' WHERE 1 = 0",
                "DELETE FROM audit_auditlog WHERE 1 = 0",
                "TRUNCATE TABLE audit_auditlog",
                "CREATE TABLE _tv_privilege_probe (id int)",
            ]
            for stmt in blocked_statements:
                try:
                    cur.execute(stmt)
                except (psycopg.errors.InsufficientPrivilege, psycopg.errors.RaiseException):
                    continue
                raise RuntimeError(f"SECURITY FAILURE: runtime role was allowed to execute: {stmt}")

    print("Verified runtime PostgreSQL role restrictions and audit immutability.")


def run_migrations_with_migrator(migrator_dsn: str, runtime_dsn: str) -> None:
    """Run Django migrations in a dedicated subprocess using MIGRATION_DATABASE_URL."""
    env = os.environ.copy()
    env["MIGRATION_DATABASE_URL"] = migrator_dsn
    env["DATABASE_URL"] = runtime_dsn
    subprocess.run(
        [sys.executable, str(ROOT_DIR / "manage.py"), "migrate", "--noinput"],
        env=env,
        check=True,
    )


def main() -> None:
    prov_dsn = os.environ.get("PROVISIONING_DATABASE_URL", "").strip()
    runtime_env_file = os.environ.get("TV_RUNTIME_ENV_FILE", "").strip()

    if prov_dsn:
        wait_for_postgres(prov_dsn)
        migrator_dsn, runtime_dsn, prov_user = provision_managed_roles(prov_dsn)
        run_migrations_with_migrator(migrator_dsn, runtime_dsn)
        apply_managed_runtime_restrictions(migrator_dsn)
        verify_runtime_role_restrictions(runtime_dsn, privileged_users=("trustvault_migrator", prov_user))
    else:
        migrator_dsn = os.environ.get("MIGRATION_DATABASE_URL", "").strip()
        runtime_dsn = os.environ.get("DATABASE_URL", "").strip()
        if not runtime_dsn:
            raise RuntimeError("Either PROVISIONING_DATABASE_URL or DATABASE_URL must be configured.")
        wait_for_postgres(migrator_dsn or runtime_dsn)
        if migrator_dsn:
            run_migrations_with_migrator(migrator_dsn, runtime_dsn)
            apply_runtime_audit_restrictions(migrator_dsn)
        verify_runtime_role_restrictions(runtime_dsn)

    if runtime_env_file:
        out_path = Path(runtime_env_file)
        # Single-quoted shell export safe for hex/URL characters
        escaped = runtime_dsn.replace("'", "'\"'\"'")
        out_path.write_text(f"export DATABASE_URL='{escaped}'\n", encoding="utf-8")
        os.chmod(out_path, 0o600)


if __name__ == "__main__":
    main()
