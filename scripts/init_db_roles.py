"""Idempotently initialize PostgreSQL database, roles, and least-privilege audit grants."""
import os
import sys
from pathlib import Path
from urllib.parse import unquote, urlparse

import psycopg
from psycopg import sql
from dotenv import load_dotenv

ROOT_DIR = Path(__file__).resolve().parent.parent
load_dotenv(ROOT_DIR / ".env")


def _get_env(name: str, default: str | None = None) -> str:
    val = os.environ.get(name, default)
    if val is None or val == "":
        raise RuntimeError(f"Missing required environment variable: {name}")
    return val


def _extract_password(url_var: str, fallback_var: str) -> str:
    url = os.environ.get(url_var, "")
    if url:
        parsed = urlparse(url)
        if parsed.password:
            return unquote(parsed.password)
    return _get_env(fallback_var)


def init_roles_and_db() -> None:
    pg_host = os.environ.get("PGHOST", "127.0.0.1")
    pg_port = int(os.environ.get("PGPORT", "5432"))
    pg_user = os.environ.get("POSTGRES_USER", "postgres")
    pg_password = os.environ.get("POSTGRES_PASSWORD", "")
    db_name = os.environ.get("POSTGRES_DB", "trustvault")

    migrator_pw = _extract_password("MIGRATION_DATABASE_URL", "TRUSTVAULT_MIGRATOR_DB_PASSWORD")
    app_pw = _extract_password("DATABASE_URL", "TRUSTVAULT_APP_DB_PASSWORD")

    conn_kwargs = {
        "host": pg_host,
        "port": pg_port,
        "user": pg_user,
        "dbname": "postgres",
        "autocommit": True,
    }
    if pg_password:
        conn_kwargs["password"] = pg_password

    with psycopg.connect(**conn_kwargs) as conn:
        with conn.cursor() as cur:
            # 1. Create or update migrator role (owns schema, runs migrations, CREATEDB for local pytest)
            cur.execute("SELECT 1 FROM pg_roles WHERE rolname = 'trustvault_migrator'")
            if cur.fetchone() is None:
                cur.execute(
                    sql.SQL("CREATE ROLE trustvault_migrator WITH LOGIN PASSWORD {} CREATEDB NOSUPERUSER NOCREATEROLE").format(
                        sql.Literal(migrator_pw)
                    )
                )
            else:
                cur.execute(
                    sql.SQL("ALTER ROLE trustvault_migrator WITH LOGIN PASSWORD {} CREATEDB NOSUPERUSER NOCREATEROLE").format(
                        sql.Literal(migrator_pw)
                    )
                )

            # 2. Create or update least-privilege runtime role (NOINHERIT enforces strict isolation)
            cur.execute("SELECT 1 FROM pg_roles WHERE rolname = 'trustvault_app'")
            if cur.fetchone() is None:
                cur.execute(
                    sql.SQL(
                        "CREATE ROLE trustvault_app WITH LOGIN PASSWORD {} NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT"
                    ).format(sql.Literal(app_pw))
                )
            else:
                cur.execute(
                    sql.SQL(
                        "ALTER ROLE trustvault_app WITH LOGIN PASSWORD {} NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT"
                    ).format(sql.Literal(app_pw))
                )

            # 3. Create application database owned by trustvault_migrator
            cur.execute("SELECT 1 FROM pg_database WHERE datname = %s", (db_name,))
            if cur.fetchone() is None:
                cur.execute(
                    sql.SQL("CREATE DATABASE {} OWNER trustvault_migrator ENCODING 'UTF8'").format(
                        sql.Identifier(db_name)
                    )
                )

    # 4. Configure schema privileges inside target database
    target_kwargs = dict(conn_kwargs, dbname=db_name)
    with psycopg.connect(**target_kwargs) as conn:
        with conn.cursor() as cur:
            cur.execute(sql.SQL("ALTER SCHEMA public OWNER TO trustvault_migrator"))
            cur.execute("REVOKE ALL ON SCHEMA public FROM PUBLIC")
            cur.execute("GRANT ALL ON SCHEMA public TO trustvault_migrator")
            cur.execute("GRANT USAGE ON SCHEMA public TO trustvault_app")

            # Default privileges for future tables created by trustvault_migrator
            cur.execute(
                "ALTER DEFAULT PRIVILEGES FOR ROLE trustvault_migrator IN SCHEMA public "
                "GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO trustvault_app"
            )
            cur.execute(
                "ALTER DEFAULT PRIVILEGES FOR ROLE trustvault_migrator IN SCHEMA public "
                "GRANT USAGE, SELECT ON SEQUENCES TO trustvault_app"
            )

    print("PostgreSQL roles (trustvault_migrator, trustvault_app) and database initialized.")


def apply_runtime_audit_restrictions(migrator_url: str | None = None) -> None:
    """Ensure trustvault_app has append-only privileges on audit tables and no schema mutation rights."""
    db_name = os.environ.get("POSTGRES_DB", "trustvault")
    pg_host = os.environ.get("PGHOST", "127.0.0.1")
    pg_port = int(os.environ.get("PGPORT", "5432"))

    url = migrator_url or os.environ.get("MIGRATION_DATABASE_URL")
    if url:
        conn = psycopg.connect(url, autocommit=True)
    else:
        pg_user = os.environ.get("POSTGRES_USER", "postgres")
        pg_password = os.environ.get("POSTGRES_PASSWORD", "")
        conn = psycopg.connect(
            host=pg_host, port=pg_port, user=pg_user, password=pg_password, dbname=db_name, autocommit=True
        )

    with conn:
        with conn.cursor() as cur:
            cur.execute("REVOKE CREATE ON SCHEMA public FROM PUBLIC")
            cur.execute("REVOKE CREATE ON SCHEMA public FROM trustvault_app")
            cur.execute("GRANT USAGE ON SCHEMA public TO trustvault_app")
            cur.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO trustvault_app")
            cur.execute("GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO trustvault_app")

            # Explicitly restrict audit tables to append-only for runtime role
            for table in ("audit_auditlog", "audit_auditcheckpoint"):
                cur.execute(
                    "SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = %s",
                    (table,),
                )
                if cur.fetchone():
                    cur.execute(sql.SQL("REVOKE ALL ON TABLE {} FROM trustvault_app").format(sql.Identifier(table)))
                    cur.execute(sql.SQL("REVOKE ALL ON TABLE {} FROM PUBLIC").format(sql.Identifier(table)))
                    cur.execute(
                        sql.SQL("GRANT SELECT, INSERT ON TABLE {} TO trustvault_app").format(sql.Identifier(table))
                    )

            cur.execute(
                "SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'django_migrations'"
            )
            if cur.fetchone():
                cur.execute("REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE django_migrations FROM trustvault_app")

    print("Applied least-privilege audit permissions for trustvault_app.")


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "init"
    if mode == "init":
        init_roles_and_db()
    elif mode == "restrict":
        apply_runtime_audit_restrictions()
    else:
        init_roles_and_db()
        apply_runtime_audit_restrictions()
