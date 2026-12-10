"""Generate local development secrets and .env automatically if missing."""
from pathlib import Path
import secrets

ROOT_DIR = Path(__file__).resolve().parent.parent
ENV_FILE = ROOT_DIR / ".env"
SECRETS_DIR = ROOT_DIR / ".secrets"


def ensure_local_env(pg_host: str = "127.0.0.1", pg_port: int = 5432) -> dict[str, str]:
    SECRETS_DIR.mkdir(parents=True, exist_ok=True)
    if ENV_FILE.exists():
        values = {}
        for line in ENV_FILE.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            values[k.strip()] = v.strip()
        return values

    django_secret = secrets.token_urlsafe(50)
    audit_secret = secrets.token_hex(32)
    pg_super_pw = secrets.token_hex(16)
    app_pw = secrets.token_hex(16)
    migrator_pw = secrets.token_hex(16)

    audit_key_path = SECRETS_DIR / "audit_hmac.key"
    audit_key_path.write_text(audit_secret, encoding="utf-8")

    db_name = "trustvault"
    app_url = f"postgresql://trustvault_app:{app_pw}@{pg_host}:{pg_port}/{db_name}"
    migrator_url = f"postgresql://trustvault_migrator:{migrator_pw}@{pg_host}:{pg_port}/{db_name}"

    env_content = "\n".join(
        [
            "# Auto-generated local development configuration (gitignored)",
            f"DJANGO_SECRET_KEY={django_secret}",
            "DJANGO_DEBUG=True",
            "DJANGO_ALLOWED_HOSTS=localhost,127.0.0.1,testserver",
            "TRUSTVAULT_SECURE_COOKIES=False",
            "TRUSTVAULT_TRUSTED_PROXY_HEADERS=False",
            f"TRUSTVAULT_AUDIT_HMAC_SECRET={audit_secret}",
            f"TRUSTVAULT_AUDIT_HMAC_KEY_FILE={audit_key_path.as_posix()}",
            f"TRUSTVAULT_AUDIT_CHECKPOINT_FILE={(SECRETS_DIR / 'audit_checkpoint.json').as_posix()}",
            "TRUSTVAULT_AUDIT_CHECKPOINT_URL=",
            f"DATABASE_URL={app_url}",
            f"MIGRATION_DATABASE_URL={migrator_url}",
            f"POSTGRES_DB={db_name}",
            "POSTGRES_USER=postgres",
            f"POSTGRES_PASSWORD={pg_super_pw}",
            f"TRUSTVAULT_APP_DB_PASSWORD={app_pw}",
            f"TRUSTVAULT_MIGRATOR_DB_PASSWORD={migrator_pw}",
            f"PGHOST={pg_host}",
            f"PGPORT={pg_port}",
            "TRUSTVAULT_MAX_UPLOAD_BYTES=20971520",
            "TRUSTVAULT_MAX_PDF_PAGES=200",
            "TRUSTVAULT_PREVIEW_DPI=150",
            "PORT=8000",
            "WEB_CONCURRENCY=2",
            "",
        ]
    )
    ENV_FILE.write_text(env_content, encoding="utf-8")
    return ensure_local_env(pg_host=pg_host, pg_port=pg_port)


if __name__ == "__main__":
    ensure_local_env()
    print(f"Environment ready at {ENV_FILE}")
