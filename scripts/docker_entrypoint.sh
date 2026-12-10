#!/bin/sh
set -eu

echo "Waiting for PostgreSQL readiness..."
python - <<'PY'
import os, time, psycopg
url = os.environ.get("MIGRATION_DATABASE_URL") or os.environ["DATABASE_URL"]
for attempt in range(1, 31):
    try:
        with psycopg.connect(url, connect_timeout=3) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT 1")
                print("PostgreSQL connection ready.")
                break
    except Exception as exc:
        print(f"Waiting for PostgreSQL ({attempt}/30): {exc}")
        time.sleep(2)
else:
    raise SystemExit("PostgreSQL did not become ready in time.")
PY

if [ "${TRUSTVAULT_AUTO_INIT_ROLES:-false}" = "true" ]; then
    python scripts/init_db_roles.py init
fi

python manage.py migrate --noinput

if [ "${TRUSTVAULT_AUTO_INIT_ROLES:-false}" = "true" ]; then
    python scripts/init_db_roles.py restrict
fi

python manage.py collectstatic --noinput

exec gunicorn -c deploy/gunicorn.conf.py config.wsgi:application
