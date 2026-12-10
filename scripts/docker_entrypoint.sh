#!/bin/sh
set -eu

export TV_RUNTIME_ENV_FILE="/tmp/tv_runtime.env"
rm -f "$TV_RUNTIME_ENV_FILE"

# Provision managed roles (if PROVISIONING_DATABASE_URL is set), run migrations as
# trustvault_migrator, lock down audit permissions, and verify trustvault_app restrictions.
python scripts/bootstrap_prod_db.py

if [ -f "$TV_RUNTIME_ENV_FILE" ]; then
    . "$TV_RUNTIME_ENV_FILE"
    rm -f "$TV_RUNTIME_ENV_FILE"
fi
unset TV_RUNTIME_ENV_FILE

# Strip privileged credentials from the environment inherited by Gunicorn
unset PROVISIONING_DATABASE_URL || true
unset MIGRATION_DATABASE_URL || true
unset POSTGRES_PASSWORD || true
unset TRUSTVAULT_MIGRATOR_DB_PASSWORD || true
unset TRUSTVAULT_APP_DB_PASSWORD || true

python manage.py collectstatic --noinput
python manage.py check --deploy --fail-level ERROR

exec gunicorn -c deploy/gunicorn.conf.py config.wsgi:application
