$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

# 1. Initialize PostgreSQL 17 cluster, secrets (.env), and roles
powershell -ExecutionPolicy Bypass -File (Join-Path $Root "scripts\init_pg_local.ps1")
if ($LASTEXITCODE -ne 0) { throw "PostgreSQL initialization failed." }

# 2. Apply migrations as trustvault_migrator and enforce runtime least-privilege audit grants
python manage.py migrate
if ($LASTEXITCODE -ne 0) { throw "Django migrations failed." }

python (Join-Path $Root "scripts\init_db_roles.py") restrict
if ($LASTEXITCODE -ne 0) { throw "Runtime DB restriction setup failed." }

# 3. Collect static assets
python manage.py collectstatic --noinput
if ($LASTEXITCODE -ne 0) { throw "collectstatic failed." }

Write-Host "Starting TrustVault on http://127.0.0.1:8000 (Waitress WSGI server)..."
python -m waitress --host=127.0.0.1 --port=8000 config.wsgi:application
