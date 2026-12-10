$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

$Python = "python"

function Find-PgBin {
    $candidates = @(
        "C:\Users\HP\AppData\Local\Programs\PostgreSQL\pgsql\bin",
        "C:\Program Files\PostgreSQL\17\bin",
        "C:\Program Files\PostgreSQL\16\bin"
    )
    $cmd = Get-Command pg_ctl -ErrorAction SilentlyContinue
    if ($cmd) { return (Split-Path -Parent $cmd.Source) }
    foreach ($dir in $candidates) {
        if (Test-Path (Join-Path $dir "pg_ctl.exe")) { return $dir }
    }
    throw "PostgreSQL binaries (pg_ctl.exe, initdb.exe) not found."
}

$PgBin = Find-PgBin
$InitDb = Join-Path $PgBin "initdb.exe"
$PgCtl = Join-Path $PgBin "pg_ctl.exe"
$PgIsReady = Join-Path $PgBin "pg_isready.exe"

# 1. Auto-generate .env and local secrets if absent
& $Python (Join-Path $Root "scripts\generate_secrets.py")

# Parse .env values needed for startup
$envMap = @{}
Get-Content (Join-Path $Root ".env") | ForEach-Object {
    if ($_ -match "^\s*([^#=]+?)\s*=\s*(.*)\s*$") {
        $envMap[$matches[1]] = $matches[2]
    }
}

$PgPort = if ($envMap["PGPORT"]) { $envMap["PGPORT"] } else { "5432" }
$PgHost = if ($envMap["PGHOST"]) { $envMap["PGHOST"] } else { "127.0.0.1" }
$PgData = Join-Path $Root ".pgdata"
$SecretsDir = Join-Path $Root ".secrets"
New-Item -ItemType Directory -Force -Path $SecretsDir | Out-Null

# 2. Initialize local PostgreSQL cluster if not yet initialized
if (-not (Test-Path (Join-Path $PgData "PG_VERSION"))) {
    Write-Host "Initializing local PostgreSQL 17 cluster in .pgdata..."
    $pwFile = Join-Path $SecretsDir "pg_super_pw.tmp"
    [System.IO.File]::WriteAllText($pwFile, $envMap["POSTGRES_PASSWORD"], [System.Text.UTF8Encoding]::new($false))
    try {
        & $InitDb -D $PgData -U postgres --encoding=UTF8 --locale=C --auth=scram-sha-256 --pwfile=$pwFile
        if ($LASTEXITCODE -ne 0) { throw "initdb failed with exit code $LASTEXITCODE" }
    } finally {
        Remove-Item $pwFile -Force -ErrorAction SilentlyContinue
    }
}

# 3. Start PostgreSQL if not running
& $PgIsReady -h $PgHost -p $PgPort -q
if ($LASTEXITCODE -ne 0) {
    Write-Host "Starting PostgreSQL on ${PgHost}:${PgPort}..."
    $logFile = Join-Path $PgData "postgres.log"
    & $PgCtl -D $PgData -l $logFile -o "-p $PgPort -h $PgHost" -w start
    if ($LASTEXITCODE -ne 0) { throw "pg_ctl start failed with exit code $LASTEXITCODE" }
} else {
    Write-Host "PostgreSQL is already accepting connections on ${PgHost}:${PgPort}."
}

# 4. Initialize roles & database
& $Python (Join-Path $Root "scripts\init_db_roles.py") init
if ($LASTEXITCODE -ne 0) { throw "Role initialization failed" }

Write-Host "Local PostgreSQL setup complete."
