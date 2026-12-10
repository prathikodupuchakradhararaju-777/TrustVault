$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

powershell -ExecutionPolicy Bypass -File (Join-Path $Root "scripts\init_pg_local.ps1")
if ($LASTEXITCODE -ne 0) { throw "PostgreSQL initialization failed." }

$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD = "1"
try {
    python -m pytest -p django -v
    $rc = $LASTEXITCODE
} finally {
    powershell -ExecutionPolicy Bypass -File (Join-Path $Root "scripts\stop_local.ps1")
}
exit $rc
