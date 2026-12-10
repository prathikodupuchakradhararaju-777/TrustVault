$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$PgData = Join-Path $Root ".pgdata"
$PgCtl = "C:\Users\HP\AppData\Local\Programs\PostgreSQL\pgsql\bin\pg_ctl.exe"
if (-not (Test-Path $PgCtl)) {
    $cmd = Get-Command pg_ctl -ErrorAction SilentlyContinue
    if ($cmd) { $PgCtl = $cmd.Source }
}
if ((Test-Path $PgData) -and (Test-Path $PgCtl)) {
    & $PgCtl -D $PgData -w stop
}
