param(
    [Parameter(Mandatory=$true)][string]$DatabaseUrl,
    [Parameter(Mandatory=$true)][string]$BackupFile,
    [switch]$ConfirmRestore,
    [string]$BackendDirectory = (Join-Path $PSScriptRoot "..\backend")
)

$ErrorActionPreference = "Stop"
if (-not $ConfirmRestore) { throw "Restore is destructive. Re-run with -ConfirmRestore against an isolated target database." }
if (-not (Get-Command pg_restore -ErrorAction SilentlyContinue)) { throw "pg_restore is required" }
if (-not (Get-Command psql -ErrorAction SilentlyContinue)) { throw "psql is required" }
$resolvedBackup = (Resolve-Path -LiteralPath $BackupFile).Path
if (-not (Test-Path -LiteralPath $resolvedBackup -PathType Leaf)) { throw "Backup file not found" }
$manifestPath = "$resolvedBackup.sha256.json"
if (Test-Path -LiteralPath $manifestPath -PathType Leaf) {
    $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
    $actualHash = (Get-FileHash -LiteralPath $resolvedBackup -Algorithm SHA256).Hash
    if ($actualHash -ne $manifest.sha256) { throw "Backup SHA-256 does not match its manifest" }
}
$restoreSql = [System.IO.Path]::GetTempFileName()
try {
    & pg_restore --clean --if-exists --no-owner --no-privileges --file=$restoreSql $resolvedBackup
    if ($LASTEXITCODE -ne 0) { throw "pg_restore failed with exit code $LASTEXITCODE" }
    $sql = Get-Content -LiteralPath $restoreSql -Raw
    # PostgreSQL 18 clients emit this setting, which PostgreSQL 16 does not know.
    # Remove generated connection directives so psql stays on the explicit target DB.
    $sql = $sql -replace '(?m)^\s*SET transaction_timeout = 0;\s*\r?\n', ''
    $sql = $sql -replace '(?m)^\s*\\connect[^\r\n]*\r?\n', ''
    [System.IO.File]::WriteAllText($restoreSql, $sql)
    & psql --set=ON_ERROR_STOP=1 --dbname=$DatabaseUrl --file=$restoreSql
    if ($LASTEXITCODE -ne 0) { throw "psql failed while applying restored archive with exit code $LASTEXITCODE" }
} finally {
    Remove-Item -LiteralPath $restoreSql -Force -ErrorAction SilentlyContinue
}
$previousDatabaseUrl = $env:DATABASE_URL
try {
    $alembicDatabaseUrl = $DatabaseUrl -replace '^postgresql://', 'postgresql+psycopg://'
    $env:DATABASE_URL = $alembicDatabaseUrl
    Push-Location $BackendDirectory
    & alembic upgrade head
    if ($LASTEXITCODE -ne 0) { throw "Alembic upgrade failed after restore" }
    & alembic current
    if ($LASTEXITCODE -ne 0) { throw "Alembic current failed after restore" }
} finally {
    Pop-Location
    $env:DATABASE_URL = $previousDatabaseUrl
}
Write-Output "Restore and migration validation completed successfully."
