param(
    [Parameter(Mandatory=$true)][string]$DatabaseUrl,
    [Parameter(Mandatory=$true)][string]$BackupFile,
    [switch]$ConfirmRestore,
    [string]$BackendDirectory = (Join-Path $PSScriptRoot "..\backend")
)

$ErrorActionPreference = "Stop"
if (-not $ConfirmRestore) { throw "Restore is destructive. Re-run with -ConfirmRestore against an isolated target database." }
if (-not (Get-Command pg_restore -ErrorAction SilentlyContinue)) { throw "pg_restore is required" }
$resolvedBackup = (Resolve-Path -LiteralPath $BackupFile).Path
if (-not (Test-Path -LiteralPath $resolvedBackup -PathType Leaf)) { throw "Backup file not found" }
$manifestPath = "$resolvedBackup.sha256.json"
if (Test-Path -LiteralPath $manifestPath -PathType Leaf) {
    $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
    $actualHash = (Get-FileHash -LiteralPath $resolvedBackup -Algorithm SHA256).Hash
    if ($actualHash -ne $manifest.sha256) { throw "Backup SHA-256 does not match its manifest" }
}
& pg_restore --clean --if-exists --exit-on-error --no-owner --no-privileges --dbname=$DatabaseUrl $resolvedBackup
if ($LASTEXITCODE -ne 0) { throw "pg_restore failed with exit code $LASTEXITCODE" }
$previousDatabaseUrl = $env:DATABASE_URL
try {
    $env:DATABASE_URL = $DatabaseUrl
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
