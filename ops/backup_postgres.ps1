param(
    [Parameter(Mandatory=$true)][string]$DatabaseUrl,
    [Parameter(Mandatory=$true)][string]$OutputDirectory
)

$ErrorActionPreference = "Stop"
if (-not (Get-Command pg_dump -ErrorAction SilentlyContinue)) { throw "pg_dump is required" }
New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null
$stamp = Get-Date -Format "yyyyMMdd-HHmmss"
$target = Join-Path (Resolve-Path $OutputDirectory) "sentinelforge-$stamp.dump"
pg_dump --format=custom --no-owner --no-privileges --file=$target $DatabaseUrl
if (-not (Test-Path -LiteralPath $target)) { throw "Backup file was not created" }
Write-Output "Created PostgreSQL backup: $target"
