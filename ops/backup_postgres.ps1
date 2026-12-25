param(
    [Parameter(Mandatory=$true)][string]$DatabaseUrl,
    [Parameter(Mandatory=$true)][string]$OutputDirectory
)

$ErrorActionPreference = "Stop"
if (-not (Get-Command pg_dump -ErrorAction SilentlyContinue)) { throw "pg_dump is required" }
New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null
$resolvedOutputDirectory = (Resolve-Path -LiteralPath $OutputDirectory).Path
$stamp = Get-Date -Format "yyyyMMdd-HHmmss"
$target = Join-Path $resolvedOutputDirectory "sentinelforge-$stamp.dump"
& pg_dump --format=custom --no-owner --no-privileges --file=$target $DatabaseUrl
if ($LASTEXITCODE -ne 0) { throw "pg_dump failed with exit code $LASTEXITCODE" }
if (-not (Test-Path -LiteralPath $target)) { throw "Backup file was not created" }
if (-not (Get-Command pg_restore -ErrorAction SilentlyContinue)) { throw "pg_restore is required to validate the custom-format backup" }
& pg_restore --list $target *> $null
if ($LASTEXITCODE -ne 0) { throw "pg_restore could not read the backup archive" }
$hash = (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash
$manifest = [PSCustomObject]@{
    backup_file = (Split-Path -Leaf $target)
    sha256 = $hash
    created_at_utc = (Get-Date).ToUniversalTime().ToString("o")
    format = "postgresql-custom"
}
$manifestPath = "$target.sha256.json"
$manifest | ConvertTo-Json | Set-Content -LiteralPath $manifestPath -Encoding UTF8
Write-Output "Created and validated PostgreSQL backup: $target"
Write-Output "Wrote backup manifest: $manifestPath"
