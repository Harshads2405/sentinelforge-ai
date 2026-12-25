$ErrorActionPreference = "Stop"
$current = (& alembic current 2>&1 | Out-String)
if ($LASTEXITCODE -ne 0) { throw "Unable to read Alembic migration state" }
if ($current -notmatch "\(head\)") { throw "Database is not at an Alembic head: $current" }
& alembic check
if ($LASTEXITCODE -ne 0) { throw "Alembic reports pending model changes" }
Write-Output "Migration verification passed"
