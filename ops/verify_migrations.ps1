$ErrorActionPreference = "Stop"
alembic current
alembic check
if ($LASTEXITCODE -ne 0) { throw "Alembic reports pending model changes" }
Write-Output "Migration verification passed"
