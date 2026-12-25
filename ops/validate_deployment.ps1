param(
    [string]$ApiBaseUrl = "http://localhost:8000"
)

$ErrorActionPreference = "Stop"
$base = $ApiBaseUrl.TrimEnd("/")

$live = Invoke-RestMethod -Uri "$base/health/live" -Method Get
if ($live.status -ne "alive") { throw "Liveness validation failed" }

$ready = Invoke-RestMethod -Uri "$base/health/ready" -Method Get
if (-not $ready.ready) { throw "Readiness validation failed: $($ready | ConvertTo-Json -Compress)" }

$metrics = Invoke-WebRequest -Uri "$base/metrics" -Method Get
if ($metrics.StatusCode -ne 200 -or $metrics.Content -notmatch "sentinelforge_http_requests_total") { throw "Prometheus metrics validation failed" }

$openapi = Invoke-RestMethod -Uri "$base/openapi.json" -Method Get
if (-not $openapi.paths -or $openapi.paths.Count -lt 1) { throw "OpenAPI validation failed" }

Write-Output "Deployment validation passed for $base"
