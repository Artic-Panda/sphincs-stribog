$ErrorActionPreference = 'Stop'
$log = "collisions-$(Get-Date -Format 'yyyyMMdd-HHmmss').txt"
$env:SPX_RUN_COLLISIONS = '1'
try {
    Get-Date -Format o | Tee-Object -FilePath $log
    go version | Tee-Object -FilePath $log -Append
    git rev-parse HEAD | Tee-Object -FilePath $log -Append
    Get-FileHash tweakable/collision_research_test.go -Algorithm SHA256 | Format-List | Out-String | Tee-Object -FilePath $log -Append
    go test -count=1 -timeout 30m -v -run '^TestResearchTruncatedCollisions$' ./tweakable 2>&1 | Tee-Object -FilePath $log -Append
    if ($LASTEXITCODE -ne 0) { throw 'Collision experiment failed' }
} finally { Remove-Item Env:SPX_RUN_COLLISIONS -ErrorAction SilentlyContinue }
Write-Host "Log: $((Join-Path $PWD $log))"
