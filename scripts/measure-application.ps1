$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    New-Item -ItemType Directory -Force profiles/final | Out-Null
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $log = "profiles/final/application-$stamp.txt"
    "Date: $(Get-Date -Format o)" | Tee-Object -FilePath $log
    go version | Tee-Object -FilePath $log -Append
    if ($LASTEXITCODE -ne 0) { throw 'go version failed' }
    git rev-parse HEAD | Tee-Object -FilePath $log -Append
    if ($LASTEXITCODE -ne 0) { throw 'git rev-parse failed' }
    Get-FileHash internal/service/performance_final_test.go | Format-List | Out-String | Tee-Object -FilePath $log -Append
    $old = [Environment]::GetEnvironmentVariable('SPX_RUN_APP_PERF', 'Process')
    try {
        $env:SPX_RUN_APP_PERF = '1'
        go test ./internal/service -run '^TestFinalApplicationPerformance$' -v -count=1 -cpu=8 -timeout=20m 2>&1 | Tee-Object -FilePath $log -Append
        if ($LASTEXITCODE -ne 0) { throw "Application performance test failed. See $log" }
    } finally {
        [Environment]::SetEnvironmentVariable('SPX_RUN_APP_PERF', $old, 'Process')
    }
    Write-Host "Results saved to: $log"
} finally {
    Pop-Location
}
