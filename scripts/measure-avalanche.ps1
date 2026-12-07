$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot -Parent)
New-Item -ItemType Directory -Force profiles/final | Out-Null
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$log = "profiles/final/avalanche-$stamp.txt"
"Date: $(Get-Date -Format o)" | Tee-Object -FilePath $log
go version | Tee-Object -FilePath $log -Append
git rev-parse HEAD | Tee-Object -FilePath $log -Append
git status --short | Tee-Object -FilePath $log -Append
Get-FileHash tweakable/avalanche_final_test.go | Out-String | Tee-Object -FilePath $log -Append
go vet ./tweakable
if ($LASTEXITCODE -ne 0) { throw 'go vet failed' }
$old = $env:SPX_RUN_AVALANCHE
$env:SPX_RUN_AVALANCHE = '1'
try {
    go test ./tweakable -run '^TestFinalAvalanche$' -v -count=1 -cpu=8 -timeout=15m |
        Tee-Object -FilePath $log -Append
    if ($LASTEXITCODE -ne 0) { throw 'Avalanche test failed' }
    if (-not (Select-String -Path $log -SimpleMatch 'AvalancheExperimentComplete=PASS' -Quiet)) {
        throw 'Missing experiment completion marker'
    }
}
finally {
    if ($null -eq $old) { Remove-Item Env:SPX_RUN_AVALANCHE -ErrorAction SilentlyContinue }
    else { $env:SPX_RUN_AVALANCHE = $old }
}
Write-Host "Results saved to: $log"
