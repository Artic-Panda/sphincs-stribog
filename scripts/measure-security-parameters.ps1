$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    New-Item -ItemType Directory -Force profiles/final | Out-Null
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $log = "profiles/final/security-parameters-$stamp.txt"
    $exe = '.\profiles\final\benchmark-security-parameters.exe'
    "Date: $(Get-Date -Format o)" | Tee-Object -FilePath $log
    go version | Tee-Object -FilePath $log -Append
    if ($LASTEXITCODE -ne 0) { throw 'go version failed' }
    git rev-parse HEAD | Tee-Object -FilePath $log -Append
    if ($LASTEXITCODE -ne 0) { throw 'git rev-parse failed' }
    git status --short | Tee-Object -FilePath $log -Append
    Get-FileHash sphincs/security_parameters_test.go | Format-List | Out-String | Tee-Object -FilePath $log -Append
    go vet ./sphincs 2>&1 | Tee-Object -FilePath $log -Append
    if ($LASTEXITCODE -ne 0) { throw 'go vet failed' }
    go test -c -o $exe ./sphincs 2>&1 | Tee-Object -FilePath $log -Append
    if ($LASTEXITCODE -ne 0) { throw 'Compilation failed' }
    & $exe '-test.run=^TestSecurityParameterProfiles$' '-test.v' '-test.cpu=8' '-test.timeout=15m' 2>&1 | Tee-Object -FilePath $log -Append
    if ($LASTEXITCODE -ne 0) { throw 'Profile correctness test failed' }
    $profiles = @('V4','V6','V7','V8')
    $ops = @('Keygen','Sign','Verify')
    for ($round=0; $round -lt 4; $round++) {
        "`n===== ROUND $($round+1) =====" | Tee-Object -FilePath $log -Append
        for ($i=0; $i -lt $profiles.Count; $i++) {
            $profile = $profiles[($i+$round)%$profiles.Count]
            for ($j=0; $j -lt $ops.Count; $j++) {
                $op = $ops[($j+$round+$i)%$ops.Count]
                $iterations=30
                if ($op -eq 'Sign') { $iterations=10 }
                "`nProfile $profile | $op" | Tee-Object -FilePath $log -Append
                & $exe '-test.run=^$' ('-test.bench=^BenchmarkSecurityProfiles$/^{0}$/^{1}$' -f $profile,$op) '-test.benchmem' ("-test.benchtime={0}x" -f $iterations) '-test.count=1' '-test.cpu=8' '-test.timeout=15m' 2>&1 | Tee-Object -FilePath $log -Append
                if ($LASTEXITCODE -ne 0) { throw "Benchmark failed: $profile $op" }
                Start-Sleep -Seconds 2
            }
        }
    }
    'ExperimentComplete=PASS' | Tee-Object -FilePath $log -Append
    Write-Host "Results saved to: $log"
} finally { Pop-Location }
