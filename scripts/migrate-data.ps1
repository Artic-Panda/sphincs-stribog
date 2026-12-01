# Run once, BEFORE launching the updated application. Close CLI/GUI first.
# The old data is copied, never deleted. No merge or overwrite is performed.
param([string]$ProjectRoot = (Join-Path $PSScriptRoot '..'))
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath $ProjectRoot).Path
if (-not $env:LOCALAPPDATA -or -not [IO.Path]::IsPathRooted($env:LOCALAPPDATA)) {
    throw 'LOCALAPPDATA is missing or is not absolute.'
}
$dest = Join-Path $env:LOCALAPPDATA 'SPX-Streebog'
$oldJournal = Join-Path $root 'logs\audit.jsonl'
$oldTrusted = Join-Path $root 'trusted'
if (Test-Path -LiteralPath ($oldJournal + '.lock')) {
    throw 'Old journal is locked. Close all SPX processes and check the lock before migrating.'
}
if (Test-Path -LiteralPath $dest) {
    throw "Destination already exists: $dest. No files changed. Do not merge journals automatically."
}
$stage = Join-Path $env:LOCALAPPDATA ('SPX-Streebog-migration-' + [Guid]::NewGuid().ToString('N'))
try {
    New-Item -ItemType Directory -Path $stage | Out-Null
    $stageLogs = Join-Path $stage 'logs'
    $stageTrusted = Join-Path $stage 'trusted'
    New-Item -ItemType Directory -Path $stageLogs | Out-Null
    New-Item -ItemType Directory -Path $stageTrusted | Out-Null
    if (Test-Path -LiteralPath $oldJournal -PathType Leaf) {
        Copy-Item -LiteralPath $oldJournal -Destination (Join-Path $stageLogs 'audit.jsonl')
    }
    if (Test-Path -LiteralPath $oldTrusted -PathType Container) {
        Get-ChildItem -LiteralPath $oldTrusted -File | Where-Object { $_.Name -cmatch '^[0-9a-f]{64}\.spxpub$' } | ForEach-Object {
            Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $stageTrusted $_.Name)
        }
    }
    # Detect a newly opened old journal. The user must keep all SPX processes closed.
    if (Test-Path -LiteralPath ($oldJournal + '.lock')) { throw 'Old journal opened during migration.' }
    # Directory.Move fails if the destination already exists. Same volume, no merge.
    [IO.Directory]::Move($stage, $dest)
    Write-Host "Data copied to $dest"
    Write-Host 'Original logs and trusted files remain in the project as backup.'
    Write-Host 'Launch the updated GUI and verify the journal chain and trusted keys.'
} finally {
    if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
}
