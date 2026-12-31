# MIT AND LicenseRef-MITNC-1.0
# Copyright (c) 2026 scriptk1d
$ErrorActionPreference = "Stop"

$ExpectedVersion = "2.4.2-beta.5"

if (-not (Test-Path "go.mod")) {
    Write-Error "go.mod not found in $(Get-Location). Run this script from the myterm root directory."
    exit 1
}

if (Test-Path "myterm\go.mod") {
    Write-Warning "Nested extraction detected at $(Get-Location)\myterm\go.mod!"
    Write-Warning "You extracted myterm_full_source.zip inside an existing myterm\ directory."
    Write-Warning "Extract the zip to a clean folder or parent directory before building."
    exit 2
}

if (Test-Path "myterm.exe") {
    Write-Host "Removing stale binary: myterm.exe"
    Remove-Item -Force "myterm.exe"
}

Write-Host "Generating Windows PE version info, icon & UAC manifest resources..."
$env:CGO_ENABLED = "0"
go run ./scripts/gen_winres.go -version "$ExpectedVersion"
if ($LASTEXITCODE -ne 0) {
    Write-Error "gen_winres.go failed with exit code $LASTEXITCODE"
    exit $LASTEXITCODE
}

Write-Host "Building myterm v$ExpectedVersion (CGO_ENABLED=0)..."
go build -trimpath -ldflags="-H=windowsgui -X myterm/pkg/workbench.AppVersion=$ExpectedVersion" -o myterm.exe .
if ($LASTEXITCODE -ne 0) {
    Write-Error "go build failed with exit code $LASTEXITCODE"
    exit $LASTEXITCODE
}

Write-Host "Built myterm v$ExpectedVersion successfully -> $(Get-Location)\myterm.exe"
