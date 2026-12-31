@echo off
REM MIT AND LicenseRef-MITNC-1.0
REM Copyright (c) 2026 scriptk1d
setlocal EnableDelayedExpansion

set "EXPECTED_VERSION=2.4.2-beta.4"

if not exist "go.mod" (
    echo ERROR: go.mod not found in %CD%. Run this script from the myterm root directory.
    exit /b 1
)

if exist "myterm\go.mod" (
    echo WARNING: Nested extraction detected at %CD%\myterm\go.mod!
    echo WARNING: You extracted myterm_full_source.zip inside an existing myterm\ directory.
    echo WARNING: Extract the zip to a clean folder or parent directory before building.
    exit /b 2
)

if exist "myterm.exe" (
    echo Removing stale binary: myterm.exe
    del /f /q "myterm.exe"
    if exist "myterm.exe" (
        echo ERROR: Could not delete myterm.exe. Close any running myterm window first.
        exit /b 1
    )
)

echo Generating Windows PE resources...
set "CGO_ENABLED=0"
go run ./scripts/gen_winres.go -version "%EXPECTED_VERSION%"
if errorlevel 1 (
    echo ERROR: gen_winres.go failed.
    exit /b %ERRORLEVEL%
)
echo Building myterm v%EXPECTED_VERSION% (CGO_ENABLED=0)...
go build -trimpath -ldflags="-H=windowsgui -X myterm/pkg/workbench.AppVersion=%EXPECTED_VERSION%" -o myterm.exe .
if errorlevel 1 (
    echo ERROR: go build failed.
    exit /b %ERRORLEVEL%
)

echo Built myterm v%EXPECTED_VERSION% successfully -^> %CD%\myterm.exe
endlocal
