@echo off
setlocal
title DCP - Local Dev Runner
cd /d "%~dp0"

echo [1/4] Stopping running DCP processes...
taskkill /f /im dcp-desktop.exe >nul 2>&1
taskkill /f /im dcp-core.exe >nul 2>&1
taskkill /f /im dcp.exe >nul 2>&1
taskkill /f /im cloudflared.exe >nul 2>&1

echo [2/4] Building Svelte 5 UI...
pushd ui
call npm run build
if errorlevel 1 (
    popd
    echo UI build failed.
    pause
    exit /b 1
)
popd

echo [3/4] Building DCP daemon (dcp-core.exe)...
cargo build --bin dcp-core
if errorlevel 1 (
    echo Cargo build failed.
    pause
    exit /b 1
)

echo [4/4] Starting DCP (UI: http://127.0.0.1:5555  DCP: http://127.0.0.1:55555/dcp)...
start "" "http://127.0.0.1:5555"
"%~dp0target\debug\dcp-core.exe" start
pause
