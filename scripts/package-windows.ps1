$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent $PSScriptRoot
Set-Location $RootDir

$Version = "0.1.0"
Write-Host "==> [1/2] Building Windows x64 release binaries..."
cargo build --release -p zerotwo-daemon -p zerotwo-cli -p zerotwo-controller-gui

$ReleaseRoot = Join-Path $RootDir "release"
$StageDir = Join-Path $ReleaseRoot "windows-x64"
if (Test-Path $StageDir) { Remove-Item -Recurse -Force $StageDir }
New-Item -ItemType Directory -Force -Path $StageDir | Out-Null

Copy-Item "target\release\zerotwo-gui.exe" (Join-Path $StageDir "ZeroTwo.exe")
Copy-Item "target\release\zerotwo-daemon.exe" (Join-Path $StageDir "zerotwo-daemon.exe")
Copy-Item "target\release\zerotwo-cli.exe" (Join-Path $StageDir "zerotwo-cli.exe")

@"
@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo ====================================================
echo   ZeroTwo Controlled-Side Agent (QUIC P2P + MCP)
echo   Emergency Stop Shortcut: Ctrl + Alt + Esc
echo ====================================================
"%~dp0zerotwo-daemon.exe" --port 19020 --rendezvous
pause
"@ | Set-Content -Encoding UTF8 (Join-Path $StageDir "启动被控端Agent.bat")

$ZipOut = Join-Path $ReleaseRoot "ZeroTwo-$Version-windows-x64.zip"
if (Test-Path $ZipOut) { Remove-Item -Force $ZipOut }
Write-Host "==> [2/2] Creating $ZipOut ..."
Compress-Archive -Path "$StageDir\*" -DestinationPath $ZipOut -Force
Write-Host "==> Windows packaging complete: $ZipOut"
