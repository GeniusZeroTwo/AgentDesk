$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent $PSScriptRoot
Set-Location $RootDir

$Version = "0.1.2"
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
cd /d "%~dp0"
echo ====================================================
echo   ZeroTwo Headless Controlled Agent (Auto Mode)
echo   - Port 19020 + P2P Rendezvous: AUTO-ENABLED
echo   - Login Auto-Start: AUTO-REGISTERED
echo   - Ticket auto-copied to clipboard!
echo   (Tip: Opening ZeroTwo.exe also starts this automatically!)
echo ====================================================
"%~dp0zerotwo-daemon.exe"
pause
"@ | Set-Content -Encoding ASCII (Join-Path $StageDir "start-headless-agent.bat")

$ZipOut = Join-Path $ReleaseRoot "ZeroTwo-$Version-windows-x64.zip"
if (Test-Path $ZipOut) { Remove-Item -Force $ZipOut }
Write-Host "==> [2/2] Creating $ZipOut ..."
Compress-Archive -Path "$StageDir\*" -DestinationPath $ZipOut -Force
Write-Host "==> Windows packaging complete: $ZipOut"
