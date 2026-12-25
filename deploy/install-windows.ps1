<#
.SYNOPSIS
    Automated build & setup script for Rusk Proxy on Windows.
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\deploy\install-windows.ps1
#>

param(
    [string]$InstallDir = "C:\RuskProxy",
    [switch]$ConfigureFirewall = $false
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ProjectDir = Split-Path -Parent $ScriptDir

Write-Host "==> [1/4] Checking Rust toolchain..." -ForegroundColor Cyan
if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    $env:Path = "$env:USERPROFILE\.cargo\bin;$env:Path"
}
if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    if (Get-Command winget -ErrorAction SilentlyContinue) {
        Write-Host "    Installing Rust via winget..."
        winget install --id Rustlang.Rustup -e --accept-source-agreements --accept-package-agreements
    } else {
        Write-Host "    Downloading rustup-init.exe..."
        $tmp = "$env:TEMP\rustup-init.exe"
        Invoke-WebRequest -Uri "https://win.rustup.rs/x86_64" -OutFile $tmp
        Start-Process -FilePath $tmp -ArgumentList "-y" -Wait
        Remove-Item $tmp -Force
    }
    $env:Path = "$env:USERPROFILE\.cargo\bin;$env:Path"
}

Write-Host "==> [2/4] Building Rusk Proxy (release)..." -ForegroundColor Cyan
Set-Location $ProjectDir
cargo build --release

Write-Host "==> [3/4] Installing to $InstallDir..." -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path "$InstallDir\data\acme" | Out-Null
Copy-Item -Force "$ProjectDir\target\release\rusk-proxy.exe" "$InstallDir\rusk-proxy.exe"

if (-not (Test-Path "$InstallDir\config.toml")) {
    Copy-Item "$ProjectDir\config.toml" "$InstallDir\config.toml"
}

$StartBat = @"
@echo off
cd /d "%~dp0"
echo Starting Rusk Proxy...
rusk-proxy.exe --config config.toml
pause
"@
Set-Content -Path "$InstallDir\start.bat" -Value $StartBat -Encoding ASCII

if ($ConfigureFirewall) {
    Write-Host "==> Configuring Windows Firewall rules (8080/tcp, 8443/tcp+udp)..." -ForegroundColor Cyan
    New-NetFirewallRule -DisplayName "Rusk Proxy HTTP (8080)" -Direction Inbound -Protocol TCP -LocalPort 8080 -Action Allow -ErrorAction SilentlyContinue | Out-Null
    New-NetFirewallRule -DisplayName "Rusk Proxy HTTPS/H2 (8443)" -Direction Inbound -Protocol TCP -LocalPort 8443 -Action Allow -ErrorAction SilentlyContinue | Out-Null
    New-NetFirewallRule -DisplayName "Rusk Proxy HTTP/3 QUIC (8443)" -Direction Inbound -Protocol UDP -LocalPort 8443 -Action Allow -ErrorAction SilentlyContinue | Out-Null
}

Write-Host "==> [4/4] Done!" -ForegroundColor Green
Write-Host "    Binary : $InstallDir\rusk-proxy.exe"
Write-Host "    Config : $InstallDir\config.toml"
Write-Host "    Start  : $InstallDir\start.bat"
Write-Host "    Validate: $InstallDir\rusk-proxy.exe --config $InstallDir\config.toml --validate"
