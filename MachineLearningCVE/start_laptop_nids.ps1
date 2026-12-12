<#
.SYNOPSIS
    Starts SentinelIQ Live Sensor + Windows Defender Firewall Enforcer directly on this Windows laptop.

.EXAMPLE
    .\start_laptop_nids.ps1 -SensorKey "sk_your_key_here"
    .\start_laptop_nids.ps1 -SensorKey "sk_your_key_here" -DryRun
    .\start_laptop_nids.ps1 -Cleanup
#>
param(
    [string]$SensorKey = $env:SENSOR_KEY,
    [string]$ServerUrl = "http://127.0.0.1:8088",
    [string]$Interface = $env:SNIFF_IFACE,
    [switch]$DryRun,
    [switch]$Cleanup,
    [switch]$Status
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$VenvPython = Join-Path (Split-Path -Parent $ScriptDir) "venv\Scripts\python.exe"
$PythonExe = if (Test-Path $VenvPython) { $VenvPython } else { "python" }

# Check Administrator privileges
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)

if ($Status) {
    Push-Location $ScriptDir
    & $PythonExe windows_enforcer.py --status
    Pop-Location
    exit $LASTEXITCODE
}

if ($Cleanup) {
    if (-not $isAdmin -and -not $DryRun) {
        Write-Host "[!] Run PowerShell as Administrator to remove Windows Firewall rules." -ForegroundColor Yellow
        exit 1
    }
    $env:DRY_RUN = if ($DryRun) { "1" } else { "0" }
    Push-Location $ScriptDir
    & $PythonExe windows_enforcer.py --cleanup
    Pop-Location
    exit $LASTEXITCODE
}

if (-not $SensorKey) {
    $envFile = Join-Path $ScriptDir ".laptop_sensor.env"
    if (Test-Path $envFile) {
        foreach ($line in Get-Content $envFile) {
            if ($line -match '^SENSOR_KEY=(.+)$') { $SensorKey = $Matches[1].Trim() }
            if ($line -match '^SERVER_URL=(.+)$') { $ServerUrl = $Matches[1].Trim() }
        }
    }
}
if (-not $SensorKey) {
    $SensorKey = (Read-Host "Paste your SENSOR_KEY (from Settings -> Network Sensor)").Trim()
}
if (-not $SensorKey) {
    Write-Host "[!] SENSOR_KEY is required." -ForegroundColor Red
    exit 1
}

if (-not $isAdmin -and -not $DryRun) {
    Write-Host "[!] Not running as Administrator - switching firewall enforcer to DRY_RUN=1." -ForegroundColor Yellow
    Write-Host "    To enforce real Windows Firewall blocks, right-click PowerShell -> 'Run as Administrator'." -ForegroundColor Yellow
    $DryRun = $true
}

$env:SENSOR_KEY = $SensorKey
$env:SERVER_URL = $ServerUrl.TrimEnd("/")
$env:PLATFORM_URL = $env:SERVER_URL
$env:HEARTBEAT_INTERVAL = "10"
$env:POLL_INTERVAL = "5"
$env:DRY_RUN = if ($DryRun) { "1" } else { "0" }
if ($Interface) {
    $env:SNIFF_IFACE = $Interface
}

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  SentinelIQ Windows Laptop Protection" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  Platform URL : $($env:SERVER_URL)"
Write-Host "  Firewall Mode: $(if ($DryRun) { 'DRY_RUN (logging only)' } else { 'LIVE Windows Defender Firewall' })"
if ($Interface) { Write-Host "  Interface    : $Interface" }
Write-Host "  Press Ctrl+C to stop both Sensor and Firewall Enforcer."
Write-Host ""

Push-Location $ScriptDir
$enforcerProc = $null
try {
    # Start Windows Firewall enforcer in the background
    $enforcerProc = Start-Process -FilePath $PythonExe `
        -ArgumentList "windows_enforcer.py" `
        -WorkingDirectory $ScriptDir `
        -NoNewWindow `
        -PassThru

    Write-Host "[+] Windows Firewall Enforcer started (PID $($enforcerProc.Id))" -ForegroundColor Green
    Write-Host "[+] Starting Live Packet Sensor (Scapy + 23-feature Random Forest)..." -ForegroundColor Green

    # Run live sensor in foreground
    & $PythonExe live_feature_extractor.py
}
finally {
    if ($enforcerProc -and -not $enforcerProc.HasExited) {
        Write-Host "`n[*] Stopping Windows Firewall Enforcer (PID $($enforcerProc.Id))..." -ForegroundColor Yellow
        Stop-Process -Id $enforcerProc.Id -Force -ErrorAction SilentlyContinue
    }
    Pop-Location
}
