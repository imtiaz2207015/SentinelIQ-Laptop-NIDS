<#
.SYNOPSIS
    Installs (or uninstalls) SentinelIQ Laptop Protection as a 24/7 Windows Startup Scheduled Task
    running silently in the background with Administrator privileges (no terminal window needed).

.EXAMPLE
    # Run PowerShell as Administrator:
    .\install_laptop_service.ps1 -SensorKey "sk_your_key_here"
    .\install_laptop_service.ps1 -Uninstall
#>
param(
    [string]$SensorKey = $env:SENSOR_KEY,
    [string]$ServerUrl = "http://127.0.0.1:8088",
    [switch]$Uninstall
)

$ErrorActionPreference = "Stop"
$TaskName = "SentinelIQ-Laptop-Protection"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$EnvFile = Join-Path $ScriptDir ".laptop_sensor.env"
$Launcher = Join-Path $ScriptDir "start_laptop_nids.ps1"

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)
if (-not $isAdmin) {
    Write-Host "[!] Please right-click PowerShell -> 'Run as Administrator' and run this script again." -ForegroundColor Red
    exit 1
}

if ($Uninstall) {
    $existing = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($existing) {
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        Write-Host "[+] Removed scheduled task '$TaskName'." -ForegroundColor Green
    } else {
        Write-Host "[*] Scheduled task '$TaskName' is not installed." -ForegroundColor Yellow
    }
    $startupLnk = Join-Path ([Environment]::GetFolderPath("Startup")) "SentinelIQ Tray.lnk"
    if (Test-Path $startupLnk) {
        Remove-Item -LiteralPath $startupLnk -Force -ErrorAction SilentlyContinue
        Write-Host "[+] Removed Windows Startup tray shortcut." -ForegroundColor Green
    }
    exit 0
}

if (-not $SensorKey -and (Test-Path $EnvFile)) {
    foreach ($line in Get-Content $EnvFile) {
        if ($line -match '^SENSOR_KEY=(.+)$') {
            $SensorKey = $Matches[1].Trim()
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

# Save config locally (gitignored) so the key is not exposed in task arguments
@(
    "SENSOR_KEY=$SensorKey"
    "SERVER_URL=$($ServerUrl.TrimEnd('/'))"
) | Set-Content -Path $EnvFile -Encoding UTF8

# Restrict .laptop_sensor.env permissions to current user + Administrators + SYSTEM
icacls $EnvFile /inheritance:r /grant:r "$($env:USERNAME):(R,W)" "Administrators:(F)" "SYSTEM:(F)" | Out-Null

# Auto-bootstrap Python venv + dependencies on fresh clones
$RepoDir = Split-Path -Parent $ScriptDir
$VenvDir = Join-Path $RepoDir "venv"
$VenvPython = Join-Path $VenvDir "Scripts\python.exe"
$ReqFile = Join-Path $ScriptDir "requirements.txt"
if (-not (Test-Path $VenvPython)) {
    Write-Host "[*] First-time setup: creating Python virtual environment..." -ForegroundColor Cyan
    python -m venv $VenvDir
    if (Test-Path $ReqFile) {
        Write-Host "[*] Installing sensor and tray dependencies..." -ForegroundColor Cyan
        & $VenvPython -m pip install --upgrade pip | Out-Null
        & $VenvPython -m pip install -r $ReqFile
    }
}

$action = New-ScheduledTaskAction `
    -Execute "powershell.exe" `
    -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$Launcher`"" `
    -WorkingDirectory $ScriptDir

$triggerBoot = New-ScheduledTaskTrigger -AtStartup
$triggerBoot.Delay = "PT25S"
$triggerLogon = New-ScheduledTaskTrigger -AtLogOn

$principal = New-ScheduledTaskPrincipal `
    -UserId "SYSTEM" `
    -LogonType ServiceAccount `
    -RunLevel Highest

$settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -StartWhenAvailable `
    -ExecutionTimeLimit (New-TimeSpan -Days 0) `
    -RestartCount 3 `
    -RestartInterval (New-TimeSpan -Minutes 1) `
    -MultipleInstances IgnoreNew

Register-ScheduledTask `
    -TaskName $TaskName `
    -Action $action `
    -Trigger @($triggerBoot, $triggerLogon) `
    -Principal $principal `
    -Settings $settings `
    -Description "SentinelIQ 24/7 Laptop Intrusion Detection Sensor & Windows Defender Firewall Enforcer" `
    -Force | Out-Null

Start-ScheduledTask -TaskName $TaskName
Start-Sleep -Seconds 3
$info = Get-ScheduledTask -TaskName $TaskName

# Register Windows Startup shortcut for the System Tray Shield icon
$trayVbs = Join-Path $ScriptDir "Start_SentinelIQ_Tray.vbs"
if (Test-Path $trayVbs) {
    try {
        $startupDir = [Environment]::GetFolderPath("Startup")
        $lnkPath = Join-Path $startupDir "SentinelIQ Tray.lnk"
        $wsh = New-Object -ComObject WScript.Shell
        $sc = $wsh.CreateShortcut($lnkPath)
        $sc.TargetPath = "wscript.exe"
        $sc.Arguments = "`"$trayVbs`""
        $sc.WorkingDirectory = $ScriptDir
        $sc.Description = "SentinelIQ Laptop Protection System Tray"
        $sc.Save()
        Start-Process "wscript.exe" -ArgumentList "`"$trayVbs`"" -ErrorAction SilentlyContinue
        Write-Host "[+] System Tray Shield icon enabled (starts automatically at logon)." -ForegroundColor Green
    } catch {
        Write-Host "[*] Skipped Startup tray shortcut: $($_.Exception.Message)" -ForegroundColor Yellow
    }
}

Write-Host ""
Write-Host "[+] Installed & started '$TaskName' (State: $($info.State))" -ForegroundColor Green
Write-Host "    Your laptop is now protected 24/7 in the background - even after reboots!" -ForegroundColor Cyan
Write-Host "    Check status anytime : .\start_laptop_nids.ps1 -Status"
Write-Host "    Uninstall anytime    : .\install_laptop_service.ps1 -Uninstall"
