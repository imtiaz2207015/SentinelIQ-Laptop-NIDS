<#
.SYNOPSIS
    Builds standalone Windows executables (SentinelIQ-Enforcer.exe and SentinelIQ-Tray.exe)
    using PyInstaller so SentinelIQ can be distributed without requiring Python on target PCs.

.EXAMPLE
    .\build_windows_exe.ps1
#>
$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoDir = Split-Path -Parent $ScriptDir
$VenvPython = Join-Path $RepoDir "venv\Scripts\python.exe"
$PythonExe = if (Test-Path $VenvPython) { $VenvPython } else { "python" }
$DistDir = Join-Path $ScriptDir "dist_exe"

Write-Host "[*] Checking PyInstaller..." -ForegroundColor Cyan
& $PythonExe -m pip show pyinstaller *> $null
if ($LASTEXITCODE -ne 0) {
    Write-Host "[*] Installing PyInstaller into project environment..." -ForegroundColor Yellow
    & $PythonExe -m pip install pyinstaller
}

Push-Location $ScriptDir
try {
    Write-Host "[*] Building SentinelIQ-Enforcer.exe..." -ForegroundColor Cyan
    & $PythonExe -m PyInstaller --onefile --clean --name "SentinelIQ-Enforcer" --distpath $DistDir "windows_enforcer.py"

    Write-Host "[*] Building SentinelIQ-Tray.exe (windowless)..." -ForegroundColor Cyan
    & $PythonExe -m PyInstaller --onefile --noconsole --clean --name "SentinelIQ-Tray" --distpath $DistDir "tray_monitor.py"

    Write-Host ""
    Write-Host "[+] Build complete! Executables saved to:" -ForegroundColor Green
    Write-Host "    $DistDir\SentinelIQ-Enforcer.exe"
    Write-Host "    $DistDir\SentinelIQ-Tray.exe"
}
finally {
    Pop-Location
}
