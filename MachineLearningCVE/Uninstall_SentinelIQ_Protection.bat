@echo off
setlocal
title SentinelIQ Laptop Protection Uninstaller

:: Auto-elevate to Administrator (Windows UAC prompt)
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting Administrator permission to uninstall SentinelIQ Laptop Protection...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

echo.
echo ============================================================
echo   SentinelIQ Laptop Protection - Uninstaller
echo ============================================================
echo.

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install_laptop_service.ps1" -Uninstall
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0start_laptop_nids.ps1" -Cleanup
echo.
pause
