@echo off
setlocal
title SentinelIQ Laptop Protection Installer

:: Auto-elevate to Administrator (Windows UAC prompt)
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting Administrator permission to install SentinelIQ Laptop Protection...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

echo.
echo ============================================================
echo   SentinelIQ 24/7 Laptop Protection - 1-Click Installer
echo ============================================================
echo.

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install_laptop_service.ps1"
echo.
pause
