@echo off
setlocal EnableExtensions
title ANSV - An Ninh So Viet (Khoi dong 1-Click)

:: 1. Kiem tra quyen Administrator; neu chua co thi tu dong bat hop thoai UAC xin quyen
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -WorkingDirectory '%~dp0' -Verb RunAs"
    exit /b 0
)

cd /d "%~dp0"

:: 2. Tu dong kiem tra / nap cau hinh Sysmon (Event 22)
if exist "%~dp0scripts\setup_sysmon.ps1" (
    powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\setup_sysmon.ps1"
)

:: 3. Mo thang App chinh ANSV.exe (hoac .venv gui neu chua build)
if exist "%~dp0dist\ANSV\ANSV.exe" (
    start "" "%~dp0dist\ANSV\ANSV.exe"
) else if exist "%~dp0dist\PrivacyGuard\PrivacyGuard.exe" (
    start "" "%~dp0dist\PrivacyGuard\PrivacyGuard.exe"
) else if exist "%~dp0.venv\Scripts\pythonw.exe" (
    start "" "%~dp0.venv\Scripts\pythonw.exe" "%~dp0cli.py" gui
) else if exist "%~dp0.venv\Scripts\python.exe" (
    start "" "%~dp0.venv\Scripts\python.exe" "%~dp0cli.py" gui
) else (
    start "" python "%~dp0cli.py" gui
)

exit /b 0
