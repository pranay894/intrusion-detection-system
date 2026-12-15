@echo off
:: Self-elevate to Administrator using PowerShell
>nul 2>&1 "%SYSTEMROOT%\system32\cacls.exe" "%SYSTEMROOT%\system32\config\system"
if '%errorlevel%' NEQ '0' (
    echo [*] Requesting Administrator elevation...
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

:: Running with Administrator privileges
title SSH Sentinel - Response Agent [ADMIN]
cd /d "C:\SSHBruteForceProject"
echo ======================================================================
echo    SSH Sentinel - Response Agent (Elevated as Administrator)
echo ======================================================================
echo [*] Activated .venv environment
call .venv\Scripts\activate.bat
echo [*] Starting Agent on port 9000...
python agent\agent.py
pause
