@echo off
title SSH Sentinel Launcher
echo ==============================================================
echo        Starting SSH Sentinel Project Components...
echo ==============================================================
echo NOTE: Run this launcher as Administrator so the Agent
echo       can create and delete Windows Defender Firewall rules!
echo ==============================================================
echo.

:: 1. Start Agent (Port 9000)
echo [*] Starting Response Agent on port 9000...
start "SSH Sentinel - Response Agent (Port 9000)" cmd /k "cd /d C:\SSHBruteForceProject && call .venv\Scripts\activate.bat && python agent\agent.py"

:: 2. Start Backend API (Port 8001)
echo [*] Starting Backend API on port 8001...
start "SSH Sentinel - Backend API (Port 8001)" cmd /k "cd /d C:\SSHBruteForceProject && call .venv\Scripts\activate.bat && uvicorn app.main:app --host 127.0.0.1 --port 8001 --reload"

:: 3. Start Log Forwarder
echo [*] Starting Windows SSH Log Forwarder to Splunk...
start "SSH Sentinel - Log Forwarder" cmd /k "cd /d C:\SSHBruteForceProject && powershell -NoProfile -ExecutionPolicy Bypass -File .\forward_windows_ssh_logs.ps1 -Continuous"

:: 4. Start Frontend Dashboard (Port 5173)
echo [*] Starting React Frontend Dashboard...
start "SSH Sentinel - Frontend Dashboard (Port 5173)" cmd /k "cd /d "C:\Users\Pranay\OneDrive\Desktop\network security\NS PROJECT\frontend" && npm run dev"

echo.
echo ==============================================================
echo  All 4 components launched in separate windows!
echo  Dashboard: http://localhost:5173
echo ==============================================================
timeout /t 5
