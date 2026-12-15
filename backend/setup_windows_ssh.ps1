<#
.SYNOPSIS
    Setup and configure Windows OpenSSH Server as the SSH target for SSH Sentinel.
.DESCRIPTION
    1. Verifies elevated administrator privileges.
    2. Installs OpenSSH Server feature if missing.
    3. Backs up and configures sshd_config for port 22.
    4. Generates host keys if needed.
    5. Sets sshd service to Automatic startup and starts it.
    6. Ensures Windows Defender Firewall allows inbound TCP port 22.
    7. Verifies service status, port 22 listening, and displays host IPs for Android connection.
#>

[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "   SSH Sentinel: Windows OpenSSH Server Setup & Config    " -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan

# ---------------------------------------------------------------------------
# 1. Elevation check
# ---------------------------------------------------------------------------
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host "[ERROR] This script requires Administrator privileges." -ForegroundColor Red
    Write-Host "Please open an elevated PowerShell prompt (Right-click PowerShell -> 'Run as Administrator') and re-run this script." -ForegroundColor Yellow
    exit 1
}
Write-Host "[+] Verified elevated Administrator privileges." -ForegroundColor Green

# ---------------------------------------------------------------------------
# 2. Check and Install OpenSSH Server
# ---------------------------------------------------------------------------
Write-Host "`n[*] Step 1: Checking OpenSSH Server installation status..." -ForegroundColor Cyan
$serverCap = Get-WindowsCapability -Online | Where-Object { $_.Name -like "OpenSSH.Server*" }

if ($null -eq $serverCap -or $serverCap.State -ne "Installed") {
    Write-Host "[*] OpenSSH Server is not installed. Installing via WindowsCapability..." -ForegroundColor Yellow
    try {
        Add-WindowsCapability -Online -Name "OpenSSH.Server~~~~0.0.1.0"
        Write-Host "[+] OpenSSH Server installed successfully." -ForegroundColor Green
    }
    catch {
        Write-Host "[ERROR] Failed to install OpenSSH Server capability: $_" -ForegroundColor Red
        exit 1
    }
} else {
    Write-Host "[+] OpenSSH Server is already installed." -ForegroundColor Green
}

# ---------------------------------------------------------------------------
# 3. Configure sshd_config & Generate Host Keys
# ---------------------------------------------------------------------------
Write-Host "`n[*] Step 2: Configuring OpenSSH Server (sshd_config)..." -ForegroundColor Cyan
$sshDataDir = "$env:ProgramData\ssh"
$sshdConfig = "$sshDataDir\sshd_config"

if (-not (Test-Path $sshDataDir)) {
    New-Item -ItemType Directory -Path $sshDataDir -Force | Out-Null
}

# Generate host keys if not present
$sshKeygen = "$env:SystemRoot\System32\OpenSSH\ssh-keygen.exe"
if (Test-Path $sshKeygen) {
    & $sshKeygen -A 2>$null
}

if (Test-Path $sshdConfig) {
    # Create timestamped backup
    $timestamp = Get-Date -Format "yyyyMMdd-HHmmss"
    $backupPath = "$sshdConfig.bak.$timestamp"
    Copy-Item -Path $sshdConfig -Destination $backupPath -Force
    Write-Host "[+] Backed up existing config to: $backupPath" -ForegroundColor Green

    # Ensure Port 22 is explicitly configured
    $configContent = Get-Content -Path $sshdConfig -Raw
    if ($configContent -notmatch "(?m)^Port 22") {
        # If #Port 22 is present, uncomment it, or append Port 22
        if ($configContent -match "(?m)^#Port 22") {
            $configContent = $configContent -replace "(?m)^#Port 22", "Port 22"
        } else {
            $configContent = "Port 22`r`n" + $configContent
        }
        Set-Content -Path $sshdConfig -Value $configContent -Encoding UTF8
        Write-Host "[+] Configured Port 22 in sshd_config." -ForegroundColor Green
    } else {
        Write-Host "[+] Port 22 already configured in sshd_config." -ForegroundColor Green
    }
}

# ---------------------------------------------------------------------------
# 4. Configure Windows Service (sshd)
# ---------------------------------------------------------------------------
Write-Host "`n[*] Step 3: Configuring sshd service..." -ForegroundColor Cyan
Set-Service -Name sshd -StartupType "Automatic"
Write-Host "[+] Set sshd service startup type to Automatic." -ForegroundColor Green

$service = Get-Service -Name sshd
if ($service.Status -ne "Running") {
    Write-Host "[*] Starting sshd service..." -ForegroundColor Yellow
    Start-Service -Name sshd
    Start-Sleep -Seconds 2
}
$service.Refresh()
Write-Host "[+] sshd service status: $($service.Status)" -ForegroundColor Green

# ---------------------------------------------------------------------------
# 5. Configure Windows Defender Firewall for Inbound SSH (Port 22)
# ---------------------------------------------------------------------------
Write-Host "`n[*] Step 4: Configuring Windows Defender Firewall for inbound SSH (Port 22)..." -ForegroundColor Cyan
$existingRule = Get-NetFirewallRule -Name "OpenSSH-Server-In-TCP" -ErrorAction SilentlyContinue

if ($null -eq $existingRule) {
    New-NetFirewallRule -Name "OpenSSH-Server-In-TCP" `
                        -DisplayName "OpenSSH SSH Server (sshd)" `
                        -Enabled True `
                        -Direction Inbound `
                        -Protocol TCP `
                        -Action Allow `
                        -LocalPort 22 | Out-Null
    Write-Host "[+] Created Windows Firewall rule 'OpenSSH-Server-In-TCP' for port 22." -ForegroundColor Green
} else {
    Enable-NetFirewallRule -Name "OpenSSH-Server-In-TCP" | Out-Null
    Write-Host "[+] Windows Firewall rule 'OpenSSH-Server-In-TCP' is enabled." -ForegroundColor Green
}

# ---------------------------------------------------------------------------
# 6. Verification
# ---------------------------------------------------------------------------
Write-Host "`n[*] Step 5: Verifying OpenSSH Server..." -ForegroundColor Cyan

# Check port 22
$listening = Get-NetTCPConnection -LocalPort 22 -State Listen -ErrorAction SilentlyContinue
if ($null -ne $listening) {
    Write-Host "[+] VERIFIED: Port 22 is actively listening!" -ForegroundColor Green
} else {
    Write-Host "[WARNING] Port 22 is not showing in Listen state yet. Try restarting sshd: Restart-Service sshd" -ForegroundColor Yellow
}

# Display IP addresses for Android connection
Write-Host "`n==========================================================" -ForegroundColor Cyan
Write-Host "   Windows SSH Server is Ready!                           " -ForegroundColor Green
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "To connect from your Android phone (attacker device):" -ForegroundColor White

$activeIPs = Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.InterfaceAlias -notlike "*Loopback*" -and $_.IPAddress -notlike "169.254.*" }

foreach ($ip in $activeIPs) {
    Write-Host "  -> Host IP: $($ip.IPAddress)  (Interface: $($ip.InterfaceAlias))" -ForegroundColor Cyan
}

Write-Host "`nConnection Details:" -ForegroundColor White
Write-Host "  SSH Port: 22" -ForegroundColor White
Write-Host "  Target User: $env:USERNAME (or any valid Windows user / invalid username)" -ForegroundColor White
Write-Host "  Example test command: ssh testuser@<IP_ABOVE>" -ForegroundColor Yellow
Write-Host "==========================================================`n" -ForegroundColor Cyan
