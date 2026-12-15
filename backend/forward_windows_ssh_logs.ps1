<#
.SYNOPSIS
    Forward Windows OpenSSH Server authentication events to Splunk.
.DESCRIPTION
    Monitors the Windows Event Log 'OpenSSH/Operational' for failed and accepted
    SSH authentication events and streams them via TCP to Splunk's active port 5514
    (index: ssh_live, sourcetype: linux_secure).
.EXAMPLE
    .\forward_windows_ssh_logs.ps1 -Continuous
.EXAMPLE
    .\forward_windows_ssh_logs.ps1 -Once
#>

[CmdletBinding()]
param(
    [switch]$Continuous = $false,
    [switch]$Once = $false,
    [int]$IntervalSeconds = 2,
    [string]$SplunkHost = "127.0.0.1",
    [int]$SplunkPort = 5514,
    [string]$StateFile = "C:\SSHBruteForceProject\auth_log_forwarder_state.json"
)

$ErrorActionPreference = "Continue"

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "  SSH Sentinel: Windows OpenSSH -> Splunk Log Forwarder  " -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "Splunk Target:  ${SplunkHost}:${SplunkPort} (index: ssh_live)" -ForegroundColor White
Write-Host "State File:     $StateFile" -ForegroundColor White
Write-Host "Source Log:     OpenSSH/Operational" -ForegroundColor White
Write-Host "==========================================================`n" -ForegroundColor Cyan

# Load or initialize state
$state = @{ LastRecordId = 0 }
if (Test-Path -LiteralPath $StateFile) {
    try {
        $loadedState = Get-Content -LiteralPath $StateFile -Raw | ConvertFrom-Json
        if ($null -ne $loadedState.LastRecordId) {
            $state.LastRecordId = [long]$loadedState.LastRecordId
        }
    } catch {
        Write-Warning "Could not parse state file; starting from recent events."
    }
}

function Send-SyslogLine {
    param([string]$Line)

    $client = $null
    $stream = $null
    try {
        $client = New-Object System.Net.Sockets.TcpClient
        $client.Connect($SplunkHost, $SplunkPort)
        $stream = $client.GetStream()
        $bytes = [System.Text.Encoding]::UTF8.GetBytes("$Line`n")
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush()
        return $true
    }
    catch {
        Write-Warning "Could not send log to Splunk (${SplunkHost}:${SplunkPort}): $_"
        return $false
    }
    finally {
        if ($null -ne $stream) { $stream.Dispose() }
        if ($null -ne $client) { $client.Dispose() }
    }
}

function Process-OpenSSHEvents {
    # Verify OpenSSH/Operational log exists
    $logMeta = Get-WinEvent -ListLog "OpenSSH/Operational" -ErrorAction SilentlyContinue
    if ($null -eq $logMeta) {
        Write-Warning "Event log 'OpenSSH/Operational' not found. Ensure OpenSSH Server is installed and started."
        return 0
    }

    if ($logMeta.RecordCount -eq 0) {
        return 0
    }

    $lastId = [long]$state.LastRecordId

    # Query events newer than last processed RecordId
    $filter = @{
        LogName = "OpenSSH/Operational"
    }

    try {
        $events = Get-WinEvent -FilterHashtable $filter -ErrorAction Stop |
                  Sort-Object RecordId
    }
    catch {
        return 0
    }

    if ($lastId -eq 0 -and $events.Count -gt 0) {
        # First time initialization: initialize bookmark at current event to avoid replaying old historical logs
        $state.LastRecordId = $events[-1].RecordId
        $state | ConvertTo-Json | Set-Content -LiteralPath $StateFile -Encoding UTF8
        Write-Host "[+] Initialized log bookmark at Record ID: $($state.LastRecordId)" -ForegroundColor Green
        return 0
    }

    $newEvents = $events | Where-Object { $_.RecordId -gt $lastId }
    $forwardedCount = 0

    foreach ($evt in $newEvents) {
        $msg = $evt.Message
        if ([string]::IsNullOrWhiteSpace($msg)) { continue }

        # Check for authentication relevant patterns
        if ($msg -match "Failed password" -or $msg -match "Accepted password" -or $msg -match "Invalid user" -or $msg -match "Failed none") {
            $timestamp = $evt.TimeCreated.ToString("MMM dd HH:mm:ss")
            $procId = $evt.ProcessId
            if (-not $procId) { $procId = 0 }

            # Format in standard syslog OpenSSH format matching Splunk sourcetype linux_secure
            $cleanMsg = $msg.Trim() -replace "\r?\n", " "
            $syslogLine = "$timestamp $env:COMPUTERNAME sshd[$procId]: $cleanMsg"

            $sent = Send-SyslogLine -Line $syslogLine
            if ($sent) {
                $forwardedCount++
                Write-Host "[$($evt.TimeCreated.ToString('HH:mm:ss'))] Forwarded: $cleanMsg" -ForegroundColor Yellow
            }
        }

        if ($evt.RecordId -gt $state.LastRecordId) {
            $state.LastRecordId = $evt.RecordId
        }
    }

    if ($newEvents.Count -gt 0) {
        $state | ConvertTo-Json | Set-Content -LiteralPath $StateFile -Encoding UTF8
    }

    return $forwardedCount
}

# Run mode
if ($Continuous -or (-not $Once)) {
    Write-Host "[*] Log forwarder running continuously. Polling every $IntervalSeconds second(s)... (Press Ctrl+C to stop)" -ForegroundColor Green
    while ($true) {
        $count = Process-OpenSSHEvents
        Start-Sleep -Seconds $IntervalSeconds
    }
} else {
    Write-Host "[*] Running single log forwarding pass..." -ForegroundColor Cyan
    $count = Process-OpenSSHEvents
    Write-Host "[+] Finished single pass. Forwarded $count event(s)." -ForegroundColor Green
}
