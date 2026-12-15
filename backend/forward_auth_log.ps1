<#
.SYNOPSIS
    Legacy forwarder wrapper - delegates to forward_windows_ssh_logs.ps1.
#>
param(
    [switch]$Continuous = $false,
    [switch]$Once = $false
)

Write-Host "[MIGRATED] Ubuntu auth.log forwarder has been replaced with Windows OpenSSH log forwarder." -ForegroundColor Cyan
& "$PSScriptRoot\forward_windows_ssh_logs.ps1" @PSBoundParameters
