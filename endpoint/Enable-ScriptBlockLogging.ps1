<#
.SYNOPSIS
  Turns on PowerShell Script Block Logging (event 4104) on this PC.

.DESCRIPTION
  Writes the same registry policy that Group Policy sets under
  "Administrative Templates > Windows Components > Windows PowerShell >
  Turn on PowerShell Script Block Logging". Windows 11 Home has no gpedit,
  so the registry is the way to do it. Run from an elevated PowerShell.

  The Wazuh agent then forwards event 4104 from the
  Microsoft-Windows-PowerShell/Operational log (configured centrally in
  wazuh/shared/default/agent.conf).

  Use -Disable to turn it back off.
#>
[CmdletBinding(SupportsShouldProcess)]
param([switch]$Disable)

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this from an elevated (Administrator) PowerShell.'
}

$key = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'

if ($Disable) {
    if ($PSCmdlet.ShouldProcess($key, 'Remove Script Block Logging policy')) {
        Remove-Item -Path $key -Recurse -ErrorAction SilentlyContinue
        Write-Output 'Script Block Logging policy removed.'
    }
    return
}

if ($PSCmdlet.ShouldProcess($key, 'Enable Script Block Logging')) {
    New-Item -Path $key -Force | Out-Null
    Set-ItemProperty -Path $key -Name EnableScriptBlockLogging -Value 1 -Type DWord
    # Invocation start/stop logging (4105/4106) is very noisy, keep it off.
    Set-ItemProperty -Path $key -Name EnableScriptBlockInvocationLogging -Value 0 -Type DWord

    # Make the log big enough that bursts are not lost before the agent reads them (64 MB).
    wevtutil sl 'Microsoft-Windows-PowerShell/Operational' /ms:67108864

    Write-Output 'Script Block Logging enabled. Test it with:'
    Write-Output "  powershell -NoProfile -Command `"Write-Output 'homesoc 4104 test'`""
    Write-Output "  Get-WinEvent -LogName 'Microsoft-Windows-PowerShell/Operational' -MaxEvents 5 | Where-Object Id -eq 4104"
}
