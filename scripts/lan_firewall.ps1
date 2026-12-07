<#
  lan_firewall.ps1 - open / close the dashboard HTTPS port for the LOCAL network.
  Needs Administrator (Windows asks with a UAC prompt). Changes ONLY what is listed:

    open   : [optional] set the given Wi-Fi network profile to Private
             + inbound allow rule "RDF Dashboard HTTPS (LAN)": TCP <Port>, Private profile only,
               remote addresses = local subnet only, program = the Python that runs serve_lan.py
    close  : removes that rule (the network profile is left as it is)
    status : shows the rule and the network profiles (no admin needed)

    powershell -ExecutionPolicy Bypass -File scripts\lan_firewall.ps1 open -Network "Kormesem 2"
    powershell -ExecutionPolicy Bypass -File scripts\lan_firewall.ps1 close
#>
param(
    [Parameter(Mandatory = $true)][ValidateSet("open", "close", "status")][string]$Action,
    [string]$Network = "",
    [int]$Port = 8443,
    [string]$Python = ""
)
$ErrorActionPreference = "Stop"
$RuleName = "RDF Dashboard HTTPS (LAN)"
$log = Join-Path (Split-Path -Parent $PSScriptRoot) "instance\lan_firewall.log"

function Write-Log($msg) {
    Write-Host $msg
    Add-Content -Path $log -Value "$(Get-Date -Format s) $msg" -Encoding utf8
}

if ($Action -eq "status") {
    Get-NetFirewallRule -DisplayName $RuleName -ErrorAction SilentlyContinue |
        Select-Object DisplayName, Enabled, Profile, Direction, Action | Format-List
    Get-NetConnectionProfile | Select-Object InterfaceAlias, Name, NetworkCategory | Format-Table
    exit 0
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
           ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw "Run as Administrator (Windows will show a UAC prompt)." }

try {
    if ($Action -eq "close") {
        Remove-NetFirewallRule -DisplayName $RuleName -ErrorAction SilentlyContinue
        Write-Log "closed: removed firewall rule '$RuleName'"
        exit 0
    }
    if ($Network) {
        $p = Get-NetConnectionProfile | Where-Object Name -eq $Network
        if (-not $p) { throw "Network '$Network' is not connected." }
        if ($p.NetworkCategory -ne "Private") {
            Set-NetConnectionProfile -InterfaceIndex $p.InterfaceIndex -NetworkCategory Private
            Write-Log "network '$Network' ($($p.InterfaceAlias)) set from $($p.NetworkCategory) to Private"
        }
    }
    Remove-NetFirewallRule -DisplayName $RuleName -ErrorAction SilentlyContinue
    $rule = @{ DisplayName = $RuleName; Direction = "Inbound"; Action = "Allow"; Protocol = "TCP";
               LocalPort = $Port; Profile = "Private"; RemoteAddress = "LocalSubnet";
               Description = "Ransomware Defense dashboard over HTTPS for devices on the home network. Remove: scripts\lan_firewall.ps1 close" }
    if ($Python) { $rule.Program = $Python }
    New-NetFirewallRule @rule | Out-Null
    Write-Log "opened: rule '$RuleName' TCP $Port, Private profile, LocalSubnet, program=$Python"
} catch {
    Write-Log "ERROR: $($_.Exception.Message)"
    exit 1
}
