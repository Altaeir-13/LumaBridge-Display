# SPDX-License-Identifier: Apache-2.0
<#
.SYNOPSIS
    Detects Android USB Tethering (RNDIS / USB NCM / Android USB Ethernet) interfaces on Windows.
.DESCRIPTION
    Enumerates active IPv4 interfaces matching USB RNDIS/NCM/Android tethering descriptors
    so LumaBridge senders and receivers can bind or connect over USB IP transport without
    requiring Wi-Fi or ADB. Supports -MockAdaptersJsonPath for deterministic unit testing.
#>
[CmdletBinding()]
param(
    [string]$MockAdaptersJsonPath = "",
    [string]$JsonOutPath = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Test-IsAndroidUsbAdapter {
    param(
        [string]$InterfaceDescription,
        [string]$InterfaceAlias
    )
    $combined = ("{0} {1}" -f $InterfaceDescription, $InterfaceAlias).ToLowerInvariant()
    if ($combined -match "remote ndis|rndis|usb ncm|usbncm|android.*(tether|rndis|ncm|ethernet)|tether") {
        return $true
    }
    return $false
}

$candidates = @()
if (-not [string]::IsNullOrWhiteSpace($MockAdaptersJsonPath)) {
    if (-not (Test-Path -LiteralPath $MockAdaptersJsonPath)) {
        throw "MockAdaptersJsonPath not found: $MockAdaptersJsonPath"
    }
    $raw = Get-Content -LiteralPath $MockAdaptersJsonPath -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($null -ne $raw) {
        $items = if ($raw -is [System.Array]) { $raw } else { @($raw) }
        foreach ($item in $items) {
            if ($item.Status -eq "Up" -and ([string]$item.IPv4Address -notlike "169.254.*") -and (Test-IsAndroidUsbAdapter -InterfaceDescription ([string]$item.InterfaceDescription) -InterfaceAlias ([string]$item.InterfaceAlias))) {
                $candidates += [PSCustomObject]@{
                    InterfaceAlias       = [string]$item.InterfaceAlias
                    InterfaceDescription = [string]$item.InterfaceDescription
                    IPv4Address          = [string]$item.IPv4Address
                    PrefixLength         = [int]$item.PrefixLength
                }
            }
        }
    }
} else {
    $upAdapters = Get-NetAdapter | Where-Object { $_.Status -eq "Up" }
    foreach ($adapter in $upAdapters) {
        if (-not (Test-IsAndroidUsbAdapter -InterfaceDescription $adapter.InterfaceDescription -InterfaceAlias $adapter.Name)) {
            continue
        }
        $ips = Get-NetIPAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4 -ErrorAction Stop |
            Where-Object { $_.IPAddress -notlike "169.254.*" }
        foreach ($ip in $ips) {
            $candidates += [PSCustomObject]@{
                InterfaceAlias       = $adapter.Name
                InterfaceDescription = $adapter.InterfaceDescription
                IPv4Address          = $ip.IPAddress
                PrefixLength         = [int]$ip.PrefixLength
            }
        }
    }
}

$recommended = if ($candidates.Count -gt 0) { $candidates[0].IPv4Address } else { $null }
$result = [PSCustomObject]@{
    usb_tethering_detected = ($candidates.Count -gt 0)
    interface_count        = $candidates.Count
    recommended_host_ip    = $recommended
    interfaces             = $candidates
    supported_transports   = @("quic-datagram", "quic-stream", "tcp-tls")
}

$json = $result | ConvertTo-Json -Depth 5
if (-not [string]::IsNullOrWhiteSpace($JsonOutPath)) {
    $parent = Split-Path -Parent $JsonOutPath
    if (-not [string]::IsNullOrWhiteSpace($parent) -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }
    [System.IO.File]::WriteAllText($JsonOutPath, $json, [System.Text.UTF8Encoding]::new($false))
}
Write-Output $json
