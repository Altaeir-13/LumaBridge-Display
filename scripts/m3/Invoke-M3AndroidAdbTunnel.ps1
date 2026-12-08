# SPDX-License-Identifier: Apache-2.0
<#
.SYNOPSIS
    Developer-only ADB port-forwarding helper for LumaBridge Android TCP+TLS sessions over USB.
.DESCRIPTION
    ADB forward/reverse tunnels TCP sockets only. Therefore, this helper strictly requires
    -Transport tcp-tls; for QUIC transports over USB, enable Android USB Tethering and use
    Find-LumaBridgeUsbAndroidInterface.ps1 instead.
#>
[CmdletBinding()]
param(
    [ValidateSet("tcp-tls", "quic-datagram", "quic-stream")]
    [string]$Transport = "tcp-tls",
    [int]$PairPort = 42421,
    [int]$OpPort = 42422,
    [string]$Serial = "",
    [switch]$Clear,
    [switch]$DryRun,
    [string]$MockAdbDevicesOutput = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ($Transport -ne "tcp-tls") {
    throw "ADB port forwarding supports TCP sockets only. Use -Transport tcp-tls with ADB, or use Android USB Tethering IP for $Transport."
}

if ($PairPort -lt 1024 -or $PairPort -gt 65535 -or $OpPort -lt 1024 -or $OpPort -gt 65535 -or $PairPort -eq $OpPort) {
    throw "PairPort and OpPort must be distinct ports in [1024, 65535] (got PairPort=$PairPort, OpPort=$OpPort)."
}

$devicesText = ""
if (-not [string]::IsNullOrWhiteSpace($MockAdbDevicesOutput)) {
    $devicesText = $MockAdbDevicesOutput
} else {
    $adb = Get-Command adb -ErrorAction SilentlyContinue
    if ($null -eq $adb) {
        throw "adb executable not found on PATH. Install Android platform-tools or use USB Tethering IP."
    }
    $prevPref = $ErrorActionPreference
    try {
        $ErrorActionPreference = "Continue"
        $devicesText = (& adb devices -l 2>&1) | Out-String
        $adbExit = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevPref
    }
    if ($adbExit -ne 0) {
        throw "adb devices -l failed with exit code ${adbExit}: $devicesText"
    }
}

$onlineDevices = @()
foreach ($line in ($devicesText -split "`r?`n")) {
    $trimmed = $line.Trim()
    if ([string]::IsNullOrWhiteSpace($trimmed) -or $trimmed.StartsWith("List of devices")) {
        continue
    }
    if ($trimmed -match '^(\S+)\s+device(\s|$)') {
        $onlineDevices += $Matches[1]
    }
}

if ($onlineDevices.Count -eq 0) {
    throw "No authorized online Android devices detected via adb devices."
}

$targetSerial = if (-not [string]::IsNullOrWhiteSpace($Serial)) {
    if ($onlineDevices -notcontains $Serial) {
        throw "Requested ADB serial '$Serial' is not online. Online devices: $($onlineDevices -join ', ')"
    }
    $Serial
} else {
    $onlineDevices[0]
}

$commands = if ($Clear) {
    @(
        @("-s", $targetSerial, "forward", "--remove", "tcp:$PairPort"),
        @("-s", $targetSerial, "forward", "--remove", "tcp:$OpPort")
    )
} else {
    @(
        @("-s", $targetSerial, "forward", "tcp:$PairPort", "tcp:$PairPort"),
        @("-s", $targetSerial, "forward", "tcp:$OpPort", "tcp:$OpPort")
    )
}

if (-not $DryRun) {
    foreach ($adbArgs in $commands) {
        & adb @adbArgs
        if ($LASTEXITCODE -ne 0) {
            throw "adb $($adbArgs -join ' ') failed with exit code $LASTEXITCODE."
        }
    }
}

[PSCustomObject]@{
    mode            = if ($Clear) { "clear" } else { "forward" }
    dry_run         = [bool]$DryRun
    transport       = $Transport
    serial          = $targetSerial
    pair_endpoint   = "127.0.0.1:$PairPort"
    op_endpoint     = "127.0.0.1:$OpPort"
    commands        = ($commands | ForEach-Object { "adb " + ($_ -join " ") })
} | ConvertTo-Json -Depth 4
