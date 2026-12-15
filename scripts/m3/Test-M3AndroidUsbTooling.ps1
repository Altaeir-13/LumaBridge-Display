# SPDX-License-Identifier: Apache-2.0
<#
.SYNOPSIS
    Deterministic offline unit tests for M3.5 Android USB interface detection and ADB tunnel scripts.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$findScript = Join-Path $scriptDir "Find-LumaBridgeUsbAndroidInterface.ps1"
$adbScript = Join-Path $scriptDir "Invoke-M3AndroidAdbTunnel.ps1"

$testsRun = 0
$failures = 0

function Assert-True {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) {
        throw "Assertion failed: $Message"
    }
}

function Run-TestCase {
    param([string]$Name, [scriptblock]$Body)
    $script:testsRun++
    try {
        & $Body
        Write-Host "[PASS] $Name"
    } catch {
        $script:failures++
        Write-Host "[FAIL] $Name :: $($_.Exception.Message)"
    }
}

$tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("lb-m3-usb-test-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null

try {
    Run-TestCase "FindUsbDetectsRndisAndIgnoresWifi" {
        $mockPath = Join-Path $tmpDir "adapters.json"
        @(
            @{
                InterfaceAlias = "Wi-Fi"
                InterfaceDescription = "Intel(R) Wi-Fi 6"
                IPv4Address = "192.168.1.50"
                PrefixLength = 24
                Status = "Up"
            },
            @{
                InterfaceAlias = "Ethernet 4"
                InterfaceDescription = "Remote NDIS based Internet Sharing Device"
                IPv4Address = "192.168.42.129"
                PrefixLength = 24
                Status = "Up"
            }
        ) | ConvertTo-Json | Set-Content -LiteralPath $mockPath -Encoding UTF8

        $json = & $findScript -MockAdaptersJsonPath $mockPath | Out-String | ConvertFrom-Json
        Assert-True ($json.usb_tethering_detected -eq $true) "expected usb_tethering_detected=true"
        Assert-True ($json.interface_count -eq 1) "expected 1 interface, got $($json.interface_count)"
        Assert-True ($json.recommended_host_ip -eq "192.168.42.129") "unexpected IP $($json.recommended_host_ip)"
    }

    Run-TestCase "FindUsbReturnsFalseWhenNoUsbAdapterUp" {
        $mockPath = Join-Path $tmpDir "no-usb.json"
        @(
            @{
                InterfaceAlias = "Ethernet"
                InterfaceDescription = "Realtek PCIe GbE Family Controller"
                IPv4Address = "10.0.0.15"
                PrefixLength = 24
                Status = "Up"
            }
        ) | ConvertTo-Json | Set-Content -LiteralPath $mockPath -Encoding UTF8

        $json = & $findScript -MockAdaptersJsonPath $mockPath | Out-String | ConvertFrom-Json
        Assert-True ($json.usb_tethering_detected -eq $false) "expected usb_tethering_detected=false"
        Assert-True ($json.interface_count -eq 0) "expected 0 interfaces"
        Assert-True ($null -eq $json.recommended_host_ip) "expected null recommended_host_ip"
    }

    Run-TestCase "AdbTunnelRejectsQuicTransports" {
        $threw = $false
        try {
            $null = & $adbScript -Transport "quic-datagram" -DryRun -MockAdbDevicesOutput "List of devices attached`nABC123 device"
        } catch {
            $threw = $true
        }
        Assert-True $threw "expected quic-datagram to be rejected for ADB tunnel"
    }

    Run-TestCase "AdbTunnelDryRunGeneratesForwardAndClearCommands" {
        $mockOut = "List of devices attached`nRZ8N12345 device product:dm3q model:SM_S918B`n"
        $fwd = & $adbScript -Transport "tcp-tls" -PairPort 42421 -OpPort 42422 -DryRun -MockAdbDevicesOutput $mockOut | Out-String | ConvertFrom-Json
        Assert-True ($fwd.serial -eq "RZ8N12345") "unexpected serial $($fwd.serial)"
        Assert-True ($fwd.pair_endpoint -eq "127.0.0.1:42421") "unexpected pair_endpoint"
        Assert-True ($fwd.commands.Count -eq 2) "expected 2 forward commands"

        $clr = & $adbScript -Transport "tcp-tls" -PairPort 42421 -OpPort 42422 -Clear -DryRun -MockAdbDevicesOutput $mockOut | Out-String | ConvertFrom-Json
        Assert-True ($clr.mode -eq "clear") "expected clear mode"
    }

    Run-TestCase "AdbTunnelRejectsDuplicatePorts" {
        $threw = $false
        try {
            $null = & $adbScript -Transport "tcp-tls" -PairPort 42421 -OpPort 42421 -DryRun -MockAdbDevicesOutput "List of devices attached`nABC123 device"
        } catch {
            $threw = $true
        }
        Assert-True $threw "expected duplicate PairPort/OpPort to be rejected"
    }

    Run-TestCase "AdbTunnelRejectsUnauthorizedAndSelectsSerial" {
        $threw = $false
        try {
            $null = & $adbScript -Transport "tcp-tls" -DryRun -MockAdbDevicesOutput "List of devices attached`nABC123 unauthorized"
        } catch {
            $threw = $true
        }
        Assert-True $threw "expected unauthorized device to be rejected"

        $selected = & $adbScript -Transport "tcp-tls" -Serial "DEV2" -DryRun -MockAdbDevicesOutput "List of devices attached`nDEV1 device`nDEV2 device" | Out-String | ConvertFrom-Json
        Assert-True ($selected.serial -eq "DEV2") "expected DEV2 serial"
    }

    Run-TestCase "FindUsbWritesUtf8NoBomJsonOutPathAndFiltersApipa" {
        $mockPath = Join-Path $tmpDir "apipa.json"
        $outPath = Join-Path $tmpDir "usb-out.json"
        @(
            @{
                InterfaceAlias = "Ethernet 5"
                InterfaceDescription = "USB NCM Network Adapter"
                IPv4Address = "169.254.10.20"
                PrefixLength = 16
                Status = "Up"
            },
            @{
                InterfaceAlias = "Ethernet 6"
                InterfaceDescription = "Remote NDIS Compatible Device"
                IPv4Address = "192.168.42.99"
                PrefixLength = 24
                Status = "Up"
            }
        ) | ConvertTo-Json | Set-Content -LiteralPath $mockPath -Encoding UTF8

        $null = & $findScript -MockAdaptersJsonPath $mockPath -JsonOutPath $outPath
        $bytes = [System.IO.File]::ReadAllBytes($outPath)
        Assert-True ($bytes.Length -gt 0 -and $bytes[0] -ne 0xEF) "expected UTF-8 without BOM"
        $parsed = [System.IO.File]::ReadAllText($outPath) | ConvertFrom-Json
        Assert-True ($parsed.interface_count -eq 1) "expected APIPA 169.254.* filtered out"
        Assert-True ($parsed.recommended_host_ip -eq "192.168.42.99") "expected 192.168.42.99"
    }
} finally {
    Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host ("Summary: {0} tests run, {1} assertion failures." -f $testsRun, $failures)
if ($failures -gt 0) {
    exit 1
}
