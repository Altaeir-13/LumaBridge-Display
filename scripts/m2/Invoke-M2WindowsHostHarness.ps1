# SPDX-License-Identifier: Apache-2.0
<#
.SYNOPSIS
    Integrated M2 Windows Host Diagnostic & Launch Harness (PowerShell 5.1).
.DESCRIPTION
    Performs read-only pre-flight checks (driver ROOT\DISPLAY\0000, IPC pipe,
    route/ARP to Linux receiver, UTC timestamp, w32time state, binary SHA-256)
    without altering system services, firewall, BCD, or sending raw probes to
    live receiver ports. Launches lumabridge-host-ffi-poc.exe with interactive
    hidden-PIN prompt and LUMABRIDGE_DIAG_LOG_PATH correlated diagnostics.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$RemoteIp,
    [ValidateRange(1024, 65534)][int]$PairPort = 42421,
    [int]$OpPort = 0,
    [ValidateSet('quic-datagram', 'quic-stream', 'tcp-tls')][string]$Transport = 'quic-datagram',
    [string]$PeerDeviceId = '',
    [string]$HostExe = '',
    [string]$ReportDir = '',
    [switch]$PreflightOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($OpPort -le 0) {
    $OpPort = $PairPort + 1
}
if ($OpPort -gt 65535) {
    throw "OpPort ($OpPort) exceeds 65535."
}
if (-not [string]::IsNullOrWhiteSpace($PeerDeviceId) -and $PeerDeviceId -notmatch '^[0-9a-fA-F]{64}$') {
    throw 'PeerDeviceId must be exactly 64 hexadecimal characters when provided.'
}

if ([string]::IsNullOrWhiteSpace($HostExe)) {
    $repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
    $candidate = Join-Path $repoRoot 'core\target\release\lumabridge-host-ffi-poc.exe'
    if (Test-Path -LiteralPath $candidate -PathType Leaf) {
        $HostExe = $candidate
    }
    else {
        throw 'Specify -HostExe pointing to the qualified Release lumabridge-host-ffi-poc.exe.'
    }
}
$resolvedHostExe = (Resolve-Path -LiteralPath $HostExe).Path
$hostDir = Split-Path -Parent $resolvedHostExe
$ffiDll = Join-Path $hostDir 'lumabridge_ffi.dll'
if (-not (Test-Path -LiteralPath $ffiDll -PathType Leaf)) {
    throw ("Sibling lumabridge_ffi.dll not found next to '{0}'." -f $resolvedHostExe)
}

if ([string]::IsNullOrWhiteSpace($ReportDir)) {
    $utcTag = [System.DateTimeOffset]::UtcNow.ToString('yyyyMMddTHHmmssZ')
    $ReportDir = Join-Path $env:TEMP ("lumabridge-m2-host-diag-$utcTag")
}
New-Item -Path $ReportDir -ItemType Directory -Force | Out-Null

$pnp = Get-PnpDevice -InstanceId 'ROOT\DISPLAY\0000' -ErrorAction SilentlyContinue |
    Select-Object -First 1 Status, Problem, FriendlyName
$pipeReady = Test-Path '\\.\pipe\LumaBridgeFrameIpc_v1'
$route = Find-NetRoute -RemoteIPAddress $RemoteIp -ErrorAction SilentlyContinue |
    Select-Object -First 1 InterfaceAlias, IPAddress, NextHop
$neigh = Get-NetNeighbor -IPAddress $RemoteIp -ErrorAction SilentlyContinue |
    Select-Object -First 1 InterfaceAlias, LinkLayerAddress, State
$w32 = Get-Service -Name 'w32time' -ErrorAction SilentlyContinue |
    Select-Object Name, Status, StartType

$hostHash = (Get-FileHash -LiteralPath $resolvedHostExe -Algorithm SHA256).Hash
$dllHash = (Get-FileHash -LiteralPath $ffiDll -Algorithm SHA256).Hash
$utcNow = [System.DateTimeOffset]::UtcNow

$preflight = [ordered]@{
    utc_iso        = $utcNow.ToString('o')
    utc_unix       = $utcNow.ToUnixTimeSeconds()
    remote_ip      = $RemoteIp
    pair_port      = $PairPort
    op_port        = $OpPort
    transport      = $Transport
    driver_status  = if ($pnp) { [string]$pnp.Status } else { 'Missing' }
    driver_problem = if ($pnp) { [string]$pnp.Problem } else { 'Missing' }
    ipc_pipe_ready = [bool]$pipeReady
    local_iface    = if ($route) { [string]$route.InterfaceAlias } else { '' }
    local_ip       = if ($route) { [string]$route.IPAddress } else { '' }
    arp_state      = if ($neigh) { [string]$neigh.State } else { 'Unresolved' }
    w32time_status = if ($w32) { [string]$w32.Status } else { 'Unknown' }
    host_exe_sha256 = $hostHash
    ffi_dll_sha256  = $dllHash
}

$preflightPath = Join-Path $ReportDir 'host-preflight.json'
($preflight | ConvertTo-Json -Depth 4) | Set-Content -LiteralPath $preflightPath -Encoding UTF8

Write-Host ("[M2-HOST-HARNESS] UTC={0} Unix={1} LocalIP={2} -> Remote={3} Pair={4} Op={5} Transport={6}" -f `
    $preflight.utc_iso, $preflight.utc_unix, $preflight.local_ip, $RemoteIp, $PairPort, $OpPort, $Transport)
Write-Host ("[M2-HOST-HARNESS] Driver={0}/{1} Pipe={2} ARP={3} w32time={4}" -f `
    $preflight.driver_status, $preflight.driver_problem, $preflight.ipc_pipe_ready, $preflight.arp_state, $preflight.w32time_status)
Write-Host ("[M2-HOST-HARNESS] Preflight saved: {0}" -f $preflightPath)

if ($preflight.driver_status -ne 'OK' -or -not $preflight.ipc_pipe_ready) {
    throw 'Virtual display driver ROOT\DISPLAY\0000 or IPC pipe is not ready.'
}

if ($PreflightOnly) {
    Write-Host '[M2-HOST-HARNESS] PreflightOnly complete.'
    exit 0
}

$diagLog = Join-Path $ReportDir 'host-diag.log'
if (Test-Path -LiteralPath $diagLog) {
    Remove-Item -LiteralPath $diagLog -Force
}

$argsList = @(
    '--lan-remote', $RemoteIp,
    '--lan-pair-port', [string]$PairPort,
    '--lan-op-port', [string]$OpPort,
    '--lan-transport', $Transport
)
if (-not [string]::IsNullOrWhiteSpace($PeerDeviceId)) {
    $argsList += @('--lan-peer-id', $PeerDeviceId.ToLowerInvariant())
}

$prevDiagEnv = $env:LUMABRIDGE_DIAG_LOG_PATH
$env:LUMABRIDGE_DIAG_LOG_PATH = $diagLog
$rc = 1
try {
    Push-Location -LiteralPath $hostDir
    & $resolvedHostExe @argsList
    $rc = $LASTEXITCODE
}
finally {
    Pop-Location
    if ($null -eq $prevDiagEnv) {
        Remove-Item Env:LUMABRIDGE_DIAG_LOG_PATH -ErrorAction SilentlyContinue
    }
    else {
        $env:LUMABRIDGE_DIAG_LOG_PATH = $prevDiagEnv
    }
}

Write-Host ("[M2-HOST-HARNESS] Host ExitCode={0}" -f $rc)
if (Test-Path -LiteralPath $diagLog -PathType Leaf) {
    Write-Host '=== [LB-FFI] Correlated Host Diagnostics ==='
    $diagLines = @(Get-Content -LiteralPath $diagLog)
    foreach ($line in $diagLines) {
        Write-Host $line
    }
    $diagMatches = @($diagLines | Where-Object { $_ -match 'category=([a-z_]+)' })
    if ($diagMatches.Count -gt 0) {
        Write-Host ("=== Diagnosis Categories Observed: {0} ===" -f ($diagMatches.Count))
    }
}
exit $rc
