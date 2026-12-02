# SPDX-License-Identifier: Apache-2.0
<#
.SYNOPSIS
    Integrated M2 Windows Host Diagnostic & Launch Harness (PowerShell 5.1).
.DESCRIPTION
    Performs read-only pre-flight checks (driver ROOT\DISPLAY\0000, IPC pipe,
    route/ARP to Linux receiver, UTC timestamp, w32time state, binary SHA-256)
    without altering system services, firewall, BCD, or sending raw probes to
    live receiver ports. Requires strict 64-hex -PeerDeviceId for physical runs,
    enforces interactive console stdin (no PIN in CLI args, env vars, or logs),
    and emits correlated LUMABRIDGE_CORRELATION_ID + LUMABRIDGE_DIAG_LOG_PATH
    diagnostics.
#>
[CmdletBinding(DefaultParameterSetName = 'Run')]
param(
    [Parameter(Mandatory = $true, ParameterSetName = 'Run')]
    [Parameter(Mandatory = $true, ParameterSetName = 'Preflight')]
    [string]$RemoteIp,

    [Parameter(ParameterSetName = 'Run')]
    [Parameter(ParameterSetName = 'Preflight')]
    [ValidateRange(1024, 65534)]
    [int]$PairPort = 42421,

    [Parameter(ParameterSetName = 'Run')]
    [Parameter(ParameterSetName = 'Preflight')]
    [int]$OpPort = 0,

    [Parameter(ParameterSetName = 'Run')]
    [Parameter(ParameterSetName = 'Preflight')]
    [ValidateSet('quic-datagram', 'quic-stream', 'tcp-tls')]
    [string]$Transport = 'quic-datagram',

    [Parameter(Mandatory = $true, ParameterSetName = 'Run')]
    [string]$PeerDeviceId,

    [Parameter(ParameterSetName = 'Run')]
    [Parameter(ParameterSetName = 'Preflight')]
    [string]$CorrelationId = '',

    [Parameter(ParameterSetName = 'Run')]
    [Parameter(ParameterSetName = 'Preflight')]
    [string]$HostExe = '',

    [Parameter(ParameterSetName = 'Run')]
    [Parameter(ParameterSetName = 'Preflight')]
    [string]$ReportDir = '',

    [Parameter(Mandatory = $true, ParameterSetName = 'Preflight')]
    [switch]$PreflightOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Assert-M2Ipv4Address {
    param([Parameter(Mandatory = $true)][string]$IpText)
    $trimmed = $IpText.Trim()
    if ([string]::IsNullOrWhiteSpace($trimmed) -or $trimmed.Contains('/')) {
        throw ("Invalid IPv4 host address '{0}': expected single IPv4 without CIDR." -f $IpText)
    }
    $parsed = $null
    if (-not [System.Net.IPAddress]::TryParse($trimmed, [ref]$parsed) -or
        $parsed.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) {
        throw ("Invalid IPv4 host address '{0}'." -f $IpText)
    }
    return $parsed.IPAddressToString
}

function Resolve-M2HostPorts {
    param(
        [Parameter(Mandatory = $true)][int]$PairPort,
        [int]$OpPort = 0
    )
    if ($PairPort -lt 1024 -or $PairPort -gt 65534) {
        throw ("PairPort ({0}) must be in 1024..65534 so OpPort fits <= 65535." -f $PairPort)
    }
    $resolvedOp = if ($OpPort -le 0) { $PairPort + 1 } else { $OpPort }
    if ($resolvedOp -lt 1024 -or $resolvedOp -gt 65535) {
        throw ("OpPort ({0}) must be in 1024..65535." -f $resolvedOp)
    }
    if ($resolvedOp -eq $PairPort) {
        throw ("OpPort ({0}) cannot equal PairPort ({1})." -f $resolvedOp, $PairPort)
    }
    return [pscustomobject]@{
        PairPort = $PairPort
        OpPort   = $resolvedOp
    }
}

function Assert-M2PeerDeviceId {
    param([AllowEmptyString()][string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) {
        throw 'PeerDeviceId is mandatory for physical M2 runs (64 hex characters).'
    }
    $trimmed = $Value.Trim()
    if ($trimmed -notmatch '^[0-9a-fA-F]{64}$') {
        throw 'PeerDeviceId must be exactly 64 hexadecimal characters.'
    }
    if ($trimmed -match '^0{64}$') {
        throw 'PeerDeviceId cannot be all zeros.'
    }
    return $trimmed.ToLowerInvariant()
}

function Resolve-M2CorrelationId {
    param([AllowEmptyString()][string]$Value = '')
    if ([string]::IsNullOrWhiteSpace($Value)) {
        $utcTag = [System.DateTimeOffset]::UtcNow.ToString('yyyyMMddTHHmmssZ')
        $randHex = ([guid]::NewGuid().ToString('N')).Substring(0, 8)
        return ("m2-{0}-{1}" -f $utcTag, $randHex)
    }
    $trimmed = $Value.Trim()
    if ($trimmed -notmatch '^[A-Za-z][A-Za-z0-9_.-]{2,47}$') {
        throw ("Invalid CorrelationId '{0}': must be 3..48 ASCII chars starting with [A-Za-z] and using only [A-Za-z0-9_.-]." -f $Value)
    }
    return $trimmed
}

function Assert-M2InteractivePinBoundary {
    param(
        [bool]$IsInputRedirected = [Console]::IsInputRedirected,
        [string]$EnvLumabridgePin = $env:LUMABRIDGE_PIN,
        [string]$EnvLbPin = $env:LB_PIN
    )
    if (-not [string]::IsNullOrEmpty($EnvLumabridgePin) -or -not [string]::IsNullOrEmpty($EnvLbPin)) {
        throw 'PIN environment variables (LUMABRIDGE_PIN / LB_PIN) are forbidden; enter the PIN only at the interactive hidden console prompt.'
    }
    if ($IsInputRedirected) {
        throw 'Interactive console stdin is required for hidden PIN entry and explicit bilateral consent; redirected stdin is rejected.'
    }
}

function Build-M2HostArguments {
    param(
        [Parameter(Mandatory = $true)][string]$RemoteIp,
        [Parameter(Mandatory = $true)][int]$PairPort,
        [Parameter(Mandatory = $true)][int]$OpPort,
        [Parameter(Mandatory = $true)][string]$Transport,
        [Parameter(Mandatory = $true)][string]$PeerDeviceIdHex
    )
    $validatedIp = Assert-M2Ipv4Address -IpText $RemoteIp
    $ports = Resolve-M2HostPorts -PairPort $PairPort -OpPort $OpPort
    $pinnedHex = Assert-M2PeerDeviceId -Value $PeerDeviceIdHex
    return @(
        '--lan-remote', $validatedIp,
        '--lan-pair-port', [string]$ports.PairPort,
        '--lan-op-port', [string]$ports.OpPort,
        '--lan-transport', $Transport,
        '--lan-peer-id', $pinnedHex
    )
}

function Get-M2DiagnosticSummary {
    param([AllowEmptyCollection()][string[]]$Lines = @())
    $diagLines = @($Lines | Where-Object { $_ -match '^\[LB-FFI\]\[DIAG\]' })
    $categories = New-Object System.Collections.Generic.List[string]
    $codes = New-Object System.Collections.Generic.List[string]
    $corrs = New-Object System.Collections.Generic.List[string]

    foreach ($line in $diagLines) {
        if ($line -match '\bcategory=([a-z0-9_]+)') {
            $categories.Add($Matches[1])
        }
        if ($line -match '\bcode=([a-z0-9_]+)') {
            $codes.Add($Matches[1])
        }
        if ($line -match '\bcorr=([A-Za-z0-9_.-]+)') {
            $corrs.Add($Matches[1])
        }
    }

    $classification = 'none'
    $note = ''
    if ($categories -contains 'network_timeout') {
        $classification = 'network_timeout_unconfirmed_cause'
        $note = 'Socket/handshake timeout observed without ICMP/RST proof; verify route/ARP and Linux firewall-cmd evidence before attributing to firewall.'
    }
    elseif ($categories -contains 'network_unreachable_or_refused') {
        $classification = 'network_unreachable_or_refused'
        $note = 'Connection refused (RST) or OS socket I/O error observed.'
    }
    elseif ($categories.Count -gt 0) {
        $classification = $categories[$categories.Count - 1]
    }

    return [pscustomobject]@{
        DiagnosticCount = $diagLines.Count
        Categories      = @($categories)
        Codes           = @($codes)
        CorrelationIds  = @($corrs | Select-Object -Unique)
        Classification  = $classification
        Note            = $note
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    $validatedRemoteIp = Assert-M2Ipv4Address -IpText $RemoteIp
    $resolvedPorts = Resolve-M2HostPorts -PairPort $PairPort -OpPort $OpPort
    $resolvedCorrId = Resolve-M2CorrelationId -Value $CorrelationId

    $pinnedDeviceId = ''
    if (-not $PreflightOnly) {
        $pinnedDeviceId = Assert-M2PeerDeviceId -Value $PeerDeviceId
        Assert-M2InteractivePinBoundary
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
    $route = Find-NetRoute -RemoteIPAddress $validatedRemoteIp -ErrorAction SilentlyContinue |
        Select-Object -First 1 InterfaceAlias, IPAddress, NextHop
    $neigh = Get-NetNeighbor -IPAddress $validatedRemoteIp -ErrorAction SilentlyContinue |
        Select-Object -First 1 InterfaceAlias, LinkLayerAddress, State
    $w32 = Get-Service -Name 'w32time' -ErrorAction SilentlyContinue |
        Select-Object Name, Status, StartType

    $hostHash = (Get-FileHash -LiteralPath $resolvedHostExe -Algorithm SHA256).Hash
    $dllHash = (Get-FileHash -LiteralPath $ffiDll -Algorithm SHA256).Hash
    $utcNow = [System.DateTimeOffset]::UtcNow

    $preflight = [ordered]@{
        correlation_id  = $resolvedCorrId
        utc_iso         = $utcNow.ToString('o')
        utc_unix        = $utcNow.ToUnixTimeSeconds()
        remote_ip       = $validatedRemoteIp
        pair_port       = $resolvedPorts.PairPort
        op_port         = $resolvedPorts.OpPort
        transport       = $Transport
        peer_device_id  = $pinnedDeviceId
        driver_status   = if ($pnp) { [string]$pnp.Status } else { 'Missing' }
        driver_problem  = if ($pnp) { [string]$pnp.Problem } else { 'Missing' }
        ipc_pipe_ready  = [bool]$pipeReady
        local_iface     = if ($route) { [string]$route.InterfaceAlias } else { '' }
        local_ip        = if ($route) { [string]$route.IPAddress } else { '' }
        arp_state       = if ($neigh) { [string]$neigh.State } else { 'Unresolved' }
        w32time_status  = if ($w32) { [string]$w32.Status } else { 'Unknown' }
        host_exe_sha256 = $hostHash
        ffi_dll_sha256  = $dllHash
    }

    $preflightPath = Join-Path $ReportDir 'host-preflight.json'
    ($preflight | ConvertTo-Json -Depth 4) | Set-Content -LiteralPath $preflightPath -Encoding UTF8

    Write-Host ("[M2-HOST-HARNESS] Corr={0} UTC={1} Unix={2} LocalIP={3} -> Remote={4} Pair={5} Op={6} Transport={7}" -f `
        $resolvedCorrId, $preflight.utc_iso, $preflight.utc_unix, $preflight.local_ip, $validatedRemoteIp, $resolvedPorts.PairPort, $resolvedPorts.OpPort, $Transport)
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

    $argsList = Build-M2HostArguments `
        -RemoteIp $validatedRemoteIp `
        -PairPort $resolvedPorts.PairPort `
        -OpPort $resolvedPorts.OpPort `
        -Transport $Transport `
        -PeerDeviceIdHex $pinnedDeviceId

    $prevDiagEnv = $env:LUMABRIDGE_DIAG_LOG_PATH
    $prevCorrEnv = $env:LUMABRIDGE_CORRELATION_ID
    $env:LUMABRIDGE_DIAG_LOG_PATH = $diagLog
    $env:LUMABRIDGE_CORRELATION_ID = $resolvedCorrId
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
        if ($null -eq $prevCorrEnv) {
            Remove-Item Env:LUMABRIDGE_CORRELATION_ID -ErrorAction SilentlyContinue
        }
        else {
            $env:LUMABRIDGE_CORRELATION_ID = $prevCorrEnv
        }
    }

    Write-Host ("[M2-HOST-HARNESS] Host ExitCode={0}" -f $rc)
    if (Test-Path -LiteralPath $diagLog -PathType Leaf) {
        Write-Host '=== [LB-FFI] Correlated Host Diagnostics ==='
        $diagLines = @(Get-Content -LiteralPath $diagLog)
        foreach ($line in $diagLines) {
            Write-Host $line
        }
        $summary = Get-M2DiagnosticSummary -Lines $diagLines
        if ($summary.DiagnosticCount -gt 0) {
            Write-Host ("=== Diagnosis Summary: count={0} classification={1} ===" -f $summary.DiagnosticCount, $summary.Classification)
            if (-not [string]::IsNullOrWhiteSpace($summary.Note)) {
                Write-Host ("[M2-HOST-HARNESS] {0}" -f $summary.Note)
            }
        }
    }
    exit $rc
}
