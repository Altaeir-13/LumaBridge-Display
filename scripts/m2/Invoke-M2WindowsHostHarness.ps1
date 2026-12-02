# SPDX-License-Identifier: Apache-2.0
<#
.SYNOPSIS
    Integrated M2 Windows Host Diagnostic & Launch Harness (PowerShell 5.1).
.DESCRIPTION
    Performs read-only pre-flight checks (driver ROOT\DISPLAY\0000, IPC pipe,
    route/ARP to Linux receiver, UTC timestamp, w32time state, binary SHA-256
    traceability verification) without altering system services, firewall, BCD,
    or sending raw probes to live receiver ports. Enforces mandatory 64-hex
    PeerDeviceId (CLI or interactive prompt), interactive console stdin (no PIN
    in CLI args, env vars, or logs), full M2 GPU+NVENC campaign flags, and
    correlated LUMABRIDGE_CORRELATION_ID + LUMABRIDGE_DIAG_LOG_PATH diagnostics.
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

    [Parameter(ParameterSetName = 'Run')]
    [string]$PeerDeviceId = '',

    [Parameter(ParameterSetName = 'Run')]
    [Parameter(ParameterSetName = 'Preflight')]
    [string]$CorrelationId = '',

    [Parameter(ParameterSetName = 'Run')]
    [ValidateRange(1000, 3600000)]
    [int]$DurationMs = 15000,

    [Parameter(ParameterSetName = 'Run')]
    [ValidateRange(1000000, 100000000)]
    [int]$NvencBitrateBps = 15000000,

    [Parameter(ParameterSetName = 'Run')]
    [Parameter(ParameterSetName = 'Preflight')]
    [string]$PipePath = '\\.\pipe\LumaBridgeFrameIpc_v1',

    [Parameter(ParameterSetName = 'Run')]
    [Parameter(ParameterSetName = 'Preflight')]
    [string]$HostExe = '',

    [Parameter(ParameterSetName = 'Run')]
    [Parameter(ParameterSetName = 'Preflight')]
    [string]$ExpectedHostExeSha256 = '',

    [Parameter(ParameterSetName = 'Run')]
    [Parameter(ParameterSetName = 'Preflight')]
    [string]$ExpectedFfiDllSha256 = '',

    [Parameter(ParameterSetName = 'Run')]
    [Parameter(ParameterSetName = 'Preflight')]
    [string]$ExpectedCommitSha = '',

    [Parameter(ParameterSetName = 'Run')]
    [Parameter(ParameterSetName = 'Preflight')]
    [string]$ArtifactManifestPath = '',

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

function Assert-M2ArtifactHashes {
    param(
        [Parameter(Mandatory = $true)][string]$ActualHostExeSha256,
        [Parameter(Mandatory = $true)][string]$ActualFfiDllSha256,
        [string]$ExpectedHostExeSha256 = '',
        [string]$ExpectedFfiDllSha256 = '',
        [string]$ExpectedCommitSha = '',
        [string]$ArtifactManifestPath = ''
    )

    $manifestCommit = ''
    $manifestHost = ''
    $manifestDll = ''
    if (-not [string]::IsNullOrWhiteSpace($ArtifactManifestPath)) {
        if (-not (Test-Path -LiteralPath $ArtifactManifestPath -PathType Leaf)) {
            throw ("Artifact manifest not found: '{0}'." -f $ArtifactManifestPath)
        }
        $manifest = Get-Content -LiteralPath $ArtifactManifestPath -Raw | ConvertFrom-Json
        if ($null -eq $manifest) {
            throw ("Failed to parse artifact manifest JSON: '{0}'." -f $ArtifactManifestPath)
        }
        $manifestCommit = [string]$manifest.commit_sha
        $manifestHost = [string]$manifest.host_exe_sha256
        $manifestDll = [string]$manifest.ffi_dll_sha256
    }

    $finalCommit = if (-not [string]::IsNullOrWhiteSpace($ExpectedCommitSha)) { $ExpectedCommitSha.Trim() } else { $manifestCommit.Trim() }
    $finalHost = if (-not [string]::IsNullOrWhiteSpace($ExpectedHostExeSha256)) { $ExpectedHostExeSha256.Trim() } else { $manifestHost.Trim() }
    $finalDll = if (-not [string]::IsNullOrWhiteSpace($ExpectedFfiDllSha256)) { $ExpectedFfiDllSha256.Trim() } else { $manifestDll.Trim() }

    if (-not [string]::IsNullOrWhiteSpace($ExpectedCommitSha) -and -not [string]::IsNullOrWhiteSpace($manifestCommit) -and
        ($ExpectedCommitSha.Trim().ToLowerInvariant() -ne $manifestCommit.Trim().ToLowerInvariant())) {
        throw ("ExpectedCommitSha '{0}' mismatches manifest commit_sha '{1}'." -f $ExpectedCommitSha, $manifestCommit)
    }
    if (-not [string]::IsNullOrWhiteSpace($finalCommit) -and $finalCommit -notmatch '^[0-9a-fA-F]{40}$') {
        throw ("ExpectedCommitSha '{0}' must be a 40-hex Git SHA." -f $finalCommit)
    }

    $verified = $false
    if (-not [string]::IsNullOrWhiteSpace($finalHost)) {
        if ($finalHost -notmatch '^[0-9a-fA-F]{64}$') {
            throw ("Invalid ExpectedHostExeSha256 '{0}': must be 64 hex chars." -f $finalHost)
        }
        if ($ActualHostExeSha256.ToUpperInvariant() -ne $finalHost.ToUpperInvariant()) {
            throw ("Host EXE SHA-256 mismatch: expected={0} actual={1}." -f $finalHost.ToUpperInvariant(), $ActualHostExeSha256.ToUpperInvariant())
        }
        $verified = $true
    }
    if (-not [string]::IsNullOrWhiteSpace($finalDll)) {
        if ($finalDll -notmatch '^[0-9a-fA-F]{64}$') {
            throw ("Invalid ExpectedFfiDllSha256 '{0}': must be 64 hex chars." -f $finalDll)
        }
        if ($ActualFfiDllSha256.ToUpperInvariant() -ne $finalDll.ToUpperInvariant()) {
            throw ("FFI DLL SHA-256 mismatch: expected={0} actual={1}." -f $finalDll.ToUpperInvariant(), $ActualFfiDllSha256.ToUpperInvariant())
        }
        $verified = $true
    }
    if (-not [string]::IsNullOrWhiteSpace($ArtifactManifestPath) -and
        ([string]::IsNullOrWhiteSpace($finalHost) -or [string]::IsNullOrWhiteSpace($finalDll))) {
        throw 'Artifact manifest must supply both host_exe_sha256 and ffi_dll_sha256.'
    }

    return [pscustomobject]@{
        ExpectedCommitSha     = $finalCommit.ToLowerInvariant()
        ExpectedHostExeSha256 = $finalHost.ToUpperInvariant()
        ExpectedFfiDllSha256  = $finalDll.ToUpperInvariant()
        ArtifactHashesVerified = $verified
    }
}

function Build-M2HostArguments {
    param(
        [Parameter(Mandatory = $true)][string]$RemoteIp,
        [Parameter(Mandatory = $true)][int]$PairPort,
        [Parameter(Mandatory = $true)][int]$OpPort,
        [Parameter(Mandatory = $true)][string]$Transport,
        [Parameter(Mandatory = $true)][string]$PeerDeviceIdHex,
        [Parameter(Mandatory = $true)][string]$JsonSummaryPath,
        [string]$PipePath = '\\.\pipe\LumaBridgeFrameIpc_v1',
        [int]$DurationMs = 15000,
        [int]$NvencBitrateBps = 15000000
    )
    $validatedIp = Assert-M2Ipv4Address -IpText $RemoteIp
    $ports = Resolve-M2HostPorts -PairPort $PairPort -OpPort $OpPort
    $pinnedHex = Assert-M2PeerDeviceId -Value $PeerDeviceIdHex
    if ([string]::IsNullOrWhiteSpace($PipePath)) {
        throw 'PipePath cannot be empty.'
    }
    if ([string]::IsNullOrWhiteSpace($JsonSummaryPath)) {
        throw 'JsonSummaryPath cannot be empty.'
    }
    if ($DurationMs -lt 1000 -or $DurationMs -gt 3600000) {
        throw ("DurationMs ({0}) must be in 1000..3600000." -f $DurationMs)
    }
    if ($NvencBitrateBps -lt 1000000 -or $NvencBitrateBps -gt 100000000) {
        throw ("NvencBitrateBps ({0}) must be in 1000000..100000000." -f $NvencBitrateBps)
    }
    return @(
        '--pipe', $PipePath,
        '--transport', 'gpu',
        '--require-gpu-shared',
        '--nvenc',
        '--require-nvenc',
        '--nvenc-bitrate-bps', [string]$NvencBitrateBps,
        '--duration-ms', [string]$DurationMs,
        '--duration-counts-connected',
        '--json-summary', $JsonSummaryPath,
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

    $pinnedDeviceId = ''
    $corrInput = $CorrelationId
    if (-not $PreflightOnly) {
        Assert-M2InteractivePinBoundary
        if ([string]::IsNullOrWhiteSpace($PeerDeviceId)) {
            $PeerDeviceId = Read-Host 'Enter Linux receiver Device ID (64 hex)'
        }
        $pinnedDeviceId = Assert-M2PeerDeviceId -Value $PeerDeviceId
        if ([string]::IsNullOrWhiteSpace($corrInput)) {
            $corrInput = Read-Host 'Enter CorrelationId from Linux harness (leave blank to auto-generate)'
        }
    }
    $resolvedCorrId = Resolve-M2CorrelationId -Value $corrInput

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
        $attemptTag = ([guid]::NewGuid().ToString('N')).Substring(0, 8)
        $ReportDir = Join-Path $env:TEMP ("lumabridge-m2-host-{0}-{1}" -f $utcTag, $attemptTag)
    }
    New-Item -Path $ReportDir -ItemType Directory -Force | Out-Null

    $pnp = Get-PnpDevice -InstanceId 'ROOT\DISPLAY\0000' -ErrorAction SilentlyContinue |
        Select-Object -First 1 Status, Problem, FriendlyName
    $pipeReady = Test-Path $PipePath
    $route = Find-NetRoute -RemoteIPAddress $validatedRemoteIp -ErrorAction SilentlyContinue |
        Select-Object -First 1 InterfaceAlias, IPAddress, NextHop
    $neigh = Get-NetNeighbor -IPAddress $validatedRemoteIp -ErrorAction SilentlyContinue |
        Select-Object -First 1 InterfaceAlias, LinkLayerAddress, State
    $w32 = Get-Service -Name 'w32time' -ErrorAction SilentlyContinue |
        Select-Object Name, Status, StartType

    $hostHash = (Get-FileHash -LiteralPath $resolvedHostExe -Algorithm SHA256).Hash
    $dllHash = (Get-FileHash -LiteralPath $ffiDll -Algorithm SHA256).Hash
    $hashCheck = Assert-M2ArtifactHashes `
        -ActualHostExeSha256 $hostHash `
        -ActualFfiDllSha256 $dllHash `
        -ExpectedHostExeSha256 $ExpectedHostExeSha256 `
        -ExpectedFfiDllSha256 $ExpectedFfiDllSha256 `
        -ExpectedCommitSha $ExpectedCommitSha `
        -ArtifactManifestPath $ArtifactManifestPath

    $utcNow = [System.DateTimeOffset]::UtcNow
    $jsonSummaryPath = Join-Path $ReportDir 'host-summary.json'

    $preflight = [ordered]@{
        correlation_id           = $resolvedCorrId
        utc_iso                  = $utcNow.ToString('o')
        utc_unix                 = $utcNow.ToUnixTimeSeconds()
        remote_ip                = $validatedRemoteIp
        pair_port                = $resolvedPorts.PairPort
        op_port                  = $resolvedPorts.OpPort
        transport                = $Transport
        peer_device_id           = $pinnedDeviceId
        pipe_path                = $PipePath
        duration_ms              = $DurationMs
        nvenc_bitrate_bps        = $NvencBitrateBps
        json_summary_path        = $jsonSummaryPath
        driver_status            = if ($pnp) { [string]$pnp.Status } else { 'Missing' }
        driver_problem           = if ($pnp) { [string]$pnp.Problem } else { 'Missing' }
        ipc_pipe_ready           = [bool]$pipeReady
        local_iface              = if ($route) { [string]$route.InterfaceAlias } else { '' }
        local_ip                 = if ($route) { [string]$route.IPAddress } else { '' }
        arp_state                = if ($neigh) { [string]$neigh.State } else { 'Unresolved' }
        w32time_status           = if ($w32) { [string]$w32.Status } else { 'Unknown' }
        host_exe_sha256          = $hostHash
        ffi_dll_sha256           = $dllHash
        expected_commit_sha      = $hashCheck.ExpectedCommitSha
        expected_host_exe_sha256 = $hashCheck.ExpectedHostExeSha256
        expected_ffi_dll_sha256  = $hashCheck.ExpectedFfiDllSha256
        artifact_hashes_verified = $hashCheck.ArtifactHashesVerified
    }

    $preflightPath = Join-Path $ReportDir 'host-preflight.json'
    ($preflight | ConvertTo-Json -Depth 4) | Set-Content -LiteralPath $preflightPath -Encoding UTF8

    Write-Host ("[M2-HOST-HARNESS] Corr={0} UTC={1} Unix={2} LocalIP={3} -> Remote={4} Pair={5} Op={6} Transport={7}" -f `
        $resolvedCorrId, $preflight.utc_iso, $preflight.utc_unix, $preflight.local_ip, $validatedRemoteIp, $resolvedPorts.PairPort, $resolvedPorts.OpPort, $Transport)
    Write-Host ("[M2-HOST-HARNESS] Driver={0}/{1} Pipe={2} ARP={3} w32time={4} ArtifactVerified={5}" -f `
        $preflight.driver_status, $preflight.driver_problem, $preflight.ipc_pipe_ready, $preflight.arp_state, $preflight.w32time_status, $preflight.artifact_hashes_verified)
    Write-Host ("[M2-HOST-HARNESS] ReportDir={0}" -f $ReportDir)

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
        -PeerDeviceIdHex $pinnedDeviceId `
        -JsonSummaryPath $jsonSummaryPath `
        -PipePath $PipePath `
        -DurationMs $DurationMs `
        -NvencBitrateBps $NvencBitrateBps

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

    Write-Host ("[M2-HOST-HARNESS] Host ExitCode={0} | JsonSummary={1}" -f $rc, $jsonSummaryPath)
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
