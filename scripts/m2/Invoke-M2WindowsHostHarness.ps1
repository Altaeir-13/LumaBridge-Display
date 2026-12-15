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
    [Parameter(ParameterSetName = 'Preflight')]
    [ValidateRange(1000, 3600000)]
    [int]$DurationMs = 15000,

    [Parameter(ParameterSetName = 'Run')]
    [Parameter(ParameterSetName = 'Preflight')]
    [ValidateSet('Normal', 'Qualification')]
    [string]$Mode = 'Normal',

    [Parameter(ParameterSetName = 'Run')]
    [Parameter(ParameterSetName = 'Preflight')]
    [ValidateSet('15s', '60s', 'Custom')]
    [string]$QualificationProfile = '15s',

    [Parameter(ParameterSetName = 'Run')]
    [Parameter(ParameterSetName = 'Preflight')]
    [ValidateRange(0, 7680)]
    [int]$RequireWidth = 0,

    [Parameter(ParameterSetName = 'Run')]
    [Parameter(ParameterSetName = 'Preflight')]
    [ValidateRange(0, 4320)]
    [int]$RequireHeight = 0,

    [Parameter(ParameterSetName = 'Run')]
    [Parameter(ParameterSetName = 'Preflight')]
    [ValidateRange(0, 1000000)]
    [int]$MinFrames = 0,

    [Parameter(ParameterSetName = 'Run')]
    [Parameter(ParameterSetName = 'Preflight')]
    [ValidateRange(0, 1000000)]
    [int]$MinNvencEncodedFrames = 0,

    [Parameter(ParameterSetName = 'Run')]
    [Parameter(ParameterSetName = 'Preflight')]
    [ValidateRange(1, 120)]
    [int]$StimulusFps = 60,

    [Parameter(ParameterSetName = 'Run')]
    [Parameter(ParameterSetName = 'Preflight')]
    [string]$StimulusDisplay = '',

    [Parameter(ParameterSetName = 'Run')]
    [ValidateRange(1000000, 100000000)]
    [int]$NvencBitrateBps = 15000000,

    [Parameter(ParameterSetName = 'Run')]
    [Parameter(ParameterSetName = 'Preflight')]
    [ValidateRange(0, 3590000)]
    [int]$ProtectedBlankAtMs = 0,

    [Parameter(ParameterSetName = 'Run')]
    [Parameter(ParameterSetName = 'Preflight')]
    [ValidateRange(250, 10000)]
    [int]$ProtectedBlankHoldMs = 1500,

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
    [ValidateSet('extend', 'mirror')]
    [string]$SourceMode = 'extend',

    [Parameter(ParameterSetName = 'Run')]
    [Parameter(ParameterSetName = 'Preflight')]
    [ValidateRange(0, 16)]
    [int]$MirrorMonitor = 0,

    [Parameter(ParameterSetName = 'Run')]
    [Parameter(ParameterSetName = 'Preflight')]
    [string]$MirrorWindowHwnd = '',

    [Parameter(ParameterSetName = 'Run')]
    [Parameter(ParameterSetName = 'Preflight')]
    [ValidateSet('nvenc', 'mf-hw', 'auto')]
    [string]$EncoderBackend = 'nvenc',

    [Parameter(ParameterSetName = 'Run')]
    [Parameter(ParameterSetName = 'Preflight')]
    [ValidateRange(0, 1000000)]
    [int]$MinHardwareEncodedFrames = 0,

    [Parameter(ParameterSetName = 'Run')]
    [Parameter(ParameterSetName = 'Preflight')]
    [ValidateSet('h264', 'hevc')]
    [string]$Codec = 'h264',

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

function Resolve-M2HostExecutionProfile {
    param(
        [ValidateSet('Normal', 'Qualification')][string]$Mode = 'Normal',
        [ValidateSet('15s', '60s', 'Custom')][string]$QualificationProfile = '15s',
        [int]$DurationMs = 15000,
        [bool]$HasExplicitDurationMs = $false,
        [int]$RequireWidth = 0,
        [int]$RequireHeight = 0,
        [int]$MinFrames = 0,
        [int]$MinNvencEncodedFrames = 0,
        [int]$StimulusFps = 60,
        [string]$StimulusDisplay = '',
        [int]$ProtectedBlankAtMs = 0,
        [int]$ProtectedBlankHoldMs = 1500
    )

    if ($StimulusFps -lt 1 -or $StimulusFps -gt 120) {
        throw ("StimulusFps ({0}) must be in 1..120." -f $StimulusFps)
    }
    if ($ProtectedBlankAtMs -ne 0 -and ($ProtectedBlankAtMs -lt 1000 -or $ProtectedBlankAtMs -gt 3590000)) {
        throw ("ProtectedBlankAtMs ({0}) must be 0 or in 1000..3590000." -f $ProtectedBlankAtMs)
    }
    if ($ProtectedBlankHoldMs -lt 250 -or $ProtectedBlankHoldMs -gt 10000) {
        throw ("ProtectedBlankHoldMs ({0}) must be in 250..10000." -f $ProtectedBlankHoldMs)
    }
    if (($RequireWidth -gt 0 -and $RequireHeight -eq 0) -or ($RequireWidth -eq 0 -and $RequireHeight -gt 0)) {
        throw 'RequireWidth and RequireHeight must both be specified together.'
    }
    if ($RequireWidth -gt 0 -and ($RequireWidth -lt 320 -or $RequireWidth -gt 7680 -or $RequireHeight -lt 240 -or $RequireHeight -gt 4320)) {
        throw ("Resolution {0}x{1} is outside supported bounds (320x240..7680x4320)." -f $RequireWidth, $RequireHeight)
    }

    $resolvedDurationMs = if ($Mode -eq 'Qualification') {
        switch ($QualificationProfile) {
            '15s' {
                if ($HasExplicitDurationMs -and $DurationMs -ne 15000) {
                    throw ("QualificationProfile '15s' conflicts with -DurationMs {0}." -f $DurationMs)
                }
                15000
            }
            '60s' {
                if ($HasExplicitDurationMs -and $DurationMs -ne 60000) {
                    throw ("QualificationProfile '60s' conflicts with -DurationMs {0}." -f $DurationMs)
                }
                60000
            }
            'Custom' {
                $DurationMs
            }
        }
    }
    else {
        $DurationMs
    }
    if ($resolvedDurationMs -lt 1000 -or $resolvedDurationMs -gt 3600000) {
        throw ("DurationMs ({0}) must be in 1000..3600000." -f $resolvedDurationMs)
    }
    if ($ProtectedBlankAtMs -gt 0 -and ($ProtectedBlankAtMs + $ProtectedBlankHoldMs + 2000) -gt $resolvedDurationMs) {
        throw ("ProtectedBlankAtMs ({0}) + ProtectedBlankHoldMs ({1}) + 2000ms recovery exceeds DurationMs ({2})." -f $ProtectedBlankAtMs, $ProtectedBlankHoldMs, $resolvedDurationMs)
    }

    if ($Mode -eq 'Qualification') {
        $resolvedW = if ($RequireWidth -gt 0) { $RequireWidth } else { 1920 }
        $resolvedH = if ($RequireHeight -gt 0) { $RequireHeight } else { 1080 }
        $minFloor = [int][Math]::Floor(($resolvedDurationMs / 1000.0) * $StimulusFps * 0.8)
        if ($minFloor -lt 1) {
            $minFloor = 1
        }
        if ($MinFrames -gt 0 -and $MinFrames -lt $minFloor) {
            throw ("MinFrames ({0}) cannot be lowered below Qualification floor ({1})." -f $MinFrames, $minFloor)
        }
        if ($MinNvencEncodedFrames -gt 0 -and $MinNvencEncodedFrames -lt $minFloor) {
            throw ("MinNvencEncodedFrames ({0}) cannot be lowered below Qualification floor ({1})." -f $MinNvencEncodedFrames, $minFloor)
        }
        $resolvedMinFrames = if ($MinFrames -gt 0) { $MinFrames } else { $minFloor }
        $resolvedMinNvenc = if ($MinNvencEncodedFrames -gt 0) { $MinNvencEncodedFrames } else { $minFloor }
        return [pscustomobject]@{
            Mode                    = 'Qualification'
            QualificationProfile    = $QualificationProfile
            DurationMs              = $resolvedDurationMs
            UseVisualStimulus       = $true
            RequireVirtualStimulus  = $true
            StimulusBackend         = 'dxgi'
            StimulusFps             = $StimulusFps
            StimulusDisplay         = $StimulusDisplay.Trim()
            RequireWidth            = $resolvedW
            RequireHeight           = $resolvedH
            MinFrames               = $resolvedMinFrames
            MinNvencEncodedFrames   = $resolvedMinNvenc
            RequireValidTimestamps  = $true
            ProtectedBlankAtMs      = $ProtectedBlankAtMs
            ProtectedBlankHoldMs    = $ProtectedBlankHoldMs
        }
    }

    return [pscustomobject]@{
        Mode                    = 'Normal'
        QualificationProfile    = 'None'
        DurationMs              = $resolvedDurationMs
        UseVisualStimulus       = $false
        RequireVirtualStimulus  = $false
        StimulusBackend         = 'none'
        StimulusFps             = $StimulusFps
        StimulusDisplay         = ''
        RequireWidth            = $RequireWidth
        RequireHeight           = $RequireHeight
        MinFrames               = $MinFrames
        MinNvencEncodedFrames   = $MinNvencEncodedFrames
        RequireValidTimestamps  = $false
        ProtectedBlankAtMs      = $ProtectedBlankAtMs
        ProtectedBlankHoldMs    = $ProtectedBlankHoldMs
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
        [int]$NvencBitrateBps = 15000000,
        [ValidateSet('Normal', 'Qualification')][string]$Mode = 'Normal',
        [ValidateSet('15s', '60s', 'Custom')][string]$QualificationProfile = '15s',
        [bool]$HasExplicitDurationMs = $false,
        [int]$RequireWidth = 0,
        [int]$RequireHeight = 0,
        [int]$MinFrames = 0,
        [int]$MinNvencEncodedFrames = 0,
        [int]$StimulusFps = 60,
        [string]$StimulusDisplay = '',
        [string]$CorrelationId = '',
        [int]$ProtectedBlankAtMs = 0,
        [int]$ProtectedBlankHoldMs = 1500,
        [ValidateSet('extend', 'mirror')][string]$SourceMode = 'extend',
        [int]$MirrorMonitor = 0,
        [string]$MirrorWindowHwnd = '',
        [ValidateSet('nvenc', 'mf-hw', 'auto')][string]$EncoderBackend = 'nvenc',
        [int]$MinHardwareEncodedFrames = 0,
        [ValidateSet('h264', 'hevc')][string]$Codec = 'h264'
    )
    if ($EncoderBackend -eq 'mf-hw' -and $MinNvencEncodedFrames -gt 0) {
        throw 'MinNvencEncodedFrames cannot be used with -EncoderBackend mf-hw; use -MinHardwareEncodedFrames instead.'
    }
    $trimmedHwnd = if ($null -eq $MirrorWindowHwnd) { '' } else { $MirrorWindowHwnd.Trim() }
    if (-not [string]::IsNullOrWhiteSpace($trimmedHwnd)) {
        if ($SourceMode -ne 'mirror') {
            throw 'MirrorWindowHwnd requires -SourceMode mirror.'
        }
        if ($trimmedHwnd -notmatch '^0[xX][0-9a-fA-F]{1,16}$') {
            throw ("Invalid MirrorWindowHwnd '{0}': expected hex HWND (e.g. 0x001204A0)." -f $MirrorWindowHwnd)
        }
    }
    if ($MirrorMonitor -lt 0 -or $MirrorMonitor -gt 16) {
        throw ("MirrorMonitor ({0}) must be in 0..16." -f $MirrorMonitor)
    }
    $validatedIp = Assert-M2Ipv4Address -IpText $RemoteIp
    $ports = Resolve-M2HostPorts -PairPort $PairPort -OpPort $OpPort
    $pinnedHex = Assert-M2PeerDeviceId -Value $PeerDeviceIdHex
    if ([string]::IsNullOrWhiteSpace($PipePath)) {
        throw 'PipePath cannot be empty.'
    }
    if ([string]::IsNullOrWhiteSpace($JsonSummaryPath)) {
        throw 'JsonSummaryPath cannot be empty.'
    }
    if ($NvencBitrateBps -lt 1000000 -or $NvencBitrateBps -gt 100000000) {
        throw ("NvencBitrateBps ({0}) must be in 1000000..100000000." -f $NvencBitrateBps)
    }
    $profile = Resolve-M2HostExecutionProfile `
        -Mode $Mode `
        -QualificationProfile $QualificationProfile `
        -DurationMs $DurationMs `
        -HasExplicitDurationMs ($HasExplicitDurationMs -or $PSBoundParameters.ContainsKey('DurationMs')) `
        -RequireWidth $RequireWidth `
        -RequireHeight $RequireHeight `
        -MinFrames $MinFrames `
        -MinNvencEncodedFrames $MinNvencEncodedFrames `
        -StimulusFps $StimulusFps `
        -StimulusDisplay $StimulusDisplay `
        -ProtectedBlankAtMs $ProtectedBlankAtMs `
        -ProtectedBlankHoldMs $ProtectedBlankHoldMs

    $argsOut = New-Object System.Collections.Generic.List[string]
    if ($SourceMode -eq 'mirror') {
        $argsOut.Add('--source-mode')
        $argsOut.Add('mirror')
        if (-not [string]::IsNullOrWhiteSpace($trimmedHwnd)) {
            $argsOut.Add('--mirror-window-hwnd')
            $argsOut.Add($trimmedHwnd)
        }
        else {
            $argsOut.Add('--mirror-monitor')
            $argsOut.Add([string]$MirrorMonitor)
        }
    }
    else {
        $argsOut.Add('--pipe')
        $argsOut.Add($PipePath)
        $argsOut.Add('--transport')
        $argsOut.Add('gpu')
        $argsOut.Add('--require-gpu-shared')
    }

    if ($EncoderBackend -eq 'nvenc') {
        $argsOut.Add('--nvenc')
        $argsOut.Add('--require-nvenc')
    }
    else {
        $argsOut.Add('--encoder-backend')
        $argsOut.Add($EncoderBackend)
        $argsOut.Add('--require-hardware-encoder')
    }
    $argsOut.Add('--nvenc-bitrate-bps')
    $argsOut.Add([string]$NvencBitrateBps)
    $argsOut.Add('--duration-ms')
    $argsOut.Add([string]$profile.DurationMs)
    $argsOut.Add('--duration-counts-connected')
    if ($Codec -ne 'h264') {
        $argsOut.Add('--codec')
        $argsOut.Add($Codec)
    }

    if (-not [string]::IsNullOrWhiteSpace($CorrelationId)) {
        $argsOut.Add('--run-id')
        $argsOut.Add($CorrelationId)
    }

    if ($SourceMode -eq 'extend' -and $profile.UseVisualStimulus) {
        $argsOut.Add('--visual-stimulus')
        $argsOut.Add('--require-virtual-stimulus')
        $argsOut.Add('--stimulus-backend')
        $argsOut.Add($profile.StimulusBackend)
        $argsOut.Add('--stimulus-fps')
        $argsOut.Add([string]$profile.StimulusFps)
        if (-not [string]::IsNullOrWhiteSpace($profile.StimulusDisplay)) {
            $argsOut.Add('--stimulus-display')
            $argsOut.Add($profile.StimulusDisplay)
        }
    }
    if ($profile.RequireWidth -gt 0 -and $profile.RequireHeight -gt 0) {
        $argsOut.Add('--require-width')
        $argsOut.Add([string]$profile.RequireWidth)
        $argsOut.Add('--require-height')
        $argsOut.Add([string]$profile.RequireHeight)
    }
    if ($profile.MinFrames -gt 0) {
        $argsOut.Add('--min-frames')
        $argsOut.Add([string]$profile.MinFrames)
    }
    if ($EncoderBackend -eq 'nvenc') {
        if ($profile.MinNvencEncodedFrames -gt 0) {
            $argsOut.Add('--min-nvenc-encoded-frames')
            $argsOut.Add([string]$profile.MinNvencEncodedFrames)
        }
        if ($MinHardwareEncodedFrames -gt 0) {
            $argsOut.Add('--require-hardware-encoder')
            $argsOut.Add('--min-hardware-encoded-frames')
            $argsOut.Add([string]$MinHardwareEncodedFrames)
        }
    }
    else {
        $resolvedMinHw = if ($MinHardwareEncodedFrames -gt 0) { $MinHardwareEncodedFrames } else { $profile.MinNvencEncodedFrames }
        if ($resolvedMinHw -gt 0) {
            $argsOut.Add('--min-hardware-encoded-frames')
            $argsOut.Add([string]$resolvedMinHw)
        }
    }
    if ($profile.RequireValidTimestamps) {
        $argsOut.Add('--require-valid-timestamps')
    }

    foreach ($tok in @(
        '--json-summary', $JsonSummaryPath,
        '--lan-remote', $validatedIp,
        '--lan-pair-port', [string]$ports.PairPort,
        '--lan-op-port', [string]$ports.OpPort,
        '--lan-transport', $Transport,
        '--lan-peer-id', $pinnedHex
    )) {
        $argsOut.Add($tok)
    }

    if ($profile.ProtectedBlankAtMs -gt 0) {
        $argsOut.Add('--lan-protected-blank-at-ms')
        $argsOut.Add([string]$profile.ProtectedBlankAtMs)
        $argsOut.Add('--lan-protected-blank-hold-ms')
        $argsOut.Add([string]$profile.ProtectedBlankHoldMs)
    }
    return $argsOut.ToArray()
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

    $pnp = $null
    $pipeReady = $false
    if ($SourceMode -eq 'extend') {
        $pnp = Get-PnpDevice -InstanceId 'ROOT\DISPLAY\0000' -ErrorAction SilentlyContinue |
            Select-Object -First 1 Status, Problem, FriendlyName
        $pipeReady = Test-Path $PipePath
    }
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
    $hasExplicitDuration = $PSBoundParameters.ContainsKey('DurationMs')
    $execProfile = Resolve-M2HostExecutionProfile `
        -Mode $Mode `
        -QualificationProfile $QualificationProfile `
        -DurationMs $DurationMs `
        -HasExplicitDurationMs $hasExplicitDuration `
        -RequireWidth $RequireWidth `
        -RequireHeight $RequireHeight `
        -MinFrames $MinFrames `
        -MinNvencEncodedFrames $MinNvencEncodedFrames `
        -StimulusFps $StimulusFps `
        -StimulusDisplay $StimulusDisplay `
        -ProtectedBlankAtMs $ProtectedBlankAtMs `
        -ProtectedBlankHoldMs $ProtectedBlankHoldMs

    $preflight = [ordered]@{
        correlation_id           = $resolvedCorrId
        utc_iso                  = $utcNow.ToString('o')
        utc_unix                 = $utcNow.ToUnixTimeSeconds()
        remote_ip                = $validatedRemoteIp
        pair_port                = $resolvedPorts.PairPort
        op_port                  = $resolvedPorts.OpPort
        transport                = $Transport
        peer_device_id           = $pinnedDeviceId
        pipe_path                = if ($SourceMode -eq 'mirror') { 'NotApplicable(MirrorMode)' } else { $PipePath }
        mode                     = $execProfile.Mode
        qualification_profile    = $execProfile.QualificationProfile
        duration_ms              = $execProfile.DurationMs
        stimulus_backend         = $execProfile.StimulusBackend
        stimulus_fps             = $execProfile.StimulusFps
        require_width            = $execProfile.RequireWidth
        require_height           = $execProfile.RequireHeight
        min_frames               = $execProfile.MinFrames
        min_nvenc_encoded_frames = if ($EncoderBackend -eq 'nvenc') { $execProfile.MinNvencEncodedFrames } else { 0 }
        min_hardware_encoded_frames = if ($MinHardwareEncodedFrames -gt 0) { $MinHardwareEncodedFrames } elseif ($EncoderBackend -ne 'nvenc') { $execProfile.MinNvencEncodedFrames } else { 0 }
        nvenc_bitrate_bps        = $NvencBitrateBps
        json_summary_path        = $jsonSummaryPath
        driver_status            = if ($SourceMode -eq 'mirror') { 'NotApplicable(MirrorMode)' } elseif ($pnp) { [string]$pnp.Status } else { 'Missing' }
        driver_problem           = if ($SourceMode -eq 'mirror') { 'NotApplicable(MirrorMode)' } elseif ($pnp) { [string]$pnp.Problem } else { 'Missing' }
        ipc_pipe_status          = if ($SourceMode -eq 'mirror') { 'NotApplicable(MirrorMode)' } elseif ($pipeReady) { 'Ready' } else { 'Unavailable' }
        ipc_pipe_ready           = if ($SourceMode -eq 'mirror') { $null } else { [bool]$pipeReady }
        source_mode              = $SourceMode
        encoder_backend          = $EncoderBackend
        codec                    = $Codec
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

    Write-Host ("[M2-HOST-HARNESS] Corr={0} Mode={1} Profile={2} DurationMs={3} Stimulus={4} Res={5}x{6} MinFrames={7}" -f `
        $resolvedCorrId, $execProfile.Mode, $execProfile.QualificationProfile, $execProfile.DurationMs, $execProfile.StimulusBackend, $execProfile.RequireWidth, $execProfile.RequireHeight, $execProfile.MinFrames)
    Write-Host ("[M2-HOST-HARNESS] UTC={0} Unix={1} LocalIP={2} -> Remote={3} Pair={4} Op={5} Transport={6}" -f `
        $preflight.utc_iso, $preflight.utc_unix, $preflight.local_ip, $validatedRemoteIp, $resolvedPorts.PairPort, $resolvedPorts.OpPort, $Transport)
    Write-Host ("[M2-HOST-HARNESS] Driver={0}/{1} Pipe={2} ARP={3} w32time={4} ArtifactVerified={5}" -f `
        $preflight.driver_status, $preflight.driver_problem, $preflight.ipc_pipe_status, $preflight.arp_state, $preflight.w32time_status, $preflight.artifact_hashes_verified)
    Write-Host ("[M2-HOST-HARNESS] ReportDir={0}" -f $ReportDir)

    if ($SourceMode -eq 'extend' -and ($preflight.driver_status -ne 'OK' -or -not $preflight.ipc_pipe_ready)) {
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
        -DurationMs $execProfile.DurationMs `
        -HasExplicitDurationMs $hasExplicitDuration `
        -NvencBitrateBps $NvencBitrateBps `
        -Mode $Mode `
        -QualificationProfile $QualificationProfile `
        -RequireWidth $RequireWidth `
        -RequireHeight $RequireHeight `
        -MinFrames $MinFrames `
        -MinNvencEncodedFrames $MinNvencEncodedFrames `
        -StimulusFps $StimulusFps `
        -StimulusDisplay $StimulusDisplay `
        -ProtectedBlankAtMs $ProtectedBlankAtMs `
        -ProtectedBlankHoldMs $ProtectedBlankHoldMs `
        -SourceMode $SourceMode `
        -MirrorMonitor $MirrorMonitor `
        -MirrorWindowHwnd $MirrorWindowHwnd `
        -EncoderBackend $EncoderBackend `
        -MinHardwareEncodedFrames $MinHardwareEncodedFrames `
        -Codec $Codec `
        -CorrelationId $resolvedCorrId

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
