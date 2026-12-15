# SPDX-License-Identifier: Apache-2.0
<#
.SYNOPSIS
    Non-administrative automated regression suite for Invoke-M2WindowsHostHarness.ps1.
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$harnessPath = Join-Path $PSScriptRoot 'Invoke-M2WindowsHostHarness.ps1'
if (-not (Test-Path -LiteralPath $harnessPath -PathType Leaf)) {
    throw "Missing harness script: $harnessPath"
}

function Assert-True {
    param([bool]$Cond, [string]$Msg)
    if (-not $Cond) {
        throw "ASSERTION FAILED: $Msg"
    }
}

function Assert-Throws {
    param([scriptblock]$Block, [string]$Msg)
    $threw = $false
    try {
        & $Block
    }
    catch {
        $threw = $true
    }
    if (-not $threw) {
        throw "EXPECTED EXCEPTION NOT THROWN: $Msg"
    }
}

# 1. AST & Security/No-Probe Audit (F04, F08)
$tokens = $null
$parseErrors = $null
$null = [System.Management.Automation.Language.Parser]::ParseFile($harnessPath, [ref]$tokens, [ref]$parseErrors)
Assert-True ($null -eq $parseErrors -or $parseErrors.Count -eq 0) 'PowerShell AST parse must have 0 errors'

$rawText = [System.IO.File]::ReadAllText($harnessPath)
foreach ($forbidden in @(
    'TcpClient', 'UdpClient', 'System.Net.Sockets.Socket',
    'Test-NetConnection', 'Test-Connection', 'Invoke-WebRequest', 'Invoke-RestMethod',
    '--lan-pin', '--lan-pin-stdin', 'Start-Transcript'
)) {
    Assert-True ($rawText.IndexOf($forbidden, [System.StringComparison]::OrdinalIgnoreCase) -lt 0) ("Forbidden token found in Windows harness: $forbidden")
}
Write-Host '[PASS] 1. AST parse & zero network-probe / zero PIN-leakage audit'

# Dot-source helper functions (dummy params satisfy binding; body is guarded by InvocationName -ne '.')
. $harnessPath -RemoteIp '127.0.0.1' -PeerDeviceId ('a' * 64)

# 2. PeerDeviceId strict validation (F03)
$validHex = 'A1b2c3d4' * 8
Assert-True ((Assert-M2PeerDeviceId -Value $validHex) -eq $validHex.ToLowerInvariant()) 'Valid 64-hex PeerDeviceId normalized lowercase'
Assert-Throws { Assert-M2PeerDeviceId -Value '' } 'Empty PeerDeviceId rejected'
Assert-Throws { Assert-M2PeerDeviceId -Value ('a' * 63) } '63-hex PeerDeviceId rejected'
Assert-Throws { Assert-M2PeerDeviceId -Value ('a' * 65) } '65-hex PeerDeviceId rejected'
Assert-Throws { Assert-M2PeerDeviceId -Value ('g' * 64) } 'Non-hex PeerDeviceId rejected'
Assert-Throws { Assert-M2PeerDeviceId -Value ('0' * 64) } 'All-zero PeerDeviceId rejected'
Write-Host '[PASS] 2. Mandatory 64-hex PeerDeviceId validation (F03)'

# 3. IPv4 & Port boundary validation (F07)
Assert-True ((Assert-M2Ipv4Address -IpText '192.168.18.13') -eq '192.168.18.13') 'Valid IPv4 accepted'
Assert-Throws { Assert-M2Ipv4Address -IpText '192.168.18.13/24' } 'CIDR rejected'
Assert-Throws { Assert-M2Ipv4Address -IpText '::1' } 'IPv6 rejected'

$ports = Resolve-M2HostPorts -PairPort 42421
Assert-True ($ports.PairPort -eq 42421 -and $ports.OpPort -eq 42422) 'Consecutive OpPort computed'
Assert-Throws { Resolve-M2HostPorts -PairPort 65535 } 'PairPort 65535 rejected'
Assert-Throws { Resolve-M2HostPorts -PairPort 42421 -OpPort 42421 } 'OpPort == PairPort rejected'
Write-Host '[PASS] 3. IPv4 and port boundary validation (F07)'

# 4. Correlation ID validation & sanitization (F10)
$autoCorr = Resolve-M2CorrelationId
Assert-True ($autoCorr -match '^m2-\d{8}T\d{6}Z-[0-9a-f]{8}$') "Auto correlation ID format valid: $autoCorr"
Assert-True ((Resolve-M2CorrelationId -Value 'm2-run_01.a') -eq 'm2-run_01.a') 'Explicit valid correlation ID accepted'
Assert-Throws { Resolve-M2CorrelationId -Value '12345678' } 'Numeric PIN-like correlation ID rejected'
Assert-Throws { Resolve-M2CorrelationId -Value 'bad;id' } 'Unsafe delimiter in correlation ID rejected'
Write-Host '[PASS] 4. Cross-host correlation ID validation (F10)'

# 5. Complete F13 Argument builder preserves GPU+NVENC campaign flags, pinning, & omits PIN flags (F03, F04, F13)
$summaryPath15 = 'C:\Temp\attempt-15s\host-summary.json'
$builtArgs = Build-M2HostArguments `
    -RemoteIp '192.168.18.13' `
    -PairPort 42421 `
    -OpPort 42422 `
    -Transport 'quic-datagram' `
    -PeerDeviceIdHex $validHex `
    -JsonSummaryPath $summaryPath15
$joinedArgs = $builtArgs -join ' '
foreach ($requiredToken in @(
    '--pipe \\.\pipe\LumaBridgeFrameIpc_v1',
    '--transport gpu',
    '--require-gpu-shared',
    '--nvenc',
    '--require-nvenc',
    '--nvenc-bitrate-bps 15000000',
    '--duration-ms 15000',
    '--duration-counts-connected',
    "--json-summary $summaryPath15",
    '--lan-remote 192.168.18.13',
    '--lan-pair-port 42421',
    '--lan-op-port 42422',
    '--lan-transport quic-datagram',
    "--lan-peer-id $($validHex.ToLowerInvariant())"
)) {
    Assert-True ($joinedArgs.Contains($requiredToken)) ("Missing required F13 argument: $requiredToken (got: $joinedArgs)")
}
Assert-True ($joinedArgs -notmatch '--lan-pin') 'Builder never emits --lan-pin'

$built60 = (Build-M2HostArguments -RemoteIp '192.168.18.13' -PairPort 42421 -OpPort 42422 -Transport 'tcp-tls' -PeerDeviceIdHex $validHex -JsonSummaryPath 'C:\Temp\attempt-60s\host-summary.json' -DurationMs 60000) -join ' '
Assert-True ($built60.Contains('--duration-ms 60000')) 'Custom -DurationMs 60000 forwarded'
Write-Host '[PASS] 5. Complete F13 campaign arguments & secret hygiene (F03, F04, F13)'

# 6. Artifact hash traceability & manifest validation (F16)
$exeHash = ('a1' * 32).ToUpperInvariant()
$dllHash = ('b2' * 32).ToUpperInvariant()
$commitSha = 'c3' * 20
$tempManifestDir = Join-Path ([System.IO.Path]::GetTempPath()) ("lb_win_manifest_test_" + [guid]::NewGuid().ToString('N'))
New-Item -Path $tempManifestDir -ItemType Directory -Force | Out-Null
try {
    $manifestPath = Join-Path $tempManifestDir 'artifact-manifest.json'
    ([ordered]@{
        commit_sha      = $commitSha
        host_exe_sha256 = $exeHash
        ffi_dll_sha256  = $dllHash
    } | ConvertTo-Json) | Set-Content -LiteralPath $manifestPath -Encoding UTF8

    $okRes = Assert-M2ArtifactHashes -ActualHostExeSha256 $exeHash -ActualFfiDllSha256 $dllHash -ArtifactManifestPath $manifestPath
    Assert-True ($okRes.ArtifactHashesVerified -and $okRes.ExpectedCommitSha -eq $commitSha) 'Manifest hash verification succeeds'

    Assert-Throws { Assert-M2ArtifactHashes -ActualHostExeSha256 ('ff' * 32) -ActualFfiDllSha256 $dllHash -ArtifactManifestPath $manifestPath } 'Host EXE hash mismatch rejected'
    Assert-Throws { Assert-M2ArtifactHashes -ActualHostExeSha256 $exeHash -ActualFfiDllSha256 ('ee' * 32) -ArtifactManifestPath $manifestPath } 'FFI DLL hash mismatch rejected'
    Assert-Throws { Assert-M2ArtifactHashes -ActualHostExeSha256 $exeHash -ActualFfiDllSha256 $dllHash -ExpectedHostExeSha256 'badhash' } 'Malformed expected hash rejected'
}
finally {
    Remove-Item -LiteralPath $tempManifestDir -Recurse -Force -ErrorAction SilentlyContinue
}
Write-Host '[PASS] 6. Artifact SHA-256 & manifest traceability validation (F16)'

# 7. Diagnostic summary distinguishes timeout hypothesis vs confirmed refusal/categories (F09)
$timeoutDiag = Get-M2DiagnosticSummary -Lines @(
    '[LB-FFI][STATE] role=host corr=m2-test-1 attempt=1 utc=1796170000 elapsed_ms=0 transport=quic-datagram listeners=remote phase=pairing event=connect_start',
    '[LB-FFI][DIAG] role=host corr=m2-test-1 attempt=1 utc=1796170005 elapsed_ms=5000 transport=quic-datagram listeners=remote phase=pairing category=network_timeout code=quic_handshake_timeout detail="QUIC handshake timed out"'
)
Assert-True ($timeoutDiag.Classification -eq 'network_timeout_unconfirmed_cause') 'Timeout never misclassified as confirmed firewall block'
Assert-True ($timeoutDiag.CorrelationIds -contains 'm2-test-1') 'Correlation ID extracted'

$rstDiag = Get-M2DiagnosticSummary -Lines @(
    '[LB-FFI][DIAG] role=host corr=m2-test-2 attempt=1 utc=1796170001 elapsed_ms=5 transport=tcp-tls listeners=remote phase=operational_session category=network_unreachable_or_refused code=connection_refused_rst detail="connection refused"'
)
Assert-True ($rstDiag.Classification -eq 'network_unreachable_or_refused') 'Refused RST classified accurately'
Write-Host '[PASS] 7. Diagnostic summary differentiates unconfirmed timeout from RST/refusal (F09)'

# 8. Subprocess fail-closed checks (redirected stdin with/without PeerDeviceId, env PIN)
$psExe = (Get-Process -Id $PID).Path
$tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("lb_win_harness_test_" + [guid]::NewGuid().ToString('N'))
New-Item -Path $tempDir -ItemType Directory -Force | Out-Null
try {
    $dummyExe = Join-Path $tempDir 'lumabridge-host-ffi-poc.exe'
    $dummyDll = Join-Path $tempDir 'lumabridge_ffi.dll'
    $emptyIn = Join-Path $tempDir 'empty.in'
    [System.IO.File]::WriteAllText($dummyExe, 'dummy')
    [System.IO.File]::WriteAllText($dummyDll, 'dummy')
    [System.IO.File]::WriteAllText($emptyIn, '')

    # 8A. Redirected stdin when -PeerDeviceId omitted must fail closed before interactive prompt
    $p1 = Start-Process -FilePath $psExe -ArgumentList @(
        '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
        '-File', $harnessPath, '-RemoteIp', '192.168.18.13', '-HostExe', $dummyExe
    ) -NoNewWindow -Wait -PassThru -RedirectStandardInput $emptyIn -RedirectStandardOutput (Join-Path $tempDir 'p1.out') -RedirectStandardError (Join-Path $tempDir 'p1.err')
    Assert-True ($p1.ExitCode -ne 0) 'Redirected stdin without PeerDeviceId must fail non-zero'

    # 8B. Redirected stdin with valid -PeerDeviceId must fail closed before touching driver/host (F04)
    $p2 = Start-Process -FilePath $psExe -ArgumentList @(
        '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
        '-File', $harnessPath, '-RemoteIp', '192.168.18.13', '-PeerDeviceId', $validHex, '-HostExe', $dummyExe
    ) -NoNewWindow -Wait -PassThru -RedirectStandardInput $emptyIn -RedirectStandardOutput (Join-Path $tempDir 'p2.out') -RedirectStandardError (Join-Path $tempDir 'p2.err')
    $p2Err = [System.IO.File]::ReadAllText((Join-Path $tempDir 'p2.err'))
    Assert-True ($p2.ExitCode -ne 0 -and $p2Err -match 'redirected stdin') "Redirected stdin must be rejected (stderr=$p2Err)"

    # 8C. Direct Assert-M2InteractivePinBoundary rejects env PIN
    Assert-Throws { Assert-M2InteractivePinBoundary -IsInputRedirected $false -EnvLumabridgePin '12345678' -EnvLbPin '' } 'LUMABRIDGE_PIN env rejected'
    Write-Host '[PASS] 8. Subprocess fail-closed & interactive PIN boundary checks (F03, F04)'
}
finally {
    Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
}

# 9. Qualification mode 15s profile enforces DXGI stimulus, 1920x1080, min-frames 720, timestamps, and run-id
$qual15Args = (Build-M2HostArguments `
    -RemoteIp '192.168.18.13' `
    -PairPort 42421 `
    -OpPort 42422 `
    -Transport 'quic-datagram' `
    -PeerDeviceIdHex $validHex `
    -JsonSummaryPath 'C:\Temp\qual15\host-summary.json' `
    -Mode 'Qualification' `
    -QualificationProfile '15s' `
    -CorrelationId 'm2-qual-15s') -join ' '
foreach ($qTok in @(
    '--duration-ms 15000',
    '--run-id m2-qual-15s',
    '--visual-stimulus',
    '--require-virtual-stimulus',
    '--stimulus-backend dxgi',
    '--stimulus-fps 60',
    '--require-width 1920',
    '--require-height 1080',
    '--min-frames 720',
    '--min-nvenc-encoded-frames 720',
    '--require-valid-timestamps'
)) {
    Assert-True ($qual15Args.Contains($qTok)) ("Qualification 15s missing required token: $qTok (got: $qual15Args)")
}
Write-Host '[PASS] 9. Qualification mode 15s enforces DXGI stimulus, 1080p, and 720-frame floor'

# 10. Qualification mode 60s profile enforces 2880-frame floor & rejects lowering gates or half-specified resolution
$qual60Args = (Build-M2HostArguments `
    -RemoteIp '192.168.18.13' `
    -PairPort 42421 `
    -OpPort 42422 `
    -Transport 'quic-datagram' `
    -PeerDeviceIdHex $validHex `
    -JsonSummaryPath 'C:\Temp\qual60\host-summary.json' `
    -Mode 'Qualification' `
    -QualificationProfile '60s') -join ' '
Assert-True ($qual60Args.Contains('--duration-ms 60000')) 'Qualification 60s sets 60000ms'
Assert-True ($qual60Args.Contains('--min-frames 2880')) 'Qualification 60s sets min-frames 2880'
Assert-True ($qual60Args.Contains('--min-nvenc-encoded-frames 2880')) 'Qualification 60s sets min-nvenc-encoded-frames 2880'
Assert-Throws {
    Build-M2HostArguments -RemoteIp '192.168.18.13' -PairPort 42421 -OpPort 42422 -Transport 'quic-datagram' -PeerDeviceIdHex $validHex -JsonSummaryPath 'C:\Temp\bad.json' -Mode 'Qualification' -QualificationProfile '60s' -MinFrames 100
} 'Qualification mode rejects lowering MinFrames below floor'
Assert-Throws {
    Build-M2HostArguments -RemoteIp '192.168.18.13' -PairPort 42421 -OpPort 42422 -Transport 'quic-datagram' -PeerDeviceIdHex $validHex -JsonSummaryPath 'C:\Temp\bad.json' -Mode 'Qualification' -QualificationProfile '15s' -DurationMs 60000 -HasExplicitDurationMs $true
} 'Qualification profile conflict with DurationMs rejected'
Assert-Throws {
    Build-M2HostArguments -RemoteIp '192.168.18.13' -PairPort 42421 -OpPort 42422 -Transport 'quic-datagram' -PeerDeviceIdHex $validHex -JsonSummaryPath 'C:\Temp\bad.json' -Mode 'Qualification' -RequireWidth 1920 -RequireHeight 0
} 'Half-specified resolution rejected'
Write-Host '[PASS] 10. Qualification mode 60s enforces 2880-frame floor and rejects lowered gates'

# 11. Normal mode preserves zero artificial stimulus flags across 15s and 60s runs
$norm60Args = (Build-M2HostArguments `
    -RemoteIp '192.168.18.13' `
    -PairPort 42421 `
    -OpPort 42422 `
    -Transport 'quic-datagram' `
    -PeerDeviceIdHex $validHex `
    -JsonSummaryPath 'C:\Temp\norm60\host-summary.json' `
    -Mode 'Normal' `
    -DurationMs 60000) -join ' '
Assert-True ($norm60Args.Contains('--duration-ms 60000')) 'Normal mode supports 60000ms'
Assert-True (-not $norm60Args.Contains('--visual-stimulus')) 'Normal mode omits --visual-stimulus'
Assert-True (-not $norm60Args.Contains('--require-virtual-stimulus')) 'Normal mode omits --require-virtual-stimulus'
Assert-True (-not $norm60Args.Contains('--stimulus-backend')) 'Normal mode omits --stimulus-backend'
Write-Host '[PASS] 11. Normal mode preserves zero artificial stimulus flags'

# 12. ProtectedBlankAtMs/ProtectedBlankHoldMs forwarding & recovery window validation
$blankArgs = (Build-M2HostArguments `
    -RemoteIp '192.168.18.13' `
    -PairPort 42421 `
    -OpPort 42422 `
    -Transport 'quic-datagram' `
    -PeerDeviceIdHex $validHex `
    -JsonSummaryPath 'C:\Temp\qual15-blank\host-summary.json' `
    -Mode 'Qualification' `
    -QualificationProfile '15s' `
    -ProtectedBlankAtMs 5000 `
    -ProtectedBlankHoldMs 1500) -join ' '
Assert-True ($blankArgs.Contains('--lan-protected-blank-at-ms 5000 --lan-protected-blank-hold-ms 1500')) 'ProtectedBlank flags forwarded cleanly'
Assert-Throws {
    Build-M2HostArguments -RemoteIp '192.168.18.13' -PairPort 42421 -OpPort 42422 -Transport 'quic-datagram' -PeerDeviceIdHex $validHex -JsonSummaryPath 'C:\Temp\bad-blank.json' -Mode 'Qualification' -QualificationProfile '15s' -ProtectedBlankAtMs 13000 -ProtectedBlankHoldMs 2000
} 'ProtectedBlank exceeding 2s post-blank recovery window on 15s profile rejected'
Write-Host '[PASS] 12. ProtectedBlank trigger/hold forwarding and recovery window validated'

# 13. M3 EXTEND/MIRROR (monitor & WGC HWND) and generic hardware gate forwarding & MIRROR preflight
$extendMfArgs = (Build-M2HostArguments `
    -RemoteIp '192.168.18.13' `
    -PairPort 42421 `
    -OpPort 42422 `
    -Transport 'quic-datagram' `
    -PeerDeviceIdHex $validHex `
    -JsonSummaryPath 'C:\Temp\m3-ext-mfhw\host-summary.json' `
    -Mode 'Qualification' `
    -QualificationProfile '15s' `
    -EncoderBackend 'mf-hw') -join ' '
Assert-True ($extendMfArgs.Contains('--pipe \\.\pipe\LumaBridgeFrameIpc_v1')) 'EXTEND mf-hw keeps IPC pipe'
Assert-True ($extendMfArgs.Contains('--encoder-backend mf-hw')) 'EXTEND mf-hw forwards --encoder-backend mf-hw'
Assert-True ($extendMfArgs.Contains('--require-hardware-encoder')) 'EXTEND mf-hw uses generic hardware encode gate'
Assert-True ($extendMfArgs.Contains('--min-hardware-encoded-frames 720')) 'EXTEND mf-hw uses generic hardware min-frames floor'
Assert-True (-not $extendMfArgs.Contains('--require-nvenc')) 'EXTEND mf-hw omits --require-nvenc'
Assert-True (-not $extendMfArgs.Contains('--min-nvenc-encoded-frames')) 'EXTEND mf-hw omits --min-nvenc-encoded-frames'

$mirrorMonArgs = (Build-M2HostArguments `
    -RemoteIp '192.168.18.13' `
    -PairPort 42421 `
    -OpPort 42422 `
    -Transport 'quic-datagram' `
    -PeerDeviceIdHex $validHex `
    -JsonSummaryPath 'C:\Temp\m3-mir-mfhw\host-summary.json' `
    -Mode 'Qualification' `
    -QualificationProfile '15s' `
    -SourceMode 'mirror' `
    -MirrorMonitor 0 `
    -EncoderBackend 'mf-hw') -join ' '
Assert-True ($mirrorMonArgs.Contains('--source-mode mirror --mirror-monitor 0')) 'MIRROR monitor forwards mirror flags'
Assert-True ($mirrorMonArgs.Contains('--encoder-backend mf-hw --require-hardware-encoder')) 'MIRROR mf-hw uses generic hardware gate'
Assert-True (-not $mirrorMonArgs.Contains('--require-nvenc')) 'MIRROR mf-hw omits --require-nvenc'
Assert-True (-not $mirrorMonArgs.Contains('--pipe')) 'MIRROR mode omits IddCx --pipe'
Assert-True (-not $mirrorMonArgs.Contains('--visual-stimulus')) 'MIRROR mode omits IddCx --visual-stimulus'

$mirrorWinArgs = (Build-M2HostArguments `
    -RemoteIp '192.168.18.13' `
    -PairPort 42421 `
    -OpPort 42422 `
    -Transport 'tcp-tls' `
    -PeerDeviceIdHex $validHex `
    -JsonSummaryPath 'C:\Temp\m3-mir-wgc\host-summary.json' `
    -Mode 'Normal' `
    -DurationMs 15000 `
    -SourceMode 'mirror' `
    -MirrorWindowHwnd '0x001204A0' `
    -EncoderBackend 'auto') -join ' '
Assert-True ($mirrorWinArgs.Contains('--source-mode mirror --mirror-window-hwnd 0x001204A0')) 'MIRROR WGC forwards HWND'
Assert-True ($mirrorWinArgs.Contains('--encoder-backend auto --require-hardware-encoder')) 'MIRROR WGC auto uses generic hardware gate'

Assert-Throws {
    Build-M2HostArguments -RemoteIp '192.168.18.13' -PairPort 42421 -OpPort 42422 -Transport 'quic-datagram' -PeerDeviceIdHex $validHex -JsonSummaryPath 'C:\Temp\bad.json' -EncoderBackend 'mf-hw' -MinNvencEncodedFrames 100
} 'MinNvencEncodedFrames rejected with mf-hw backend'
Assert-Throws {
    Build-M2HostArguments -RemoteIp '192.168.18.13' -PairPort 42421 -OpPort 42422 -Transport 'quic-datagram' -PeerDeviceIdHex $validHex -JsonSummaryPath 'C:\Temp\bad.json' -SourceMode 'extend' -MirrorWindowHwnd '0x1234'
} 'MirrorWindowHwnd rejected in extend mode'
Assert-Throws {
    Build-M2HostArguments -RemoteIp '192.168.18.13' -PairPort 42421 -OpPort 42422 -Transport 'quic-datagram' -PeerDeviceIdHex $validHex -JsonSummaryPath 'C:\Temp\bad.json' -SourceMode 'mirror' -MirrorWindowHwnd 'not-hex'
} 'Malformed MirrorWindowHwnd rejected'
Write-Host '[PASS] 13. M3 EXTEND/MIRROR (monitor & WGC HWND) and generic hardware gate harness forwarding validated'

# 14. MIRROR preflight marks driver and IPC pipe NotApplicable(MirrorMode) without claiming ipc_pipe_ready=true
$mirrorPreflightDir = Join-Path $env:TEMP ('lb-m3-mirror-preflight-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
$fakeHostDir = Join-Path $mirrorPreflightDir 'bin'
New-Item -Path $fakeHostDir -ItemType Directory -Force | Out-Null
$fakeHostExe = Join-Path $fakeHostDir 'lumabridge-host-ffi-poc.exe'
$fakeFfiDll = Join-Path $fakeHostDir 'lumabridge_ffi.dll'
Set-Content -LiteralPath $fakeHostExe -Value 'stub' -Encoding ASCII
Set-Content -LiteralPath $fakeFfiDll -Value 'stub' -Encoding ASCII
try {
    $null = & $harnessPath -PreflightOnly -RemoteIp '192.168.18.13' -PairPort 42421 -SourceMode 'mirror' -EncoderBackend 'mf-hw' -HostExe $fakeHostExe -ReportDir $mirrorPreflightDir
    if ($LASTEXITCODE -ne 0) {
        throw "MIRROR PreflightOnly failed with exit code $LASTEXITCODE"
    }
    $pfJson = Get-Content -LiteralPath (Join-Path $mirrorPreflightDir 'host-preflight.json') -Raw | ConvertFrom-Json
    Assert-True ($pfJson.driver_status -eq 'NotApplicable(MirrorMode)') 'MIRROR preflight records driver_status=NotApplicable(MirrorMode)'
    Assert-True ($pfJson.ipc_pipe_status -eq 'NotApplicable(MirrorMode)') 'MIRROR preflight records ipc_pipe_status=NotApplicable(MirrorMode)'
    Assert-True ($null -eq $pfJson.ipc_pipe_ready) 'MIRROR preflight does not claim ipc_pipe_ready=true'
}
finally {
    if (Test-Path -LiteralPath $mirrorPreflightDir) {
        Remove-Item -LiteralPath $mirrorPreflightDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
Write-Host '[PASS] 14. MIRROR preflight reports NotApplicable(MirrorMode) cleanly'

Write-Host '[PASS] Test-M2WindowsHostHarness (14/14)'
exit 0
