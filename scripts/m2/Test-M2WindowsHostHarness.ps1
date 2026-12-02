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

# Dot-source helper functions (dummy params satisfy Mandatory binding; body is guarded by InvocationName -ne '.')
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

# 5. Argument builder preserves pinning & omits PIN flags (F03, F04)
$builtArgs = Build-M2HostArguments -RemoteIp '192.168.18.13' -PairPort 42421 -OpPort 42422 -Transport 'quic-datagram' -PeerDeviceIdHex $validHex
$joinedArgs = $builtArgs -join ' '
Assert-True ($joinedArgs -match '--lan-peer-id [0-9a-f]{64}') 'Builder always emits --lan-peer-id'
Assert-True ($joinedArgs -notmatch '--lan-pin') 'Builder never emits --lan-pin'
Write-Host '[PASS] 5. Argument builder pinning & secret hygiene (F03, F04)'

# 6. Diagnostic summary distinguishes timeout hypothesis vs confirmed refusal/categories (F09)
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
Write-Host '[PASS] 6. Diagnostic summary differentiates unconfirmed timeout from RST/refusal (F09)'

# 7. Subprocess fail-closed checks (missing PeerDeviceId, redirected stdin, env PIN)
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

    # 7A. Missing -PeerDeviceId in Run mode must fail non-zero
    $p1 = Start-Process -FilePath $psExe -ArgumentList @(
        '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
        '-File', $harnessPath, '-RemoteIp', '192.168.18.13', '-HostExe', $dummyExe
    ) -NoNewWindow -Wait -PassThru -RedirectStandardInput $emptyIn -RedirectStandardOutput (Join-Path $tempDir 'p1.out') -RedirectStandardError (Join-Path $tempDir 'p1.err')
    Assert-True ($p1.ExitCode -ne 0) 'Missing -PeerDeviceId must fail non-zero'

    # 7B. Redirected stdin with valid -PeerDeviceId must fail closed before touching driver/host (F04)
    $p2 = Start-Process -FilePath $psExe -ArgumentList @(
        '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
        '-File', $harnessPath, '-RemoteIp', '192.168.18.13', '-PeerDeviceId', $validHex, '-HostExe', $dummyExe
    ) -NoNewWindow -Wait -PassThru -RedirectStandardInput $emptyIn -RedirectStandardOutput (Join-Path $tempDir 'p2.out') -RedirectStandardError (Join-Path $tempDir 'p2.err')
    $p2Err = [System.IO.File]::ReadAllText((Join-Path $tempDir 'p2.err'))
    Assert-True ($p2.ExitCode -ne 0 -and $p2Err -match 'redirected stdin') "Redirected stdin must be rejected (stderr=$p2Err)"

    # 7C. Direct Assert-M2InteractivePinBoundary rejects env PIN
    Assert-Throws { Assert-M2InteractivePinBoundary -IsInputRedirected $false -EnvLumabridgePin '12345678' -EnvLbPin '' } 'LUMABRIDGE_PIN env rejected'
    Write-Host '[PASS] 7. Subprocess fail-closed & interactive PIN boundary checks (F03, F04)'
}
finally {
    Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host '[PASS] Test-M2WindowsHostHarness (7/7)'
exit 0
