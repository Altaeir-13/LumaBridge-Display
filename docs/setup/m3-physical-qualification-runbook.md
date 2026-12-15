# M3 Physical Qualification Campaign Runbook

> **Status:** `M2_COMPLETE = True` | `M3_STARTED = True` | `M3_COMPLETE = False`  
> **Scope:** Procedures and pass/fail gates for closing M3 physical hardware qualification, reusing existing M2/M3 harnesses and binaries without adding redundant automation.

---

## 1. Equipment & Governance Guardrails

| Role | Equipment | Current Status | Constraints |
|---|---|---|---|
| **Primary Win11 Host / Reference Receiver** | Desktop Windows 11 + NVIDIA RTX 3060 Ti | **Available** | Keep `LumaBridgeIddDriver` (`ROOT\DISPLAY\0000`) M2 baseline intact. |
| **Linux M2 Regression Receiver** | Arch Linux Notebook (Intel iGPU VA-API) | **Available & Preserved** | **Do NOT** install Windows, alter partitions, recreate revoked SSH keys, or install drivers on this notebook without explicit authorization. |
| **Non-NVIDIA Win11 Sender + 2nd Win11 Host** | Third-party AMD GPU PC *(prioritized)* | **Potentially accessible** | Pending explicit owner authorization and hardware/driver confirmation. |
| **Android 10+ Receiver + USB Cable** | Physical ARM64 Android device + USB data cable | **Pending confirmation** | Availability not yet confirmed by project owner. Root NOT required; ADB is dev/diagnostic only. |
| **Windows 10 `19041+` Host** | *(Not required for M3 closure)* | **Unavailable** | Normative M3 scope only requires the feasibility spike ([m3-windows10-iddcx-feasibility.md](../../docs/architecture/m3-windows10-iddcx-feasibility.md)); Win10 remains **not supported for real extension** until physically qualified. |

---

## 2. Pre-Built Qualification Bundle

Stage from clean `origin/dev` (external to Git under `D:\Coding\LumaBridge-M3\artifacts-m3-dev\` with `SHA256SUMS.txt`):
- `lumabridge-host-ffi-poc.exe` + `lumabridge_ffi.dll` (Windows sender: `EXTEND` + `MIRROR`, `NVENC` + `MF HW MFT`, QUIC/TCP)
- `lumabridge-host.exe` (isolated non-FFI Windows host verification)
- `lumabridge-windows-receiver.exe` + `lumabridge_ffi.dll` (native Windows D3D11VA + DXGI SwapChain receiver)
- `app-debug.apk` (Android ARM64 receiver with `liblumabridge_ffi.so` and `libjnidispatch.so`)
- Existing PowerShell/Fish harnesses:
  - [Invoke-M2WindowsHostHarness.ps1](../../scripts/m2/Invoke-M2WindowsHostHarness.ps1)
  - [Invoke-M2LinuxReceiverHarness.fish](../../scripts/m2/Invoke-M2LinuxReceiverHarness.fish)
  - `scripts/m3/Find-LumaBridgeUsbAndroidInterface.ps1` *(branch/PR `#57`)*
  - `scripts/m3/Invoke-M3AndroidAdbTunnel.ps1` *(branch/PR `#57`)*

---

## 3. Mandatory Physical Test Matrix

1. **Windows-to-Windows `MIRROR` (Wi-Fi LAN & Ethernet):**
   - Run `lumabridge-host-ffi-poc.exe --source-mode mirror --encoder-backend auto` (and `--encoder-backend mf-hw`) to `lumabridge-windows-receiver.exe --windowed` / `--fullscreen`.
   - Verify: `IsRealDesktopExtension=false`, `hardware_decode_active=true`, `software_fallback_used=false`, `decode_errors=0`, `1080p60`, cursor/aspect-ratio preserved.
2. **Windows-to-Windows `EXTEND` (`LumaBridgeIddDriver`):**
   - Run `Invoke-M2WindowsHostHarness.ps1` in `WinSta0\Default` streaming to 2nd Windows host (`lumabridge-windows-receiver.exe`).
   - Verify: `IsRealDesktopExtension=true`, `1080p60`, `0` frame gaps/CRC errors, clean virtual monitor detach on exit.
3. **Non-NVIDIA Windows Hardware Encoder (Prioritize AMD PC):**
   - On AMD Windows PC, run `MultiGpuEncoderTests.exe --run-gpu-tests --soak-frames 600` AND two-device stream with `lumabridge-host-ffi-poc.exe --encoder-backend mf-hw` (`--codec h264`).
   - Verify: `HardwareEncoded=true`, `SoftwareFallbackUsed=false`, valid `AdapterVendorId` (non-NVIDIA), `MFT_ENUM_HARDWARE_URL_Attribute` / LUID match, `0` leaked buffers.
4. **Windows-to-Android (`Wi-Fi/LAN` & `USB Tethering IP` without root):**
   - Install `app-debug.apk` on physical Android 10+ ARM64 device.
   - **Wi-Fi/LAN:** pair with PIN, approve bilateral consent, verify hardware `MediaCodec` decode on `SurfaceView`, rotation/resize, and configurable reconnect.
   - **USB IP:** enable **USB Tethering** (`RNDIS`/`CDC-NCM`), detect peer IP with `Find-LumaBridgeUsbAndroidInterface.ps1`, stream over QUIC/TLS 1.3 without USB debugging. (Use `Invoke-M3AndroidAdbTunnel.ps1` only for dev/diagnostic fallback).
5. **Resilience Controls (`ProtectedBlank`, Reconnect, Adaptive Bitrate, GOP/IDR):**
   - Trigger mid-session `--lan-protected-blank-at-ms` and protected-window transition -> verify `protected_blanks_rendered >= 1`, stale frame cleared, clean IDR recovery.
   - Verify dynamic bitrate feedback (no oscillation/IDR storm) and clean disconnect/reconnect (`leaked_ffi_buffers=0`, `events_pending_at_shutdown=0`).
6. **Linux M2 Interoperability Regression:**
   - Stream from Windows sender (`EXTEND` and `MIRROR`, `NVENC` and `MF HW MFT`) to Arch Linux notebook (`Invoke-M2LinuxReceiverHarness.fish`, Wayland/Hyprland & X11 Intel VA-API) and confirm zero regression from M2 baseline.
7. **Prolonged Stability Qualification (`>= 15–30 min`):**
   - **Important:** The 600-frame (`~2.4–10 s`) encoder soak is a micro-benchmark, **NOT** prolonged stability qualification.
   - Run `>= 15–30 min` continuous `1080p60` sessions on Windows-to-Windows and Windows-to-Android while sampling process `WorkingSet64`, `HandleCount`, VRAM, FPS, stage p50/p95/p99 latencies, and drop counts. Confirm bounded memory/handles and clean teardown.
