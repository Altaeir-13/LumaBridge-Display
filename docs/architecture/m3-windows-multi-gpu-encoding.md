# M3.1 Windows Multi-GPU Hardware Encoding Architecture

## 1. Objective & Scope

Milestone M3.1 eliminates mandatory NVIDIA GPU coupling in the Windows host sender (`windows/host/`) while preserving the physically qualified M2 `NvencH264Encoder` path and congestion-control invariants.

## 2. Backend Evaluation & Selection Rationale

| Backend | GPU Coverage | Licensing & Dependencies | D3D11 Interop | Selection Role |
|---|---|---|---|---|
| **Direct NVENC** (`NvencH264Encoder`) | NVIDIA (`0x10DE`) only | MIT header (`nvEncodeAPI.h`) + runtime `System32\nvEncodeAPI64.dll` | Direct `ID3D11Texture2D` (zero-copy ARGB/ABGR or GPU VP NV12) | **Primary H.264 on NVIDIA** (preserves M2 baseline) |
| **Media Foundation Hardware MFT** (`MfHardwareVideoEncoder`) | **AMD (AMF MFT), Intel (QSV/oneVPL MFT), Qualcomm, NVIDIA** | Windows inbox API (`mfplat.lib`, `mfuuid.lib`, `wmcodecdspuuid.lib`), Apache-2.0 clean, zero vendor SDKs | `IMFDXGIDeviceManager` + GPU `ID3D11VideoProcessor` BGRA8->NV12 | **Primary non-NVIDIA H.264 & explicit HEVC** |
| Vendor-specific AMD AMF SDK | AMD only | External AMF headers/SDK | Direct D3D11 | **Deferred/Unnecessary** unless MF HW MFT proves deficient on real AMD hardware |
| Vendor-specific Intel oneVPL SDK | Intel only | External oneVPL headers/dispatcher | Direct D3D11 | **Deferred/Unnecessary** unless MF HW MFT proves deficient on real Intel hardware |

**Rationale:** Windows Media Foundation Hardware MFTs (`MFTEnumEx` with `MFT_ENUM_FLAG_HARDWARE | MFT_ENUM_FLAG_SORTANDFILTER`) are provided by the installed AMD, Intel, Qualcomm, and NVIDIA display drivers, support D3D11 surface input via `IMFDXGIDeviceManager`, expose `ICodecAPI` for low-latency rate control, zero B-frames, dynamic bitrate updates, and forced keyframes, and introduce zero proprietary vendor SDK dependencies.

## 3. Deterministic Selection & Hybrid-GPU LUID Policy

`SelectVideoEncoderFromCapabilities` (`windows/host/VideoEncoderFactory.cpp`) enforces:

1. **Codec negotiation:** `H264` is default. `HEVC` is selected **only** when explicitly requested (`--codec hevc` or `VideoEncoderConfig::Codec == VideoCodec::Hevc`).
2. **Adapter LUID matching:** Capture adapter LUID (`QueryDeviceAdapterIdentity`) is matched against `MFT_ENUM_ADAPTER_LUID` (or NVIDIA adapter LUID for NVENC).
3. **Fallback policy (`EncoderFallbackPolicy`):**
   - `StrictHardwareSameAdapter` *(default)*: Rejects cross-adapter textures (`CrossAdapterFramesRejected`) and software encoders. Never silently falls back to software or CPU staging.
   - `AllowCrossAdapterStaging` *(opt-in `--allow-cross-adapter-staging`)*: Permits cross-adapter GPU->CPU->GPU staging when capture and encoder adapters differ, explicitly setting `CrossAdapterStagingUsed = true` and `GpuOnlyTransfer = false`.
   - `AllowSoftwareDiagnostic`: Diagnostic-only; sets `SoftwareFallbackUsed = true`.
4. **Explicit backend pinning:** `--encoder-backend <auto|nvenc|mf-hw>` never silently falls back to a different backend when an explicit backend is requested.

## 4. Telemetry Honesty Matrix

`VideoEncoderMetricsSnapshot` reports four orthogonal booleans independently:

| Property | Meaning | Direct NVENC (ARGB) | MF HW MFT (BGRA->NV12 via VideoProcessor) | Cross-Adapter Staging |
|---|---|---|---|---|
| `HardwareEncoded` | Encoded by hardware silicon | `true` | `true` | `true` |
| `GpuOnlyTransfer` | No CPU pixel readback on input | `true` | `true` | `false` |
| `ZeroCopyInput` | Direct input texture without GPU format conversion copy | `true` | `false` | `false` |
| `CrossAdapterStagingUsed` | Cross-adapter CPU staging occurred | `false` | `false` | `true` |
| `SoftwareFallbackUsed` | Software encoder used | `false` | `false` | `false` |

## 5. Physical Qualification Status

| Target Hardware | Backend | Status | Observed Evidence / Notes |
|---|---|---|---|
| NVIDIA GeForce RTX 3060 Ti (`VEN_10DE&DEV_2486`) | `Nvenc` (H.264) | Verified (M2 + M3 regression) | `NvencEncoderTests`: `8/8` PASS. `--m2-nvenc-loopback-selftest`: `encoded=60`, `rx_delivered=60`, `decoded=60`, `idr=2`, `reconf_bps=8000000`, `blank=1`, `enc_avg_us=3006`, `enc_p95_us=3603`, `dec_avg_us=2121`, `leaked_bufs=0` (`hw=1, gpuOnly=1, zeroCopy=1, swFallback=0`). |
| NVIDIA GeForce RTX 3060 Ti (`VEN_10DE&DEV_2486`) | `MediaFoundationHardware` (H.264 & HEVC probe) | Verified locally | `MultiGpuEncoderTests --run-gpu-tests --soak-frames 600`: `10/10` CPU + `RealGpuMfHardwareEncoder` (`encoded=600/600`, `decoded=600`, `idr=11`, `fps=246.05`, `qPeak=1`, `qDrops=0`, `encAvgUs=2735`, `encP50Us=2690`, `encP95Us=2896`, `encP99Us=3627`, `hwUrl=1`, `d3d11Aware=1`, `HEVC probe=10/10, 1 keyframe`). `--m3-mf-hw-loopback-selftest`: `encoded=60`, `rx_delivered=60`, `decoded=60`, `idr=2`, `reconf_bps=8000000`, `blank=1`, `enc_avg_us=2767`, `enc_p50_us=2712`, `enc_p95_us=2815`, `enc_p99_us=3080`, `dec_avg_us=1561`, `leaked_bufs=0` (`hw=1, gpuOnly=1, zeroCopy=0, swFallback=0`). *(Root-cause fix: replaced immediate-return event polling after `ProcessInput` with event-driven `BeginGetEvent` + `IMFAsyncCallback` + bounded 12 ms low-latency output wait, reducing average encode latency from `17,136 us` to `2,767 us` and eliminating the trailing-frame drop.)* |
| AMD Radeon GPU (AMF MF HW MFT) | `MediaFoundationHardware` | `PENDING_PHYSICAL_VALIDATION` (`BLOCKED_BY_ENVIRONMENT`) | No AMD GPU installed on local workstation. |
| Intel iGPU / Arc (QSV MF HW MFT) | `MediaFoundationHardware` | `PENDING_PHYSICAL_VALIDATION` (`BLOCKED_BY_ENVIRONMENT`) | Local Ryzen 5 5600 has no integrated GPU. |
