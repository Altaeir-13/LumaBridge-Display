# M3.3 Native Windows Receiver Architecture

## 1. Design & Shared-Core Reuse

The native Windows receiver (`windows/receiver/`) reuses `lumabridge_ffi.dll` (`lb_node_create`, `lb_node_receiver_start`, `lb_node_receiver_get_endpoints`, `lb_node_receiver_poll_event`, `lb_node_receiver_record_frame_timing`, `lb_node_receiver_export_telemetry_json`, `lb_node_receiver_stop`, `lb_node_destroy`) with zero duplicated protocol, cryptography, or session state.

## 2. D3D11VA / Media Foundation Hardware Decode Verification

- `D3d11MfVideoDecoder` enumerates decoders via `MFTEnumEx` (`H264` default, `HEVC` explicit opt-in via `--codec hevc`), binds `IMFDXGIDeviceManager` to the presentation `ID3D11Device` (`D3D11_CREATE_DEVICE_VIDEO_SUPPORT | D3D11_CREATE_DEVICE_BGRA_SUPPORT`), and enforces `MF_SA_D3D11_AWARE`.
- **`HardwareDecodeActive` Honesty:** `HardwareDecodeActive` is set to `true` **only** when a decoded `IMFSample` buffer actually yields an `IMFDXGIBuffer` backed by an `ID3D11Texture2D` GPU surface. Software fallback (`--allow-sw-fallback`) is strictly opt-in diagnostic mode and sets `SoftwareFallbackUsed = true`.

## 3. DXGI Flip-Model SwapChain & ProtectedBlank

- `D3d11SwapChainPresenter` presents NV12 GPU surfaces directly to a `DXGI_SWAP_EFFECT_FLIP_DISCARD` swapchain via `ID3D11VideoProcessor` with aspect-ratio-preserving letterboxing (`ComputeLetterboxRect`), `WM_SIZE` resize handling, `F11` / `Alt+Enter` fullscreen toggle, and `DXGI_ERROR_DEVICE_REMOVED` recovery.
- `ProtectedBlankRecoveryController` clears the swapchain to solid black immediately on `ProtectedBlank`, flushes the decoder, and drops orphan P-frames until a valid keyframe + decoded image recovers.
- In `--headless` diagnostic mode, `present_measured = 0` is passed to `lb_node_receiver_record_frame_timing` so presentation latency remains `unavailable` / `null`.

## Observed Local Qualification Evidence

- **Unit & Hardware Decoder Probe (`WindowsReceiverTests.exe --run-gpu-tests`):** `5/5` CPU unit tests + `RealGpuD3d11VaDecoderInitialization` (`decoder="Microsoft H264 Video Decoder MFT" init=1 swFallback=0` on NVIDIA GeForce RTX 3060 Ti).
- **Two-Process Windows Loopback E2E (`lumabridge_node` -> `lumabridge-windows-receiver.exe --headless`):**
  - `quic-datagram`: `frames_delivered=25`, `packets_submitted_to_decoder=25`, `protected_blanks=1`, `protected_blanks_rendered=1`, `leaked_ffi_buffers=0`, `clock_sync_rtt_us=603`, `decoder_name="Microsoft H264 Video Decoder MFT"`.
  - `tcp-tls`: `frames_delivered=25`, `packets_submitted_to_decoder=25`, `protected_blanks=1`, `protected_blanks_rendered=1`, `leaked_ffi_buffers=0`, `clock_sync_rtt_us=489`, `decoder_name="Microsoft H264 Video Decoder MFT"`.
  - *(Note: `lumabridge_node` synthetic payload mode exercises transport/FFI/ProtectedBlank/buffer-lifecycle end-to-end; two-machine physical Windows-to-Windows `MIRROR` and `EXTEND` streaming remains `PENDING_PHYSICAL_VALIDATION` due to single Windows host availability.)*
