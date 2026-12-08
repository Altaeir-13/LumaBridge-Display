# M3.4 — Native Android Receiver Architecture

## Overview

`M3.4` delivers the native Android receiver application under `android/` wired directly to the shared Rust core via `UniFFI` (`core/crates/lumabridge-ffi/src/uniffi_api.rs`), eliminating any protocol, cryptography, or session-state duplication in Kotlin.

## UniFFI Live Session Contract

The `uniffi` feature of `lumabridge-ffi` exposes:

- `AndroidTransportKind`: `QuicDatagram`, `QuicStream`, `TcpTls`.
- `AndroidPairingApprovalHandler`: synchronous callback trait invoked from the Rust pairing task with `AndroidPairingPrompt` (`peer_device_id_hex`, `cert_fingerprint_hex`, `untrusted_friendly_name`, `auth_mode`), returning explicit `AndroidPairingDecision` (`approved`, `grant_view_only`).
- `AndroidReceiverConfig` / `AndroidReceiverEndpoints`: bind address, transport, resolution/FPS caps, mDNS opt-in, heartbeat timeout, and live ephemeral `pair_addr` / `op_addr` / `pin_ascii`.
- `AndroidReceiverSession`:
  - `new(config, approval_handler)`
  - `endpoints()`
  - `poll_event(timeout_ms)` returning `AndroidMediaEvent` (`None`, `VideoFrame`, `ProtectedBlank`, `SessionClosed`)
  - `record_frame_timing(decode_us, present_us, present_measured)`
  - `export_telemetry_json()`
  - `stop()`

## Hardware Decoding & Surface Lifecycle

- `HardwareCodecSelector` inspects `MediaCodecList(REGULAR_CODECS)` and strictly rejects software decoders (`isSoftwareOnly`, `OMX.google.*`, `c2.android.*`, `OMX.ffmpeg.*`) unless `allowSoftwareFallback` is explicitly enabled.
- `HardwareVideoDecoder` swaps `SurfaceView` outputs via `MediaCodec.setOutputSurface(surface)` on API 23+ when the surface changes and cleanly stops/releases the codec on `surfaceDestroyed`.
- `ProtectedBlankRecovery` guarantees stale private frames are covered immediately in Compose and only cleared once a fresh recovery IDR + same-GOP decoded image renders to the active `Surface`.

## Honest Qualification Status

- **Verified:** Rust workspace tests (`--features uniffi`, including `android_receiver_session_start_endpoints_and_stop`), Android `arm64-v8a` (`API 29`) `.so` cross-compilation via `cargo ndk`, ELF inspection via `llvm-readelf`, and `uniffi-bindgen` Kotlin binding generation.
- **Not verified in offline environment (`KOTLIN_BINDINGS_FULL_COMPILATION_VERIFIED = False`):** Local Gradle `:app:testDebugUnitTest --offline` could not resolve `org.jetbrains.kotlin.android:2.1.20` from the offline cache. Full Gradle APK compilation and JVM unit test execution require online/cached Android Gradle Plugin & Jetpack Compose dependencies.
- **Pending physical validation (`ANDROID_DEVICE_RUNTIME_TESTED = False`):** Physical Android device `MediaCodec` H.264/HEVC execution, Wi-Fi / LAN / USB tethering end-to-end streaming, rotation/backgrounding on device hardware.
