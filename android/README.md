# LumaBridge Display — Native Android Receiver (`M3.4`)

Native Android receiver application built with **Kotlin**, **Jetpack Compose**, **`MediaCodec` hardware decoding**, **`SurfaceView`**, and live **UniFFI** bindings backed by the shared Rust core (`lumabridge-ffi` / `AndroidReceiverSession`).

## Architecture Boundaries

- **Rust core (`core/crates/lumabridge-ffi/src/uniffi_api.rs`):** Owns transport (`QUIC Datagram`, `QUIC Stream`, `TCP+TLS`), SPAKE2 pairing & explicit consent callbacks (`AndroidPairingApprovalHandler`), pinned session certificates, heartbeat supervision, and telemetry export (`export_telemetry_json()`).
- **Kotlin / Android (`android/app/src/main/java/dev/lumabridge/receiver/`):**
  - `MainActivity.kt` — Jetpack Compose UI, pairing approval dialog, aspect-ratio-preserving `SurfaceView`, immersive fullscreen toggle, and ProtectedBlank black-screen overlay.
  - `ReceiverViewModel.kt` — Coroutine poll loop, explicit pairing consent gate (`CompletableDeferred`), auto-reconnect policy, and timing feedback (`recordFrameTiming`).
  - `HardwareVideoDecoder.kt` — Hardware-first `MediaCodec` selector (`HardwareCodecSelector`) with strict software-fallback rejection by default and `Surface` lifecycle management.
  - `ProtectedBlankRecovery.kt` — Post-`ProtectedBlank` keyframe/GOP recovery state machine (handles `gopId == 0` wraparound safely).
  - `UsbNetworkMonitor.kt` — `ConnectivityManager` / `NetworkInterface` monitor detecting Wi-Fi, Ethernet/LAN, and USB tethering (`rndis*` / `usb*` / `ncm*`).
  - `SecureTrustStorage.kt` — Persisted local user consent metadata.
  - `TouchGestureContract.kt` — Normalized viewport gesture contract reserved for future authorized input milestones (view-only enforced in M3).

## Native Library & UniFFI Build

```powershell
$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"
$env:ANDROID_NDK_HOME = "<ANDROID_SDK>\ndk\28.2.13676358"
$env:ANDROID_NDK_ROOT = $env:ANDROID_NDK_HOME

Push-Location core
cargo ndk -t arm64-v8a -P 29 -o ..\android\app\src\main\jniLibs -- build --locked -p lumabridge-ffi --features uniffi --release
cargo run --locked -p lumabridge-ffi --features uniffi-cli --bin uniffi-bindgen -- generate `
  --library target\aarch64-linux-android\release\liblumabridge_ffi.so `
  --language kotlin --out-dir ..\android\app\src\main\java --no-format
Pop-Location
```

*(Generated `.so` and UniFFI `.kt` artifacts stay untracked at build time.)*

## Qualification Status

- **Rust + UniFFI (`AndroidReceiverSession`) unit & integration tests:** Verified on host.
- **Android ARM64 `.so` cross-compile (`cargo ndk`) & Kotlin binding generation (`uniffi-bindgen`):** Verified.
- **Full Gradle 8.13 Kotlin/Compose compilation, `:app:testDebugUnitTest`, and `app-debug.apk` packaging (`liblumabridge_ffi.so` + `libjnidispatch.so`):** Verified (`KOTLIN_BINDINGS_FULL_COMPILATION_VERIFIED = True`, CI gate active in `.github/workflows/ci-ffi-poc.yml`).
- **Physical Android device `MediaCodec` & UI runtime qualification:** `PENDING_PHYSICAL_VALIDATION` (`ANDROID_DEVICE_RUNTIME_TESTED = False`, tracked in Issue #59).
