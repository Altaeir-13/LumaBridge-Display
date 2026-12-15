# M3.5 — Android USB Transport, Connectivity & AOA Technical Spike

## Supported Transport Paths in M3

1. **Wi-Fi / LAN (Primary):** Standard IPv4/IPv6 network connectivity using `QUIC Datagram`, `QUIC Stream`, or `TCP+TLS` via the shared `lumabridge-transport` Rust crate.
2. **Android USB Tethering (RNDIS / USB NCM — Recommended USB IP Transport):**
   - Exposes a native IPv4 link between Windows and Android without modifying Windows USB class drivers.
   - Supports **all three** LumaBridge transports (`quic-datagram`, `quic-stream`, `tcp-tls`) with identical SPAKE2 pairing, certificate pinning, and mDNS/manual endpoint semantics.
   - Windows helper: `scripts/m3/Find-LumaBridgeUsbAndroidInterface.ps1` discovers active RNDIS/NCM interfaces and reports the host bind IP.
   - Android detection (implemented in the `feature/m3-android-receiver` PR): `UsbNetworkMonitor.kt` monitors `ConnectivityManager` and `NetworkInterface` (`rndis*`, `usb*`, `ncm*`) and surfaces the active USB interface in the Compose UI.
3. **Developer ADB TCP Tunnel (Dev-Only Fallback):**
   - `scripts/m3/Invoke-M3AndroidAdbTunnel.ps1` forwards `PairPort` and `OpPort` over `adb forward` using `tcp-tls` only (ADB does not forward UDP/QUIC datagrams).

## Bounded Technical Spike: Android Open Accessory (AOA v2)

We evaluated implementing a custom raw-USB AOA v2 bulk-endpoint transport vs USB Tethering IP:

| Criterion | USB Tethering (RNDIS / NCM) | Raw AOA v2 Bulk Endpoints |
| :--- | :--- | :--- |
| Windows driver impact | Uses inbox Microsoft RNDIS/NCM class drivers | Requires WinUSB/libusb INF binding or Zadig-style driver swap |
| Transport reuse | Reuses `lumabridge-transport` (QUIC & TLS 1.3) verbatim | Requires framing/mux adapter between USB bulk URBs and Rust `tokio` streams |
| Security boundary | Preserves TLS 1.3 + SPAKE2 + pinned certs end-to-end | Must preserve TLS/SPAKE2 inside AOA byte stream to avoid trust downgrade |
| Setup friction | One tap on Android ("USB tethering") | Custom Android accessory Intent + per-VID/PID driver provisioning on Windows |

**Decision:** USB Tethering IP (`RNDIS` / `NCM`) + dev-only ADB `tcp-tls` tunneling satisfy M3's USB IP connectivity requirements cleanly without introducing fragile Windows WinUSB driver dependencies. Raw AOA v2 remains deferred unless a future milestone explicitly requires non-tethering USB transport.

## Qualification Status

- **Verified offline:** `scripts/m3/Test-M3AndroidUsbTooling.ps1` (`5/5` tests passing with mock RNDIS/ADB inputs).
- **Pending physical validation:** Physical Android device + USB cable validation (`PENDING_PHYSICAL_VALIDATION`, tracked alongside the M3 physical hardware issue).
