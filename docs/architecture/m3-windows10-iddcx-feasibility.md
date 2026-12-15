# M3.6 — Windows 10 (`19041+`) IddCx Compatibility Feasibility Study

> **Important Constraint:** This feasibility study was conducted by inspecting the existing driver configuration (`windows/driver/LumaBridgeIddDriver/LumaBridgeIddDriver.inf` and `.vcxproj`) and WDK target constraints without modifying the qualified Windows 11 driver (`ROOT\DISPLAY\0000`). **No physical Windows 10 host was available in this environment**, so Windows 10 virtual-display extension remains **`PENDING_PHYSICAL_VALIDATION`** (`Condicional, investigativo ou indisponível pelas APIs públicas`).

## 1. Current Driver Baseline in `origin/dev`

From `windows/driver/LumaBridgeIddDriver/`:

- **`LumaBridgeIddDriver.inf`:**
  - `Models` decoration: `NT$ARCH$.10.0...22000` (explicitly gates installation to Windows 11 build `22000` and newer).
  - Target sections: `10_CO_X64;10_NI_X64;10_GE_X64`.
  - `UmdfExtensions = IddCx0102`.
- **`LumaBridgeIddDriver.vcxproj`:**
  - `TargetVersion = Windows10`.
  - `UMDF_VERSION_MAJOR = 2`, `UMDF_VERSION_MINOR = 31`, `UMDF_MINIMUM_VERSION_REQUIRED = 25`.
  - `IDDCX_VERSION_MAJOR = 1`, `IDDCX_VERSION_MINOR = 4`, `IDDCX_MINIMUM_VERSION_REQUIRED = 4`.

## 2. API & OS Matrix Analysis for Windows 10 `19041+` (20H1 / 21H2 / 22H2)

| Component | Minimum Required in Current Driver | Inbox Availability on Windows 10 `19041+` | Finding |
| :--- | :--- | :--- | :--- |
| **UMDF 2.25+** | `UMDF_MINIMUM_VERSION_REQUIRED = 25` (`Target=2.31`) | Windows 10 `1803+` ships UMDF `2.25+` (`WUDFx02000.dll` >= `2.25`; Win10 `19041` ships `2.31`) | Compatible at UMDF level. |
| **IddCx 1.4+** | `IDDCX_MINIMUM_VERSION_REQUIRED = 4` (`Target=1.4`) | IddCx `1.4` was introduced in Windows 10 `1903` (build `18362`) and is inbox in `19041+` | Compatible at IddCx 1.4 API level (provided no Win11-only IddCx 1.7+ / HDR / indirect-display DDIs are called unconditionally). |
| **INF OS Build Gate** | `NT$ARCH$.10.0...22000` | Windows 10 `19041`–`19045` builds fail PnP matching against `...22000` | Requires changing INF target build gate to `NT$ARCH$.10.0...19041` (or separate Win10 catalog) **and** re-signing / `chkinf` + `Inf2Cat` validation. |
| **MIRROR Fallback** | `WindowsMirrorSource` (`WGC` / `DXGI Desktop Duplication`) | `WGC` (`CreateForMonitor`) and `DXGI 1.2` Desktop Duplication are inbox on Windows 10 `19041+` without `IddCx` | Windows 10 users can run **MIRROR** mode and **Windows Receiver** (`D3D11VA` / `MF`) without driver installation. |

## 3. Risks & Verification Required Before Claiming Windows 10 Extension

1. **Unverified Runtime Behavior on `19041+`:** Changing the INF target build from `22000` to `19041` requires full `Inf2Cat`, `TestSigning` installation, `WUDFHost.exe` stability soak, and display arrival/departure verification on a physical Windows 10 `19041+` machine.
2. **Driver Signing & Protected Baseline:** Modifying `LumaBridgeIddDriver.inf` without physical Win10 hardware to qualify it would invalidate M2's signed Win11 test baseline without producing Win10 evidence. Therefore, `LumaBridgeIddDriver.inf` is intentionally left unmodified in M3.

## 4. Recommendation & Normative M3 Classification

- **Normative M3 Scope (`UNIVERSAL_ROADMAP.md`):** M3 requires this documented Windows 10 feasibility spike and explicitly states to *"manter Windows 10 como 'não suportado para extensão' até passar integralmente por testes em máquina Windows 10 real"*. Physical Windows 10 certification is **not** a mandatory closure gate for `M3_COMPLETE = True`.
- Keep `LumaBridgeIddDriver.inf` at `22000+` until a dedicated Windows 10 `19041+` test host is available to qualify `NT$ARCH$.10.0...19041`.
- On Windows 10 `19041+` today, **MIRROR mode** (`WindowsMirrorSource`) and **Windows Receiver** (`lumabridge-windows-receiver.exe`) provide the driverless streaming path, while Windows 10 **EXTEND** remains explicitly **not supported (`Condicional, investigativo`)** until physically validated on real Windows 10 hardware.
- Physical campaign procedures for M3 closure are documented in [m3-physical-qualification-runbook.md](../setup/m3-physical-qualification-runbook.md).
