# M3.2 Windows Desktop Mirroring (`WindowsMirrorSource`)

## 1. Objective & Semantic Contract

Milestone M3.2 introduces Windows desktop mirroring (`--source-mode mirror`) without requiring installation or activation of `LumaBridgeIddDriver` (`ROOT\DISPLAY\0000`).

- **`MIRROR` vs `EXTEND` Distinction:**
  - `CaptureSourceMode::Mirror` (`LB_DISPLAY_MODE_MIRROR = 1`) ALWAYS reports `IsRealDesktopExtension = false` and never pretends to be a virtual extended monitor.
  - `CaptureSourceMode::Extend` (`LB_DISPLAY_MODE_EXTEND = 2`) continues to use the `LumaBridgeIddDriver` Named Pipe IPC path (`FrameConsumer`) unchanged.
  - By default, `WindowsMirrorSource` excludes LumaBridge virtual displays during monitor enumeration (`ExcludeLumaBridgeVirtualDisplays = true`) to prevent feedback-loop mirroring.

## 2. Capture API Evaluation: DXGI Desktop Duplication vs Windows Graphics Capture (WGC)

| Criterion | DXGI Desktop Duplication (`IDXGIOutputDuplication`) | Windows Graphics Capture (`GraphicsCaptureItem`) |
|---|---|---|
| Minimum OS | Windows 8+ / Windows 10 `19041+` / Windows 11 | Windows 10 `1903+` / Windows 11 |
| Direct D3D11 GPU Texture | Yes (`IDXGIResource` -> `ID3D11Texture2D` on capture adapter) | Requires WinRT `IDirect3DDxgiInterfaceAccess` interop |
| Protected Content & Secure Desktop | Explicit `ProtectedContentMaskedOut`, `E_ACCESSDENIED`, `DXGI_ERROR_ACCESS_LOST` | Respects `WDA_EXCLUDEFROMCAPTURE`, shows yellow border on Win10 |
| Consent / Yellow Border | Standard desktop session duplication without per-window yellow border | Forces yellow capture border on older Win10 builds |
| Window Capture | Requires HWND geometry + `WDA_EXCLUDEFROMCAPTURE` / DWM cloak checks | Native per-HWND capture |

**Selection & Overlapping-Window Isolation:**
- **Monitor mirroring (`MirrorTargetKind::Monitor`):** Uses `DxgiDesktopDuplicationBackend` (`IDXGIOutputDuplication`) on the active desktop monitor.
- **Window mirroring (`MirrorTargetKind::Window`):** Routes to `WgcWindowCaptureBackend` (`IGraphicsCaptureItemInterop::CreateForWindow` + `Direct3D11CaptureFramePool::CreateFreeThreaded`), providing true per-window surface isolation so overlapping windows cannot leak pixels into the captured stream. `DxgiDesktopDuplicationBackend::CreateSession` **fails closed** (`DXGI_ERROR_UNSUPPORTED`) if passed `MirrorTargetKind::Window`, preventing unisolated desktop cropping.

## 3. Protected Content & Security Boundary Guarantees

- `WindowsMirrorSource` NEVER bypasses `WDA_EXCLUDEFROMCAPTURE`, DRM (`ProtectedContentMaskedOut`), or UAC/Winlogon secure desktop (`E_ACCESSDENIED`).
- On any protected-content, secure-desktop, or topology-change event (or window close/minimize), `AcquireNextFrame()` clears `GpuTexture` (preventing stale private pixels from ever being re-encoded) and returns `MirrorFrameStatus::ProtectedBlankRequired` or `ModeOrTopologyChanged`, triggering `SendProtectedBlank` and forcing an IDR on recovery.

## 4. Observed Local Interactive Verification (`WinSta0\Default`)

- `WindowsMirrorSourceTests.exe`: **`11/11` PASS** (including `DxgiBackendRejectsWindowCropAndRoutesWindowToWgc`).
- `lumabridge-host.exe --mirror-capture-selftest` executed in legitimate interactive desktop `session=1`, `winsta=WinSta0` (non-elevated campaign-scoped Scheduled Task, removed after run):
  - `monApi=DxgiDesktopDuplication`, `monFrames=21`, `monSize=1920x1080`
  - `wgcApi=WindowsGraphicsCapture`, `wgcFrames=5`, `blankOnClose=1`, `isExtend=0`
