# `lumabridge-windows-receiver` — Native Windows Receiver (M3.3)

Native Windows receiver consuming `lumabridge_ffi.dll` (`lb_node_*`) with D3D11VA/Media Foundation hardware decoding (`IMFDXGIDeviceManager` + `IMFDXGIBuffer` verification), DXGI Flip-Model SwapChain presentation (`ID3D11VideoProcessor` NV12 -> BGRA8 scaling + aspect-ratio letterboxing), and `ProtectedBlank` recovery.

## Build (MSVC x64)

```bat
cl /nologo /std:c++20 /W4 /WX /EHsc /O2 /MD /DNDEBUG /DUNICODE /D_UNICODE /Iwindows\receiver\src /Icore\crates\lumabridge-ffi\include windows\receiver\src\main.cpp windows\receiver\src\Config.cpp windows\receiver\src\D3d11MfVideoDecoder.cpp windows\receiver\src\D3d11SwapChainPresenter.cpp /Foout\ /Fe:out\lumabridge-windows-receiver.exe /link out\lumabridge_ffi.dll.lib d3d11.lib dxgi.lib user32.lib gdi32.lib mfplat.lib mfuuid.lib ole32.lib
```
