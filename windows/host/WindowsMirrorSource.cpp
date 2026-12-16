// SPDX-License-Identifier: Apache-2.0
#include "WindowsMirrorSource.h"

#include <dxgi1_5.h>
#include <roapi.h>
#include <winstring.h>
#include <Windows.Graphics.Capture.Interop.h>
#include <windows.graphics.capture.h>
#include <windows.graphics.directx.direct3d11.interop.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstring>
#include <thread>

namespace lumabridge::host {

namespace {

uint64_t
QueryQpcNow() noexcept
{
    LARGE_INTEGER li{};
    (void)QueryPerformanceCounter(&li);
    return (li.QuadPart > 0) ? static_cast<uint64_t>(li.QuadPart) : 0ULL;
}

uint64_t
QueryQpcFreqSafe() noexcept
{
    LARGE_INTEGER li{};
    (void)QueryPerformanceFrequency(&li);
    return (li.QuadPart > 0) ? static_cast<uint64_t>(li.QuadPart) : 10000000ULL;
}

uint32_t
DxgiRotationToDegrees(DXGI_MODE_ROTATION rot) noexcept
{
    switch (rot)
    {
    case DXGI_MODE_ROTATION_ROTATE90:
        return 90U;
    case DXGI_MODE_ROTATION_ROTATE180:
        return 180U;
    case DXGI_MODE_ROTATION_ROTATE270:
        return 270U;
    case DXGI_MODE_ROTATION_IDENTITY:
    case DXGI_MODE_ROTATION_UNSPECIFIED:
    default:
        return 0U;
    }
}

std::string
NarrowAsciiLimited(const wchar_t* wide, size_t maxChars = 128U)
{
    if (wide == nullptr)
    {
        return {};
    }
    std::string out;
    for (size_t i = 0U; i < maxChars && wide[i] != L'\0'; ++i)
    {
        const wchar_t ch = wide[i];
        out.push_back((ch >= 0x20 && ch <= 0x7E) ? static_cast<char>(ch) : '?');
    }
    return out;
}

bool
ContainsCaseInsensitive(const std::string& haystack, const char* needle) noexcept
{
    if (needle == nullptr || needle[0] == '\0')
    {
        return false;
    }
    std::string h = haystack;
    std::string n = needle;
    for (char& ch : h)
    {
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    }
    for (char& ch : n)
    {
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    }
    return h.find(n) != std::string::npos;
}

bool
IsLumaBridgeVirtualDisplayOutput(const std::wstring& deviceName, const std::string& adapterDesc) noexcept
{
    if (ContainsCaseInsensitive(adapterDesc, "lumabridge"))
    {
        return true;
    }
    if (deviceName.empty())
    {
        return false;
    }
    DISPLAY_DEVICEW dd{};
    dd.cb = sizeof(dd);
    if (EnumDisplayDevicesW(deviceName.c_str(), 0U, &dd, 0U) != FALSE)
    {
        const std::string monitorStr = NarrowAsciiLimited(dd.DeviceString);
        const std::string monitorId = NarrowAsciiLimited(dd.DeviceID);
        if (ContainsCaseInsensitive(monitorStr, "lumabridge") ||
            ContainsCaseInsensitive(monitorId, "lumabridge"))
        {
            return true;
        }
    }
    return false;
}

bool
IsDeviceRemovedHr(HRESULT hr) noexcept
{
    return hr == DXGI_ERROR_DEVICE_REMOVED ||
           hr == DXGI_ERROR_DEVICE_RESET ||
           hr == DXGI_ERROR_DEVICE_HUNG ||
           hr == DXGI_ERROR_DRIVER_INTERNAL_ERROR;
}

} // namespace

void
DxgiDesktopDuplicationBackend::EnsureDwmLoaded() noexcept
{
    if (m_dwmModule == nullptr)
    {
        m_dwmModule = LoadLibraryExW(L"dwmapi.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (m_dwmModule != nullptr)
        {
            m_pfnDwmGetWindowAttribute = reinterpret_cast<HRESULT(WINAPI*)(HWND, DWORD, PVOID, DWORD)>(
                GetProcAddress(m_dwmModule, "DwmGetWindowAttribute"));
        }
    }
}

DxgiDesktopDuplicationBackend::~DxgiDesktopDuplicationBackend() noexcept
{
    DestroySession();
    if (m_dwmModule != nullptr)
    {
        FreeLibrary(m_dwmModule);
        m_dwmModule = nullptr;
        m_pfnDwmGetWindowAttribute = nullptr;
    }
}

HRESULT
DxgiDesktopDuplicationBackend::EnumerateMonitors(
    std::vector<MirrorMonitorDescriptor>& outMonitors) noexcept
{
    outMonitors.clear();

    Microsoft::WRL::ComPtr<IDXGIFactory1> factory;
    HRESULT hr = CreateDXGIFactory1(IID_PPV_ARGS(&factory));
    if (FAILED(hr) || factory == nullptr)
    {
        return FAILED(hr) ? hr : E_FAIL;
    }

    uint32_t outputCounter = 0U;
    for (UINT aIdx = 0U;; ++aIdx)
    {
        Microsoft::WRL::ComPtr<IDXGIAdapter1> adapter;
        const HRESULT aHr = factory->EnumAdapters1(aIdx, &adapter);
        if (aHr == DXGI_ERROR_NOT_FOUND)
        {
            break;
        }
        if (FAILED(aHr) || adapter == nullptr)
        {
            continue;
        }

        DXGI_ADAPTER_DESC1 aDesc{};
        if (FAILED(adapter->GetDesc1(&aDesc)))
        {
            continue;
        }
        if ((aDesc.Flags & DXGI_ADAPTER_FLAG_SOFTWARE) != 0U)
        {
            continue;
        }
        const std::string adapterDescStr = NarrowAsciiLimited(aDesc.Description);

        for (UINT oIdx = 0U;; ++oIdx)
        {
            Microsoft::WRL::ComPtr<IDXGIOutput> output;
            const HRESULT oHr = adapter->EnumOutputs(oIdx, &output);
            if (oHr == DXGI_ERROR_NOT_FOUND)
            {
                break;
            }
            if (FAILED(oHr) || output == nullptr)
            {
                continue;
            }

            DXGI_OUTPUT_DESC oDesc{};
            if (FAILED(output->GetDesc(&oDesc)) || oDesc.AttachedToDesktop == FALSE)
            {
                continue;
            }

            const LONG w = oDesc.DesktopCoordinates.right - oDesc.DesktopCoordinates.left;
            const LONG h = oDesc.DesktopCoordinates.bottom - oDesc.DesktopCoordinates.top;
            if (w <= 0 || h <= 0)
            {
                continue;
            }

            MirrorMonitorDescriptor item{};
            item.OutputIndex = outputCounter++;
            item.AdapterLuid = aDesc.AdapterLuid;
            item.VendorId = aDesc.VendorId;
            item.AdapterDescription = adapterDescStr;
            item.DeviceName = oDesc.DeviceName;
            item.Width = static_cast<uint32_t>(w);
            item.Height = static_cast<uint32_t>(h);
            item.RotationDeg = DxgiRotationToDegrees(oDesc.Rotation);
            item.IsPrimary = (oDesc.DesktopCoordinates.left == 0 && oDesc.DesktopCoordinates.top == 0);
            item.IsLumaBridgeVirtualDisplay =
                IsLumaBridgeVirtualDisplayOutput(item.DeviceName, item.AdapterDescription);
            outMonitors.push_back(std::move(item));
        }
    }

    return outMonitors.empty() ? DXGI_ERROR_NOT_FOUND : S_OK;
}

HRESULT
DxgiDesktopDuplicationBackend::CreateSession(
    const MirrorSourceConfig& config,
    MirrorMonitorDescriptor& outActiveMonitor,
    Microsoft::WRL::ComPtr<ID3D11Device>& outDevice,
    Microsoft::WRL::ComPtr<ID3D11DeviceContext>& outContext) noexcept
{
    DestroySession();
    outDevice.Reset();
    outContext.Reset();

    if (config.TargetKind == MirrorTargetKind::Window)
    {
        // Fail closed: DXGI Desktop Duplication captures the composited monitor desktop, so
        // cropping by HWND would expose overlapping windows. Isolated window capture must use WGC.
        return DXGI_ERROR_UNSUPPORTED;
    }
    std::vector<MirrorMonitorDescriptor> allMonitors;
    HRESULT hr = EnumerateMonitors(allMonitors);
    if (FAILED(hr))
    {
        return hr;
    }

    std::vector<MirrorMonitorDescriptor> eligible;
    for (const auto& m : allMonitors)
    {
        if (config.ExcludeLumaBridgeVirtualDisplays && m.IsLumaBridgeVirtualDisplay)
        {
            continue;
        }
        eligible.push_back(m);
    }
    if (eligible.empty())
    {
        return DXGI_ERROR_NOT_FOUND;
    }

    MirrorMonitorDescriptor selected = eligible[0];
    bool matched = false;
    if (!config.PreferredDeviceName.empty())
    {
        for (const auto& m : eligible)
        {
            if (_wcsicmp(m.DeviceName.c_str(), config.PreferredDeviceName.c_str()) == 0)
            {
                selected = m;
                matched = true;
                break;
            }
        }
    }
    if (!matched)
    {
        if (config.MonitorIndex < eligible.size())
        {
            selected = eligible[config.MonitorIndex];
        }
        else
        {
            return E_INVALIDARG;
        }
    }

    Microsoft::WRL::ComPtr<IDXGIFactory1> factory;
    hr = CreateDXGIFactory1(IID_PPV_ARGS(&factory));
    if (FAILED(hr) || factory == nullptr)
    {
        return FAILED(hr) ? hr : E_FAIL;
    }

    Microsoft::WRL::ComPtr<IDXGIAdapter1> targetAdapter;
    Microsoft::WRL::ComPtr<IDXGIOutput> targetOutput;
    for (UINT aIdx = 0U;; ++aIdx)
    {
        Microsoft::WRL::ComPtr<IDXGIAdapter1> adapter;
        if (factory->EnumAdapters1(aIdx, &adapter) == DXGI_ERROR_NOT_FOUND)
        {
            break;
        }
        if (adapter == nullptr)
        {
            continue;
        }
        DXGI_ADAPTER_DESC1 aDesc{};
        if (FAILED(adapter->GetDesc1(&aDesc)))
        {
            continue;
        }
        if (aDesc.AdapterLuid.LowPart != selected.AdapterLuid.LowPart ||
            aDesc.AdapterLuid.HighPart != selected.AdapterLuid.HighPart)
        {
            continue;
        }
        for (UINT oIdx = 0U;; ++oIdx)
        {
            Microsoft::WRL::ComPtr<IDXGIOutput> output;
            if (adapter->EnumOutputs(oIdx, &output) == DXGI_ERROR_NOT_FOUND)
            {
                break;
            }
            if (output == nullptr)
            {
                continue;
            }
            DXGI_OUTPUT_DESC oDesc{};
            if (SUCCEEDED(output->GetDesc(&oDesc)) &&
                _wcsicmp(oDesc.DeviceName, selected.DeviceName.c_str()) == 0)
            {
                targetAdapter = adapter;
                targetOutput = output;
                break;
            }
        }
        if (targetOutput != nullptr)
        {
            break;
        }
    }

    if (targetAdapter == nullptr || targetOutput == nullptr)
    {
        return DXGI_ERROR_NOT_FOUND;
    }

    static const D3D_FEATURE_LEVEL kLevels[] = {
        D3D_FEATURE_LEVEL_11_1,
        D3D_FEATURE_LEVEL_11_0,
    };
    D3D_FEATURE_LEVEL chosen = D3D_FEATURE_LEVEL_11_0;
    const UINT flags = D3D11_CREATE_DEVICE_BGRA_SUPPORT | D3D11_CREATE_DEVICE_VIDEO_SUPPORT;
    hr = D3D11CreateDevice(
        targetAdapter.Get(),
        D3D_DRIVER_TYPE_UNKNOWN,
        nullptr,
        flags,
        kLevels,
        ARRAYSIZE(kLevels),
        D3D11_SDK_VERSION,
        &m_device,
        &chosen,
        &m_context);
    if (FAILED(hr) || m_device == nullptr || m_context == nullptr)
    {
        DestroySession();
        return FAILED(hr) ? hr : E_FAIL;
    }

    Microsoft::WRL::ComPtr<IDXGIOutput5> output5;
    if (SUCCEEDED(targetOutput.As(&output5)) && output5 != nullptr)
    {
        const DXGI_FORMAT supportedFormats[] = {DXGI_FORMAT_B8G8R8A8_UNORM};
        hr = output5->DuplicateOutput1(
            m_device.Get(),
            0U,
            static_cast<UINT>(ARRAYSIZE(supportedFormats)),
            supportedFormats,
            &m_duplication);
    }
    if (m_duplication == nullptr)
    {
        Microsoft::WRL::ComPtr<IDXGIOutput1> output1;
        hr = targetOutput.As(&output1);
        if (FAILED(hr) || output1 == nullptr)
        {
            DestroySession();
            return FAILED(hr) ? hr : E_NOINTERFACE;
        }

        hr = output1->DuplicateOutput(m_device.Get(), &m_duplication);
    }
    if (FAILED(hr) || m_duplication == nullptr)
    {
        DestroySession();
        return FAILED(hr) ? hr : E_FAIL;
    }
    m_hasReceivedVisualFrame = false;

    DXGI_OUTDUPL_DESC duplDesc{};
    m_duplication->GetDesc(&duplDesc);
    m_width = (duplDesc.ModeDesc.Width > 0U) ? duplDesc.ModeDesc.Width : selected.Width;
    m_height = (duplDesc.ModeDesc.Height > 0U) ? duplDesc.ModeDesc.Height : selected.Height;
    m_rotationDeg = DxgiRotationToDegrees(duplDesc.Rotation);

    m_windowTarget = WindowTargetInfo{};
    if (config.TargetKind == MirrorTargetKind::Window && config.TargetHwnd != nullptr)
    {
        m_windowTarget.IsWindow = true;
        m_windowTarget.Hwnd = config.TargetHwnd;
        DXGI_OUTPUT_DESC outDesc{};
        if (SUCCEEDED(targetOutput->GetDesc(&outDesc)))
        {
            m_windowTarget.MonitorRect = outDesc.DesktopCoordinates;
        }
        else
        {
            m_windowTarget.MonitorRect = RECT{0, 0, static_cast<LONG>(m_width), static_cast<LONG>(m_height)};
        }
    }

    selected.Width = m_width;
    selected.Height = m_height;
    selected.RotationDeg = m_rotationDeg;
    outActiveMonitor = selected;
    outDevice = m_device;
    outContext = m_context;
    return S_OK;
}

HRESULT
DxgiDesktopDuplicationBackend::EnsureCopyTexture(
    uint32_t width,
    uint32_t height,
    DXGI_FORMAT format) noexcept
{
    (void)format;
    if (m_device == nullptr)
    {
        return E_NOT_VALID_STATE;
    }
    constexpr DXGI_FORMAT kNormalizedFormat = DXGI_FORMAT_B8G8R8A8_UNORM;
    bool allAllocated = true;
    for (size_t i = 0U; i < kCopyRingSize; ++i)
    {
        if (m_workingCopyRing[i] == nullptr)
        {
            allAllocated = false;
            break;
        }
    }
    if (allAllocated && m_width == width && m_height == height && m_format == kNormalizedFormat)
    {
        return S_OK;
    }

    for (auto& slot : m_workingCopyRing)
    {
        slot.Reset();
    }
    D3D11_TEXTURE2D_DESC desc{};
    desc.Width = width;
    desc.Height = height;
    desc.MipLevels = 1U;
    desc.ArraySize = 1U;
    desc.Format = kNormalizedFormat;
    desc.SampleDesc.Count = 1U;
    desc.Usage = D3D11_USAGE_DEFAULT;
    desc.BindFlags = D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE;

    for (size_t i = 0U; i < kCopyRingSize; ++i)
    {
        const HRESULT hr = m_device->CreateTexture2D(&desc, nullptr, &m_workingCopyRing[i]);
        if (FAILED(hr) || m_workingCopyRing[i] == nullptr)
        {
            for (auto& slot : m_workingCopyRing)
            {
                slot.Reset();
            }
            return FAILED(hr) ? hr : E_FAIL;
        }
    }
    m_width = width;
    m_height = height;
    m_format = kNormalizedFormat;
    m_copyRingCursor = 0U;
    return S_OK;
}

HRESULT
DxgiDesktopDuplicationBackend::EnsureFormatConverterProcessor(
    uint32_t srcWidth,
    uint32_t srcHeight,
    uint32_t dstWidth,
    uint32_t dstHeight) noexcept
{
    if (m_device == nullptr || m_context == nullptr)
    {
        return E_NOT_VALID_STATE;
    }
    if (m_videoProcessor != nullptr &&
        m_vpSrcWidth == srcWidth &&
        m_vpSrcHeight == srcHeight &&
        m_vpDstWidth == dstWidth &&
        m_vpDstHeight == dstHeight)
    {
        return S_OK;
    }

    m_videoProcessor.Reset();
    m_videoProcEnum.Reset();
    if (m_videoDevice == nullptr)
    {
        HRESULT hr = m_device.As(&m_videoDevice);
        if (FAILED(hr) || m_videoDevice == nullptr)
        {
            return FAILED(hr) ? hr : E_NOINTERFACE;
        }
    }
    if (m_videoContext == nullptr)
    {
        HRESULT hr = m_context.As(&m_videoContext);
        if (FAILED(hr) || m_videoContext == nullptr)
        {
            return FAILED(hr) ? hr : E_NOINTERFACE;
        }
    }

    D3D11_VIDEO_PROCESSOR_CONTENT_DESC contentDesc{};
    contentDesc.InputFrameFormat = D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE;
    contentDesc.InputWidth = srcWidth;
    contentDesc.InputHeight = srcHeight;
    contentDesc.OutputWidth = dstWidth;
    contentDesc.OutputHeight = dstHeight;
    contentDesc.Usage = D3D11_VIDEO_USAGE_OPTIMAL_SPEED;

    HRESULT hr = m_videoDevice->CreateVideoProcessorEnumerator(&contentDesc, &m_videoProcEnum);
    if (FAILED(hr) || m_videoProcEnum == nullptr)
    {
        return FAILED(hr) ? hr : E_FAIL;
    }
    hr = m_videoDevice->CreateVideoProcessor(m_videoProcEnum.Get(), 0U, &m_videoProcessor);
    if (FAILED(hr) || m_videoProcessor == nullptr)
    {
        return FAILED(hr) ? hr : E_FAIL;
    }

    m_vpSrcWidth = srcWidth;
    m_vpSrcHeight = srcHeight;
    m_vpDstWidth = dstWidth;
    m_vpDstHeight = dstHeight;
    return S_OK;
}

HRESULT
DxgiDesktopDuplicationBackend::CopyOrConvertToBgraRingSlot(
    ID3D11Texture2D* srcTex,
    DXGI_FORMAT srcFormat,
    uint32_t srcWidth,
    uint32_t srcHeight,
    uint32_t copyW,
    uint32_t copyH,
    UINT srcLeft,
    UINT srcTop,
    bool useSubregion,
    ID3D11Texture2D* dstTex,
    bool& outConverted) noexcept
{
    outConverted = false;
    if (srcTex == nullptr || dstTex == nullptr || m_context == nullptr)
    {
        return E_INVALIDARG;
    }

    if (srcFormat == DXGI_FORMAT_B8G8R8A8_UNORM || srcFormat == DXGI_FORMAT_B8G8R8A8_UNORM_SRGB)
    {
        if (useSubregion)
        {
            D3D11_BOX box{srcLeft, srcTop, 0U, srcLeft + copyW, srcTop + copyH, 1U};
            m_context->CopySubresourceRegion(dstTex, 0U, 0U, 0U, 0U, srcTex, 0U, &box);
        }
        else
        {
            m_context->CopyResource(dstTex, srcTex);
        }
        return S_OK;
    }

    HRESULT hr = EnsureFormatConverterProcessor(srcWidth, srcHeight, copyW, copyH);
    if (FAILED(hr))
    {
        return hr;
    }

    D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC ivDesc{};
    ivDesc.FourCC = 0U;
    ivDesc.ViewDimension = D3D11_VPIV_DIMENSION_TEXTURE2D;
    ivDesc.Texture2D.MipSlice = 0U;
    ivDesc.Texture2D.ArraySlice = 0U;

    Microsoft::WRL::ComPtr<ID3D11VideoProcessorInputView> inView;
    hr = m_videoDevice->CreateVideoProcessorInputView(srcTex, m_videoProcEnum.Get(), &ivDesc, &inView);
    if (FAILED(hr) || inView == nullptr)
    {
        return FAILED(hr) ? hr : E_FAIL;
    }

    D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC ovDesc{};
    ovDesc.ViewDimension = D3D11_VPOV_DIMENSION_TEXTURE2D;
    ovDesc.Texture2D.MipSlice = 0U;

    Microsoft::WRL::ComPtr<ID3D11VideoProcessorOutputView> outView;
    hr = m_videoDevice->CreateVideoProcessorOutputView(dstTex, m_videoProcEnum.Get(), &ovDesc, &outView);
    if (FAILED(hr) || outView == nullptr)
    {
        return FAILED(hr) ? hr : E_FAIL;
    }

    RECT srcRect{
        static_cast<LONG>(srcLeft),
        static_cast<LONG>(srcTop),
        static_cast<LONG>(srcLeft + copyW),
        static_cast<LONG>(srcTop + copyH)};
    RECT dstRect{0, 0, static_cast<LONG>(copyW), static_cast<LONG>(copyH)};
    m_videoContext->VideoProcessorSetStreamSourceRect(m_videoProcessor.Get(), 0U, TRUE, &srcRect);
    m_videoContext->VideoProcessorSetStreamDestRect(m_videoProcessor.Get(), 0U, TRUE, &dstRect);
    m_videoContext->VideoProcessorSetOutputTargetRect(m_videoProcessor.Get(), TRUE, &dstRect);

    D3D11_VIDEO_PROCESSOR_STREAM stream{};
    stream.Enable = TRUE;
    stream.pInputSurface = inView.Get();
    hr = m_videoContext->VideoProcessorBlt(m_videoProcessor.Get(), outView.Get(), 0U, 1U, &stream);
    if (SUCCEEDED(hr))
    {
        outConverted = true;
    }
    return hr;
}

HRESULT
DxgiDesktopDuplicationBackend::AcquireNextFrame(
    uint32_t timeoutMs,
    bool includeCursor,
    MirrorBackendFrame& outFrame) noexcept
{
    outFrame = MirrorBackendFrame{};
    if (m_duplication == nullptr || m_device == nullptr || m_context == nullptr)
    {
        outFrame.Status = MirrorFrameStatus::FatalError;
        outFrame.RawHResult = E_NOT_VALID_STATE;
        return E_NOT_VALID_STATE;
    }

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
    DXGI_OUTDUPL_FRAME_INFO frameInfo{};
    Microsoft::WRL::ComPtr<IDXGIResource> desktopResource;

    while (true)
    {
        UINT remainingMs = 0U;
        if (timeoutMs > 0U)
        {
            const auto now = std::chrono::steady_clock::now();
            if (now < deadline)
            {
                const auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
                remainingMs = static_cast<UINT>((std::max<long long>)(1LL, rem));
            }
        }

        desktopResource.Reset();
        frameInfo = DXGI_OUTDUPL_FRAME_INFO{};
        const HRESULT hr = m_duplication->AcquireNextFrame(remainingMs, &frameInfo, &desktopResource);
        outFrame.RawHResult = hr;

        if (hr == DXGI_ERROR_WAIT_TIMEOUT)
        {
            outFrame.Status = MirrorFrameStatus::TimeoutNoNewFrame;
            return S_OK;
        }
        if (hr == E_ACCESSDENIED)
        {
            // UAC / Winlogon secure desktop active: never emit stale pixels.
            outFrame.Status = MirrorFrameStatus::ProtectedBlankRequired;
            outFrame.ProtectedContentDetected = true;
            return S_OK;
        }
        if (hr == DXGI_ERROR_ACCESS_LOST || hr == DXGI_ERROR_SESSION_DISCONNECTED)
        {
            DestroySession();
            outFrame.Status = MirrorFrameStatus::ModeOrTopologyChanged;
            return S_OK;
        }
        if (IsDeviceRemovedHr(hr))
        {
            DestroySession();
            outFrame.Status = MirrorFrameStatus::DeviceLost;
            return hr;
        }
        if (FAILED(hr) || desktopResource == nullptr)
        {
            outFrame.Status = MirrorFrameStatus::FatalError;
            return FAILED(hr) ? hr : E_FAIL;
        }

        if (frameInfo.ProtectedContentMaskedOut != FALSE)
        {
            (void)m_duplication->ReleaseFrame();
            outFrame.Status = MirrorFrameStatus::ProtectedBlankRequired;
            outFrame.ProtectedContentDetected = true;
            return S_OK;
        }

        const bool hasVisualUpdate =
            (frameInfo.LastPresentTime.QuadPart != 0LL) || (frameInfo.AccumulatedFrames > 0U);
        const bool isCursorOnly =
            (!hasVisualUpdate && frameInfo.LastMouseUpdateTime.QuadPart != 0LL);
        if (isCursorOnly || (!hasVisualUpdate && m_hasReceivedVisualFrame))
        {
            (void)m_duplication->ReleaseFrame();
            if (isCursorOnly)
            {
                ++outFrame.CursorOnlyUpdatesSkipped;
            }
            else
            {
                ++outFrame.NonVisualAcquiresSkipped;
            }
            if (timeoutMs == 0U || std::chrono::steady_clock::now() >= deadline)
            {
                outFrame.Status = MirrorFrameStatus::TimeoutNoNewFrame;
                outFrame.RawHResult = DXGI_ERROR_WAIT_TIMEOUT;
                return S_OK;
            }
            continue;
        }

        Microsoft::WRL::ComPtr<ID3D11Texture2D> candidateTex;
        const HRESULT candidateTexHr = desktopResource.As(&candidateTex);
        if (SUCCEEDED(candidateTexHr) && candidateTex != nullptr && !hasVisualUpdate)
        {
            D3D11_TEXTURE2D_DESC candDesc{};
            candidateTex->GetDesc(&candDesc);
            if (candDesc.Format != DXGI_FORMAT_B8G8R8A8_UNORM &&
                candDesc.Format != DXGI_FORMAT_B8G8R8A8_UNORM_SRGB)
            {
                (void)m_duplication->ReleaseFrame();
                ++outFrame.NonVisualAcquiresSkipped;
                if (timeoutMs == 0U || std::chrono::steady_clock::now() >= deadline)
                {
                    outFrame.Status = MirrorFrameStatus::TimeoutNoNewFrame;
                    outFrame.RawHResult = DXGI_ERROR_WAIT_TIMEOUT;
                    return S_OK;
                }
                continue;
            }
        }

        if (hasVisualUpdate)
        {
            m_hasReceivedVisualFrame = true;
        }
        break;
    }

    struct ScopedDuplRelease final
    {
        IDXGIOutputDuplication* Dupl;
        ~ScopedDuplRelease() noexcept
        {
            if (Dupl != nullptr)
            {
                (void)Dupl->ReleaseFrame();
            }
        }
    } releaseGuard{m_duplication.Get()};

    Microsoft::WRL::ComPtr<ID3D11Texture2D> desktopTex;
    HRESULT texHr = desktopResource.As(&desktopTex);
    if (FAILED(texHr) || desktopTex == nullptr)
    {
        outFrame.Status = MirrorFrameStatus::FatalError;
        outFrame.RawHResult = texHr;
        return texHr;
    }

    D3D11_TEXTURE2D_DESC srcDesc{};
    desktopTex->GetDesc(&srcDesc);
    if (srcDesc.Width == 0U || srcDesc.Height == 0U)
    {
        outFrame.Status = MirrorFrameStatus::FatalError;
        outFrame.RawHResult = E_FAIL;
        return E_FAIL;
    }

    uint32_t copyW = srcDesc.Width;
    uint32_t copyH = srcDesc.Height;
    UINT srcLeft = 0U;
    UINT srcTop = 0U;
    bool useSubregion = false;

    if (m_windowTarget.IsWindow && m_windowTarget.Hwnd != nullptr)
    {
        RECT wndRc{};
        if (GetWindowRect(m_windowTarget.Hwnd, &wndRc) == FALSE)
        {
            outFrame.Status = MirrorFrameStatus::ProtectedBlankRequired;
            return S_OK;
        }
        RECT clipped{};
        clipped.left = (std::max)(wndRc.left, m_windowTarget.MonitorRect.left);
        clipped.top = (std::max)(wndRc.top, m_windowTarget.MonitorRect.top);
        clipped.right = (std::min)(wndRc.right, m_windowTarget.MonitorRect.right);
        clipped.bottom = (std::min)(wndRc.bottom, m_windowTarget.MonitorRect.bottom);
        if (clipped.right <= clipped.left + 1 || clipped.bottom <= clipped.top + 1)
        {
            outFrame.Status = MirrorFrameStatus::ProtectedBlankRequired;
            return S_OK;
        }
        srcLeft = static_cast<UINT>(clipped.left - m_windowTarget.MonitorRect.left);
        srcTop = static_cast<UINT>(clipped.top - m_windowTarget.MonitorRect.top);
        copyW = static_cast<uint32_t>(clipped.right - clipped.left) & ~1U;
        copyH = static_cast<uint32_t>(clipped.bottom - clipped.top) & ~1U;
        if (copyW < 2U || copyH < 2U)
        {
            outFrame.Status = MirrorFrameStatus::ProtectedBlankRequired;
            return S_OK;
        }
        useSubregion = true;
    }

    const HRESULT copyHr = EnsureCopyTexture(copyW, copyH, srcDesc.Format);
    const size_t slotIdx = m_copyRingCursor % kCopyRingSize;
    m_copyRingCursor = (m_copyRingCursor + 1U) % kCopyRingSize;
    ID3D11Texture2D* dstTex = m_workingCopyRing[slotIdx].Get();
    if (FAILED(copyHr) || dstTex == nullptr)
    {
        outFrame.Status = IsDeviceRemovedHr(copyHr) ? MirrorFrameStatus::DeviceLost : MirrorFrameStatus::FatalError;
        outFrame.RawHResult = copyHr;
        return copyHr;
    }

    bool converted = false;
    const HRESULT normHr = CopyOrConvertToBgraRingSlot(
        desktopTex.Get(),
        srcDesc.Format,
        srcDesc.Width,
        srcDesc.Height,
        copyW,
        copyH,
        srcLeft,
        srcTop,
        useSubregion,
        dstTex,
        converted);
    if (FAILED(normHr))
    {
        outFrame.Status = IsDeviceRemovedHr(normHr) ? MirrorFrameStatus::DeviceLost : MirrorFrameStatus::FatalError;
        outFrame.RawHResult = normHr;
        return normHr;
    }
    if (converted)
    {
        ++outFrame.FormatConversionsPerformed;
    }

    outFrame.Status = MirrorFrameStatus::Acquired;
    outFrame.Width = copyW;
    outFrame.Height = copyH;
    outFrame.RotationDeg = m_rotationDeg;
    outFrame.PointerVisible = includeCursor && (frameInfo.PointerPosition.Visible != FALSE);
    outFrame.PointerX = frameInfo.PointerPosition.Position.x;
    outFrame.PointerY = frameInfo.PointerPosition.Position.y;
    outFrame.ProtectedContentDetected = false;
    outFrame.GpuTexture = m_workingCopyRing[slotIdx];
    return S_OK;
}

void
DxgiDesktopDuplicationBackend::DestroySession() noexcept
{
    for (auto& slot : m_workingCopyRing)
    {
        slot.Reset();
    }
    m_videoProcessor.Reset();
    m_videoProcEnum.Reset();
    m_videoContext.Reset();
    m_videoDevice.Reset();
    m_vpSrcWidth = 0U;
    m_vpSrcHeight = 0U;
    m_vpDstWidth = 0U;
    m_vpDstHeight = 0U;
    m_copyRingCursor = 0U;
    m_hasReceivedVisualFrame = false;
    m_windowTarget = WindowTargetInfo{};
    m_duplication.Reset();
    m_context.Reset();
    m_device.Reset();
    m_width = 0U;
    m_height = 0U;
    m_rotationDeg = 0U;
    m_format = DXGI_FORMAT_UNKNOWN;
}

bool
DxgiDesktopDuplicationBackend::IsWindowTargetProtectedOrUnavailable(
    HWND hwnd,
    bool& outProtectedContent) noexcept
{
    outProtectedContent = false;
    if (hwnd == nullptr || IsWindow(hwnd) == FALSE || IsWindowVisible(hwnd) == FALSE || IsIconic(hwnd) != FALSE)
    {
        return true;
    }

    DWORD affinity = WDA_NONE;
    if (GetWindowDisplayAffinity(hwnd, &affinity) == FALSE)
    {
        // Conservatively treat inaccessible/higher-integrity windows as protected.
        outProtectedContent = true;
        return true;
    }
    if (affinity != WDA_NONE)
    {
        outProtectedContent = true;
        return true;
    }

    EnsureDwmLoaded();
    if (m_pfnDwmGetWindowAttribute != nullptr)
    {
        DWORD cloaked = 0U;
        constexpr DWORD kDwmwaCloaked = 14U;
        if (SUCCEEDED(m_pfnDwmGetWindowAttribute(hwnd, kDwmwaCloaked, &cloaked, sizeof(cloaked))) && cloaked != 0U)
        {
            return true;
        }
    }

    RECT rc{};
    if (GetWindowRect(hwnd, &rc) == FALSE || (rc.right - rc.left) <= 0 || (rc.bottom - rc.top) <= 0)
    {
        return true;
    }

    return false;
}

struct WgcWindowCaptureBackend::Impl final
{
    using FnRoInitialize = HRESULT(WINAPI*)(RO_INIT_TYPE);
    using FnRoGetActivationFactory = HRESULT(WINAPI*)(HSTRING, REFIID, void**);
    using FnWindowsCreateStringReference = HRESULT(WINAPI*)(PCWSTR, UINT32, HSTRING_HEADER*, HSTRING*);
    using FnCreateDirect3D11DeviceFromDXGIDevice = HRESULT(WINAPI*)(IDXGIDevice*, IInspectable**);

    HMODULE CombaseModule{nullptr};
    HMODULE D3d11Module{nullptr};
    HMODULE DwmModule{nullptr};
    HRESULT(WINAPI* PfnDwmGetWindowAttribute)(HWND, DWORD, PVOID, DWORD){nullptr};
    FnRoInitialize PfnRoInitialize{nullptr};
    FnRoGetActivationFactory PfnRoGetActivationFactory{nullptr};
    FnWindowsCreateStringReference PfnWinCreateStrRef{nullptr};
    FnCreateDirect3D11DeviceFromDXGIDevice PfnCreateD3dDevice{nullptr};

    Microsoft::WRL::ComPtr<ID3D11Device> Device{};
    Microsoft::WRL::ComPtr<ID3D11DeviceContext> Context{};
    Microsoft::WRL::ComPtr<ABI::Windows::Graphics::DirectX::Direct3D11::IDirect3DDevice> WinRtDevice{};
    Microsoft::WRL::ComPtr<ABI::Windows::Graphics::Capture::IGraphicsCaptureItem> CaptureItem{};
    Microsoft::WRL::ComPtr<ABI::Windows::Graphics::Capture::IDirect3D11CaptureFramePool> FramePool{};
    Microsoft::WRL::ComPtr<ABI::Windows::Graphics::Capture::IGraphicsCaptureSession> CaptureSession{};
    static constexpr size_t kWgcCopyRingSize = 3U;
    Microsoft::WRL::ComPtr<ID3D11Texture2D> WorkingCopyRing[kWgcCopyRingSize]{};
    size_t CopyRingCursor{0U};
    uint32_t Width{0U};
    uint32_t Height{0U};
    HWND TargetHwnd{nullptr};

    bool EnsureModulesLoaded() noexcept
    {
        if (CombaseModule == nullptr)
        {
            CombaseModule = LoadLibraryExW(L"combase.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
            if (CombaseModule != nullptr)
            {
                PfnRoInitialize = reinterpret_cast<FnRoInitialize>(GetProcAddress(CombaseModule, "RoInitialize"));
                PfnRoGetActivationFactory =
                    reinterpret_cast<FnRoGetActivationFactory>(GetProcAddress(CombaseModule, "RoGetActivationFactory"));
                PfnWinCreateStrRef = reinterpret_cast<FnWindowsCreateStringReference>(
                    GetProcAddress(CombaseModule, "WindowsCreateStringReference"));
            }
        }
        if (D3d11Module == nullptr)
        {
            D3d11Module = LoadLibraryExW(L"d3d11.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
            if (D3d11Module != nullptr)
            {
                PfnCreateD3dDevice = reinterpret_cast<FnCreateDirect3D11DeviceFromDXGIDevice>(
                    GetProcAddress(D3d11Module, "CreateDirect3D11DeviceFromDXGIDevice"));
            }
        }
        if (DwmModule == nullptr)
        {
            DwmModule = LoadLibraryExW(L"dwmapi.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
            if (DwmModule != nullptr)
            {
                PfnDwmGetWindowAttribute = reinterpret_cast<HRESULT(WINAPI*)(HWND, DWORD, PVOID, DWORD)>(
                    GetProcAddress(DwmModule, "DwmGetWindowAttribute"));
            }
        }
        return PfnRoGetActivationFactory != nullptr && PfnWinCreateStrRef != nullptr && PfnCreateD3dDevice != nullptr;
    }

    HRESULT EnsureCopyTexture(uint32_t w, uint32_t h) noexcept
    {
        if (Device == nullptr || w == 0U || h == 0U)
        {
            return E_NOT_VALID_STATE;
        }
        bool allAllocated = true;
        for (size_t i = 0U; i < kWgcCopyRingSize; ++i)
        {
            if (WorkingCopyRing[i] == nullptr)
            {
                allAllocated = false;
                break;
            }
        }
        if (allAllocated && Width == w && Height == h)
        {
            return S_OK;
        }
        for (auto& slot : WorkingCopyRing)
        {
            slot.Reset();
        }
        D3D11_TEXTURE2D_DESC desc{};
        desc.Width = w;
        desc.Height = h;
        desc.MipLevels = 1U;
        desc.ArraySize = 1U;
        desc.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
        desc.SampleDesc.Count = 1U;
        desc.Usage = D3D11_USAGE_DEFAULT;
        desc.BindFlags = D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE;
        for (size_t i = 0U; i < kWgcCopyRingSize; ++i)
        {
            const HRESULT hr = Device->CreateTexture2D(&desc, nullptr, &WorkingCopyRing[i]);
            if (FAILED(hr) || WorkingCopyRing[i] == nullptr)
            {
                for (auto& slot : WorkingCopyRing)
                {
                    slot.Reset();
                }
                return FAILED(hr) ? hr : E_FAIL;
            }
        }
        Width = w;
        Height = h;
        CopyRingCursor = 0U;
        return S_OK;
    }

    void Destroy() noexcept
    {
        if (CaptureSession != nullptr)
        {
            Microsoft::WRL::ComPtr<ABI::Windows::Foundation::IClosable> closable;
            if (SUCCEEDED(CaptureSession.As(&closable)) && closable != nullptr)
            {
                (void)closable->Close();
            }
            CaptureSession.Reset();
        }
        if (FramePool != nullptr)
        {
            Microsoft::WRL::ComPtr<ABI::Windows::Foundation::IClosable> closable;
            if (SUCCEEDED(FramePool.As(&closable)) && closable != nullptr)
            {
                (void)closable->Close();
            }
            FramePool.Reset();
        }
        CaptureItem.Reset();
        WinRtDevice.Reset();
        for (auto& slot : WorkingCopyRing)
        {
            slot.Reset();
        }
        Context.Reset();
        Device.Reset();
        Width = 0U;
        Height = 0U;
        TargetHwnd = nullptr;
        CopyRingCursor = 0U;
    }

    ~Impl() noexcept
    {
        Destroy();
        if (DwmModule != nullptr)
        {
            FreeLibrary(DwmModule);
        }
        if (D3d11Module != nullptr)
        {
            FreeLibrary(D3d11Module);
        }
        if (CombaseModule != nullptr)
        {
            FreeLibrary(CombaseModule);
        }
    }
};

WgcWindowCaptureBackend::WgcWindowCaptureBackend() noexcept
    : m_impl(std::make_unique<Impl>())
{
}

WgcWindowCaptureBackend::~WgcWindowCaptureBackend() noexcept = default;

HRESULT
WgcWindowCaptureBackend::EnumerateMonitors(std::vector<MirrorMonitorDescriptor>& outMonitors) noexcept
{
    outMonitors.clear();
    return DXGI_ERROR_NOT_FOUND;
}

bool
WgcWindowCaptureBackend::IsWindowTargetProtectedOrUnavailable(
    HWND hwnd,
    bool& outProtectedContent) noexcept
{
    outProtectedContent = false;
    if (hwnd == nullptr || IsWindow(hwnd) == FALSE || IsWindowVisible(hwnd) == FALSE || IsIconic(hwnd) != FALSE)
    {
        return true;
    }

    DWORD affinity = WDA_NONE;
    if (GetWindowDisplayAffinity(hwnd, &affinity) == FALSE)
    {
        outProtectedContent = true;
        return true;
    }
    if (affinity != WDA_NONE)
    {
        outProtectedContent = true;
        return true;
    }

    if (m_impl != nullptr && m_impl->EnsureModulesLoaded() && m_impl->PfnDwmGetWindowAttribute != nullptr)
    {
        DWORD cloaked = 0U;
        constexpr DWORD kDwmwaCloaked = 14U;
        if (SUCCEEDED(m_impl->PfnDwmGetWindowAttribute(hwnd, kDwmwaCloaked, &cloaked, sizeof(cloaked))) && cloaked != 0U)
        {
            return true;
        }
    }

    RECT rc{};
    if (GetWindowRect(hwnd, &rc) == FALSE || (rc.right - rc.left) <= 0 || (rc.bottom - rc.top) <= 0)
    {
        return true;
    }
    return false;
}

HRESULT
WgcWindowCaptureBackend::CreateSession(
    const MirrorSourceConfig& config,
    MirrorMonitorDescriptor& outActiveMonitor,
    Microsoft::WRL::ComPtr<ID3D11Device>& outDevice,
    Microsoft::WRL::ComPtr<ID3D11DeviceContext>& outContext) noexcept
{
    DestroySession();
    outDevice.Reset();
    outContext.Reset();
    outActiveMonitor = MirrorMonitorDescriptor{};

    if (m_impl == nullptr || config.TargetKind != MirrorTargetKind::Window || config.TargetHwnd == nullptr)
    {
        return E_INVALIDARG;
    }

    bool isProtected = false;
    if (IsWindowTargetProtectedOrUnavailable(config.TargetHwnd, isProtected))
    {
        return isProtected ? E_ACCESSDENIED : E_INVALIDARG;
    }

    if (!m_impl->EnsureModulesLoaded())
    {
        return DXGI_ERROR_UNSUPPORTED;
    }
    if (m_impl->PfnRoInitialize != nullptr)
    {
        (void)m_impl->PfnRoInitialize(RO_INIT_MULTITHREADED);
    }

    const D3D_FEATURE_LEVEL levels[] = {D3D_FEATURE_LEVEL_11_1, D3D_FEATURE_LEVEL_11_0};
    D3D_FEATURE_LEVEL chosen = D3D_FEATURE_LEVEL_11_0;
    HRESULT hr = D3D11CreateDevice(
        nullptr,
        D3D_DRIVER_TYPE_HARDWARE,
        nullptr,
        D3D11_CREATE_DEVICE_BGRA_SUPPORT | D3D11_CREATE_DEVICE_VIDEO_SUPPORT,
        levels,
        ARRAYSIZE(levels),
        D3D11_SDK_VERSION,
        &m_impl->Device,
        &chosen,
        &m_impl->Context);
    if (FAILED(hr) || m_impl->Device == nullptr || m_impl->Context == nullptr)
    {
        DestroySession();
        return FAILED(hr) ? hr : E_FAIL;
    }

    Microsoft::WRL::ComPtr<IDXGIDevice> dxgiDevice;
    hr = m_impl->Device.As(&dxgiDevice);
    if (FAILED(hr) || dxgiDevice == nullptr)
    {
        DestroySession();
        return FAILED(hr) ? hr : E_NOINTERFACE;
    }

    Microsoft::WRL::ComPtr<IInspectable> inspectableDevice;
    hr = m_impl->PfnCreateD3dDevice(dxgiDevice.Get(), &inspectableDevice);
    if (FAILED(hr) || inspectableDevice == nullptr)
    {
        DestroySession();
        return FAILED(hr) ? hr : E_FAIL;
    }
    hr = inspectableDevice.As(&m_impl->WinRtDevice);
    if (FAILED(hr) || m_impl->WinRtDevice == nullptr)
    {
        DestroySession();
        return FAILED(hr) ? hr : E_NOINTERFACE;
    }

    auto getFactory = [&](const wchar_t* className, REFIID riid, void** outPtr) -> HRESULT {
        HSTRING_HEADER hdr{};
        HSTRING hstr = nullptr;
        const HRESULT sHr = m_impl->PfnWinCreateStrRef(className, static_cast<UINT32>(std::wcslen(className)), &hdr, &hstr);
        if (FAILED(sHr))
        {
            return sHr;
        }
        return m_impl->PfnRoGetActivationFactory(hstr, riid, outPtr);
    };

    Microsoft::WRL::ComPtr<IGraphicsCaptureItemInterop> itemInterop;
    hr = getFactory(
        L"Windows.Graphics.Capture.GraphicsCaptureItem",
        __uuidof(IGraphicsCaptureItemInterop),
        reinterpret_cast<void**>(itemInterop.GetAddressOf()));
    if (FAILED(hr) || itemInterop == nullptr)
    {
        DestroySession();
        return FAILED(hr) ? hr : DXGI_ERROR_UNSUPPORTED;
    }

    hr = itemInterop->CreateForWindow(
        config.TargetHwnd,
        __uuidof(ABI::Windows::Graphics::Capture::IGraphicsCaptureItem),
        reinterpret_cast<void**>(m_impl->CaptureItem.GetAddressOf()));
    if (FAILED(hr) || m_impl->CaptureItem == nullptr)
    {
        DestroySession();
        return FAILED(hr) ? hr : E_ACCESSDENIED;
    }

    ABI::Windows::Graphics::SizeInt32 itemSize{0, 0};
    hr = m_impl->CaptureItem->get_Size(&itemSize);
    if (FAILED(hr) || itemSize.Width <= 0 || itemSize.Height <= 0)
    {
        DestroySession();
        return FAILED(hr) ? hr : E_INVALIDARG;
    }

    Microsoft::WRL::ComPtr<ABI::Windows::Graphics::Capture::IDirect3D11CaptureFramePoolStatics2> poolStatics2;
    hr = getFactory(
        L"Windows.Graphics.Capture.Direct3D11CaptureFramePool",
        __uuidof(ABI::Windows::Graphics::Capture::IDirect3D11CaptureFramePoolStatics2),
        reinterpret_cast<void**>(poolStatics2.GetAddressOf()));
    if (FAILED(hr) || poolStatics2 == nullptr)
    {
        DestroySession();
        return FAILED(hr) ? hr : DXGI_ERROR_UNSUPPORTED;
    }

    hr = poolStatics2->CreateFreeThreaded(
        m_impl->WinRtDevice.Get(),
        ABI::Windows::Graphics::DirectX::DirectXPixelFormat_B8G8R8A8UIntNormalized,
        2,
        itemSize,
        &m_impl->FramePool);
    if (FAILED(hr) || m_impl->FramePool == nullptr)
    {
        DestroySession();
        return FAILED(hr) ? hr : E_FAIL;
    }

    hr = m_impl->FramePool->CreateCaptureSession(m_impl->CaptureItem.Get(), &m_impl->CaptureSession);
    if (FAILED(hr) || m_impl->CaptureSession == nullptr)
    {
        DestroySession();
        return FAILED(hr) ? hr : E_FAIL;
    }

    Microsoft::WRL::ComPtr<ABI::Windows::Graphics::Capture::IGraphicsCaptureSession2> session2;
    if (SUCCEEDED(m_impl->CaptureSession.As(&session2)) && session2 != nullptr)
    {
        (void)session2->put_IsCursorCaptureEnabled(config.IncludeCursor ? TRUE : FALSE);
    }

    hr = m_impl->CaptureSession->StartCapture();
    if (FAILED(hr))
    {
        DestroySession();
        return hr;
    }

    m_impl->TargetHwnd = config.TargetHwnd;
    m_impl->Width = static_cast<uint32_t>(itemSize.Width);
    m_impl->Height = static_cast<uint32_t>(itemSize.Height);

    Microsoft::WRL::ComPtr<IDXGIAdapter> dxgiAdapter;
    if (SUCCEEDED(dxgiDevice->GetAdapter(&dxgiAdapter)) && dxgiAdapter != nullptr)
    {
        Microsoft::WRL::ComPtr<IDXGIAdapter1> adapter1;
        if (SUCCEEDED(dxgiAdapter.As(&adapter1)) && adapter1 != nullptr)
        {
            DXGI_ADAPTER_DESC1 desc1{};
            if (SUCCEEDED(adapter1->GetDesc1(&desc1)))
            {
                outActiveMonitor.AdapterLuid = desc1.AdapterLuid;
                outActiveMonitor.VendorId = desc1.VendorId;
                outActiveMonitor.AdapterDescription = NarrowAsciiLimited(desc1.Description);
            }
        }
    }
    outActiveMonitor.DeviceName = L"WGC:Window";
    outActiveMonitor.Width = m_impl->Width;
    outActiveMonitor.Height = m_impl->Height;
    outDevice = m_impl->Device;
    outContext = m_impl->Context;
    return S_OK;
}

HRESULT
WgcWindowCaptureBackend::AcquireNextFrame(
    uint32_t timeoutMs,
    bool includeCursor,
    MirrorBackendFrame& outFrame) noexcept
{
    (void)includeCursor;
    outFrame = MirrorBackendFrame{};
    if (m_impl == nullptr || m_impl->FramePool == nullptr || m_impl->Device == nullptr || m_impl->Context == nullptr)
    {
        outFrame.Status = MirrorFrameStatus::FatalError;
        outFrame.RawHResult = E_NOT_VALID_STATE;
        return E_NOT_VALID_STATE;
    }

    bool isProtected = false;
    if (IsWindowTargetProtectedOrUnavailable(m_impl->TargetHwnd, isProtected))
    {
        outFrame.Status = MirrorFrameStatus::ProtectedBlankRequired;
        outFrame.ProtectedContentDetected = isProtected;
        return S_OK;
    }

    Microsoft::WRL::ComPtr<ABI::Windows::Graphics::Capture::IDirect3D11CaptureFrame> frame;
    const uint32_t maxWaitMs = (std::min)(timeoutMs, 100U);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(maxWaitMs);
    while (true)
    {
        const HRESULT tryHr = m_impl->FramePool->TryGetNextFrame(&frame);
        if (FAILED(tryHr))
        {
            outFrame.Status = IsDeviceRemovedHr(tryHr) ? MirrorFrameStatus::DeviceLost : MirrorFrameStatus::FatalError;
            outFrame.RawHResult = tryHr;
            return tryHr;
        }
        if (frame != nullptr)
        {
            break;
        }
        if (maxWaitMs == 0U || std::chrono::steady_clock::now() >= deadline)
        {
            outFrame.Status = MirrorFrameStatus::TimeoutNoNewFrame;
            return S_OK;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }

    ABI::Windows::Graphics::SizeInt32 contentSize{0, 0};
    if (SUCCEEDED(frame->get_ContentSize(&contentSize)) && contentSize.Width > 0 && contentSize.Height > 0)
    {
        const uint32_t nextW = static_cast<uint32_t>(contentSize.Width) & ~1U;
        const uint32_t nextH = static_cast<uint32_t>(contentSize.Height) & ~1U;
        if (nextW >= 2U && nextH >= 2U && (nextW != m_impl->Width || nextH != m_impl->Height))
        {
            (void)m_impl->FramePool->Recreate(
                m_impl->WinRtDevice.Get(),
                ABI::Windows::Graphics::DirectX::DirectXPixelFormat_B8G8R8A8UIntNormalized,
                2,
                contentSize);
            m_impl->Width = nextW;
            m_impl->Height = nextH;
        }
    }

    Microsoft::WRL::ComPtr<ABI::Windows::Graphics::DirectX::Direct3D11::IDirect3DSurface> surface;
    HRESULT hr = frame->get_Surface(&surface);
    if (FAILED(hr) || surface == nullptr)
    {
        outFrame.Status = MirrorFrameStatus::FatalError;
        outFrame.RawHResult = FAILED(hr) ? hr : E_FAIL;
        return outFrame.RawHResult;
    }

    Microsoft::WRL::ComPtr<Windows::Graphics::DirectX::Direct3D11::IDirect3DDxgiInterfaceAccess> dxgiAccess;
    hr = surface.As(&dxgiAccess);
    if (FAILED(hr) || dxgiAccess == nullptr)
    {
        outFrame.Status = MirrorFrameStatus::FatalError;
        outFrame.RawHResult = FAILED(hr) ? hr : E_NOINTERFACE;
        return outFrame.RawHResult;
    }

    Microsoft::WRL::ComPtr<ID3D11Texture2D> wgcTex;
    hr = dxgiAccess->GetInterface(__uuidof(ID3D11Texture2D), reinterpret_cast<void**>(wgcTex.GetAddressOf()));
    if (FAILED(hr) || wgcTex == nullptr)
    {
        outFrame.Status = MirrorFrameStatus::FatalError;
        outFrame.RawHResult = FAILED(hr) ? hr : E_FAIL;
        return outFrame.RawHResult;
    }

    D3D11_TEXTURE2D_DESC texDesc{};
    wgcTex->GetDesc(&texDesc);
    const uint32_t copyW = (std::min)(texDesc.Width, (m_impl->Width > 0U) ? m_impl->Width : texDesc.Width) & ~1U;
    const uint32_t copyH = (std::min)(texDesc.Height, (m_impl->Height > 0U) ? m_impl->Height : texDesc.Height) & ~1U;
    if (copyW < 2U || copyH < 2U)
    {
        outFrame.Status = MirrorFrameStatus::ProtectedBlankRequired;
        return S_OK;
    }

    hr = m_impl->EnsureCopyTexture(copyW, copyH);
    if (FAILED(hr))
    {
        outFrame.Status = IsDeviceRemovedHr(hr) ? MirrorFrameStatus::DeviceLost : MirrorFrameStatus::FatalError;
        outFrame.RawHResult = hr;
        return hr;
    }

    const size_t slotIdx = m_impl->CopyRingCursor % Impl::kWgcCopyRingSize;
    m_impl->CopyRingCursor = (m_impl->CopyRingCursor + 1U) % Impl::kWgcCopyRingSize;
    ID3D11Texture2D* dstTex = m_impl->WorkingCopyRing[slotIdx].Get();
    D3D11_BOX box{0U, 0U, 0U, copyW, copyH, 1U};
    m_impl->Context->CopySubresourceRegion(dstTex, 0U, 0U, 0U, 0U, wgcTex.Get(), 0U, &box);

    outFrame.Status = MirrorFrameStatus::Acquired;
    outFrame.Width = copyW;
    outFrame.Height = copyH;
    outFrame.RotationDeg = 0U;
    outFrame.PointerVisible = false;
    outFrame.ProtectedContentDetected = false;
    outFrame.GpuTexture = m_impl->WorkingCopyRing[slotIdx];
    return S_OK;
}

void
WgcWindowCaptureBackend::DestroySession() noexcept
{
    if (m_impl != nullptr)
    {
        m_impl->Destroy();
    }
}

WindowsMirrorSource::WindowsMirrorSource() noexcept
    : m_backend(std::make_unique<DxgiDesktopDuplicationBackend>()),
      m_windowBackend(std::make_unique<WgcWindowCaptureBackend>()),
      m_useCustomBackend(false)
{
    m_metrics.SourceMode = CaptureSourceMode::Mirror;
    m_metrics.IsRealDesktopExtension = false;
}

WindowsMirrorSource::WindowsMirrorSource(std::unique_ptr<IMirrorDuplicationBackend> backend) noexcept
    : m_backend(std::move(backend)),
      m_useCustomBackend(true)
{
    m_metrics.SourceMode = CaptureSourceMode::Mirror;
    m_metrics.IsRealDesktopExtension = false;
}

WindowsMirrorSource::~WindowsMirrorSource() noexcept
{
    Shutdown();
}

HRESULT
WindowsMirrorSource::EnumerateMonitors(
    std::vector<MirrorMonitorDescriptor>& outMonitors,
    bool excludeLumaBridgeVirtual) const noexcept
{
    outMonitors.clear();
    if (m_backend == nullptr)
    {
        return E_POINTER;
    }

    std::vector<MirrorMonitorDescriptor> all;
    const HRESULT hr = m_backend->EnumerateMonitors(all);
    if (FAILED(hr))
    {
        return hr;
    }

    for (const auto& m : all)
    {
        if (excludeLumaBridgeVirtual && m.IsLumaBridgeVirtualDisplay)
        {
            continue;
        }
        outMonitors.push_back(m);
    }
    return outMonitors.empty() ? DXGI_ERROR_NOT_FOUND : S_OK;
}

HRESULT
WindowsMirrorSource::Initialize(const MirrorSourceConfig& config) noexcept
{
    std::lock_guard<std::mutex> lock(m_mutex);
    IMirrorDuplicationBackend* activeBackend =
        (!m_useCustomBackend && config.TargetKind == MirrorTargetKind::Window)
            ? m_windowBackend.get()
            : m_backend.get();
    if (activeBackend == nullptr)
    {
        return E_POINTER;
    }

    if (m_backend != nullptr)
    {
        m_backend->DestroySession();
    }
    if (m_windowBackend != nullptr)
    {
        m_windowBackend->DestroySession();
    }
    m_device.Reset();
    m_context.Reset();
    m_initialized = false;
    m_startQpc = QueryQpcNow();
    m_qpcFrequency = QueryQpcFreqSafe();
    m_config = config;

    m_metrics = MirrorSourceMetricsSnapshot{};
    m_metrics.SourceMode = CaptureSourceMode::Mirror;
    m_metrics.IsRealDesktopExtension = false;
    m_metrics.CaptureApiName =
        (!m_useCustomBackend && config.TargetKind == MirrorTargetKind::Window)
            ? "WindowsGraphicsCapture"
            : "DxgiDesktopDuplication";

    if (config.TargetKind == MirrorTargetKind::Window)
    {
        bool isProtected = false;
        if (activeBackend->IsWindowTargetProtectedOrUnavailable(config.TargetHwnd, isProtected))
        {
            m_metrics.LastHResult = isProtected ? E_ACCESSDENIED : E_INVALIDARG;
            return m_metrics.LastHResult;
        }
    }

    MirrorMonitorDescriptor activeMon{};
    const HRESULT hr = activeBackend->CreateSession(config, activeMon, m_device, m_context);
    m_metrics.LastHResult = hr;
    if (FAILED(hr))
    {
        return hr;
    }

    m_activeMonitor = activeMon;
    m_initialized = true;
    m_metrics.Initialized = true;
    m_metrics.AdapterLuid = activeMon.AdapterLuid;
    m_metrics.ActiveDeviceName = activeMon.DeviceName;
    m_metrics.Width = activeMon.Width;
    m_metrics.Height = activeMon.Height;
    m_metrics.RotationDeg = activeMon.RotationDeg;
    return S_OK;
}

HRESULT
WindowsMirrorSource::RecreateSession() noexcept
{
    std::lock_guard<std::mutex> lock(m_mutex);
    IMirrorDuplicationBackend* activeBackend =
        (!m_useCustomBackend && m_config.TargetKind == MirrorTargetKind::Window)
            ? m_windowBackend.get()
            : m_backend.get();
    if (activeBackend == nullptr)
    {
        return E_POINTER;
    }

    const uint32_t prevWidth = m_metrics.Width;
    const uint32_t prevHeight = m_metrics.Height;
    const uint32_t prevRot = m_metrics.RotationDeg;

    activeBackend->DestroySession();
    m_device.Reset();
    m_context.Reset();
    m_initialized = false;
    m_metrics.Initialized = false;

    MirrorMonitorDescriptor activeMon{};
    const HRESULT hr = activeBackend->CreateSession(m_config, activeMon, m_device, m_context);
    m_metrics.LastHResult = hr;
    ++m_metrics.SessionRecreations;
    if (FAILED(hr))
    {
        ++m_metrics.HotplugEvents;
        return hr;
    }

    m_activeMonitor = activeMon;
    m_initialized = true;
    m_metrics.Initialized = true;
    m_metrics.AdapterLuid = activeMon.AdapterLuid;
    m_metrics.ActiveDeviceName = activeMon.DeviceName;
    m_metrics.Width = activeMon.Width;
    m_metrics.Height = activeMon.Height;
    m_metrics.RotationDeg = activeMon.RotationDeg;
    if (prevWidth != 0U &&
        (prevWidth != activeMon.Width || prevHeight != activeMon.Height || prevRot != activeMon.RotationDeg))
    {
        ++m_metrics.ResolutionOrRotationChanges;
    }
    return S_OK;
}

MirrorFrameResult
WindowsMirrorSource::AcquireNextFrame() noexcept
{
    return AcquireNextFrame(m_config.AcquireTimeoutMs);
}

MirrorFrameResult
WindowsMirrorSource::AcquireNextFrame(uint32_t timeoutMsOverride) noexcept
{
    MirrorFrameResult res{};
    res.SourceMode = CaptureSourceMode::Mirror;
    res.IsRealDesktopExtension = false;

    std::lock_guard<std::mutex> lock(m_mutex);
    res.QpcFrequency = m_qpcFrequency;
    IMirrorDuplicationBackend* activeBackend =
        (!m_useCustomBackend && m_config.TargetKind == MirrorTargetKind::Window)
            ? m_windowBackend.get()
            : m_backend.get();
    if (!m_initialized || activeBackend == nullptr)
    {
        res.Status = MirrorFrameStatus::FatalError;
        return res;
    }

    if (m_config.TargetKind == MirrorTargetKind::Window)
    {
        bool isProtected = false;
        if (activeBackend->IsWindowTargetProtectedOrUnavailable(m_config.TargetHwnd, isProtected))
        {
            res.Status = MirrorFrameStatus::ProtectedBlankRequired;
            res.ProtectedContentDetected = isProtected;
            res.GpuTexture.Reset();
            ++m_metrics.ProtectedBlanksTriggered;
            m_metrics.LastHResult = isProtected ? E_ACCESSDENIED : S_OK;
            return res;
        }
    }

    MirrorBackendFrame raw{};
    const HRESULT hr = activeBackend->AcquireNextFrame(timeoutMsOverride, m_config.IncludeCursor, raw);
    m_metrics.CursorOnlyUpdatesSkipped += raw.CursorOnlyUpdatesSkipped;
    m_metrics.NonVisualAcquiresSkipped += raw.NonVisualAcquiresSkipped;
    m_metrics.FormatConversionsPerformed += raw.FormatConversionsPerformed;
    if (raw.Status != MirrorFrameStatus::TimeoutNoNewFrame)
    {
        m_metrics.LastHResult = raw.RawHResult;
    }

    res.Status = raw.Status;
    res.CaptureQpcTime = QueryQpcNow();
    res.ProtectedContentDetected = raw.ProtectedContentDetected;

    if (raw.Status == MirrorFrameStatus::Acquired && SUCCEEDED(hr) && raw.GpuTexture != nullptr)
    {
        res.FrameSequence = m_nextSequence++;
        res.Width = raw.Width;
        res.Height = raw.Height;
        res.RotationDeg = raw.RotationDeg;
        res.PointerVisible = raw.PointerVisible;
        res.PointerX = raw.PointerX;
        res.PointerY = raw.PointerY;
        res.GpuTexture = std::move(raw.GpuTexture);
        ++m_metrics.FramesAcquired;

        if ((m_metrics.Width != 0U && (m_metrics.Width != raw.Width || m_metrics.Height != raw.Height)) ||
            (m_metrics.RotationDeg != raw.RotationDeg))
        {
            ++m_metrics.ResolutionOrRotationChanges;
            m_metrics.Width = raw.Width;
            m_metrics.Height = raw.Height;
            m_metrics.RotationDeg = raw.RotationDeg;
        }
        return res;
    }

    // Never expose stale GPU texture on non-acquired frames.
    res.GpuTexture.Reset();

    switch (raw.Status)
    {
    case MirrorFrameStatus::TimeoutNoNewFrame:
        ++m_metrics.TimeoutNoChangeCount;
        break;
    case MirrorFrameStatus::ProtectedBlankRequired:
        ++m_metrics.ProtectedBlanksTriggered;
        break;
    case MirrorFrameStatus::ModeOrTopologyChanged:
        ++m_metrics.HotplugEvents;
        break;
    case MirrorFrameStatus::DeviceLost:
        ++m_metrics.DeviceLostEvents;
        break;
    default:
        break;
    }

    return res;
}

void
WindowsMirrorSource::Shutdown() noexcept
{
    std::lock_guard<std::mutex> lock(m_mutex);
    m_initialized = false;
    m_metrics.Initialized = false;
    if (m_backend != nullptr)
    {
        m_backend->DestroySession();
    }
    if (m_windowBackend != nullptr)
    {
        m_windowBackend->DestroySession();
    }
    m_context.Reset();
    m_device.Reset();
}

ID3D11Device*
WindowsMirrorSource::GetD3d11Device() const noexcept
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_device.Get();
}

ID3D11DeviceContext*
WindowsMirrorSource::GetD3d11Context() const noexcept
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_context.Get();
}

MirrorSourceMetricsSnapshot
WindowsMirrorSource::GetMirrorMetricsSnapshot() const noexcept
{
    std::lock_guard<std::mutex> lock(m_mutex);
    MirrorSourceMetricsSnapshot snap = m_metrics;
    snap.SourceMode = CaptureSourceMode::Mirror;
    snap.IsRealDesktopExtension = false;
    return snap;
}

HostConsumerMetricsSnapshot
WindowsMirrorSource::GetMetricsSnapshot() const noexcept
{
    std::lock_guard<std::mutex> lock(m_mutex);
    HostConsumerMetricsSnapshot snap{};
    snap.NegotiatedTransportMode = lumabridge::ipc::FrameIpcTransportMode::GpuSharedNtHandle;
    snap.FramesReceived = m_metrics.FramesAcquired;
    snap.FramesValid = m_metrics.FramesAcquired;
    snap.GpuFramesReceived = m_metrics.FramesAcquired;
    snap.LastFrameWidth = m_metrics.Width;
    snap.LastFrameHeight = m_metrics.Height;
    snap.LastErrorHResult = m_metrics.LastHResult;
    snap.TransportHealthy = m_initialized;
    snap.QpcClockValid = true;
    snap.QpcFrequency = (m_qpcFrequency > 0ULL) ? m_qpcFrequency : 10000000ULL;
    const uint64_t nowQpc = QueryQpcNow();
    const uint64_t elapsedUs =
        (m_startQpc > 0ULL && nowQpc >= m_startQpc)
            ? (((nowQpc - m_startQpc) * 1000000ULL) / snap.QpcFrequency)
            : 0ULL;
    snap.TotalExecutionDurationUs = elapsedUs;
    snap.TotalConnectedDurationUs = elapsedUs;
    snap.HostProcessExitedNormally = SUCCEEDED(m_metrics.LastHResult);
    return snap;
}

} // namespace lumabridge::host
