// SPDX-License-Identifier: Apache-2.0
#include "WindowsMirrorSource.h"

#include <algorithm>
#include <cctype>
#include <cstring>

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

    Microsoft::WRL::ComPtr<IDXGIOutput1> output1;
    hr = targetOutput.As(&output1);
    if (FAILED(hr) || output1 == nullptr)
    {
        DestroySession();
        return FAILED(hr) ? hr : E_NOINTERFACE;
    }

    hr = output1->DuplicateOutput(m_device.Get(), &m_duplication);
    if (FAILED(hr) || m_duplication == nullptr)
    {
        DestroySession();
        return FAILED(hr) ? hr : E_FAIL;
    }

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
    if (m_device == nullptr)
    {
        return E_NOT_VALID_STATE;
    }
    if (m_workingCopyRing[0] != nullptr && m_workingCopyRing[1] != nullptr &&
        m_width == width && m_height == height && m_format == format)
    {
        return S_OK;
    }

    m_workingCopyRing[0].Reset();
    m_workingCopyRing[1].Reset();
    D3D11_TEXTURE2D_DESC desc{};
    desc.Width = width;
    desc.Height = height;
    desc.MipLevels = 1U;
    desc.ArraySize = 1U;
    desc.Format = format;
    desc.SampleDesc.Count = 1U;
    desc.Usage = D3D11_USAGE_DEFAULT;
    desc.BindFlags = D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE;

    for (size_t i = 0U; i < 2U; ++i)
    {
        const HRESULT hr = m_device->CreateTexture2D(&desc, nullptr, &m_workingCopyRing[i]);
        if (FAILED(hr) || m_workingCopyRing[i] == nullptr)
        {
            m_workingCopyRing[0].Reset();
            m_workingCopyRing[1].Reset();
            return FAILED(hr) ? hr : E_FAIL;
        }
    }
    m_width = width;
    m_height = height;
    m_format = format;
    m_copyRingCursor = 0U;
    return S_OK;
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

    DXGI_OUTDUPL_FRAME_INFO frameInfo{};
    Microsoft::WRL::ComPtr<IDXGIResource> desktopResource;
    const HRESULT hr = m_duplication->AcquireNextFrame(timeoutMs, &frameInfo, &desktopResource);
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

    if (frameInfo.ProtectedContentMaskedOut != FALSE)
    {
        outFrame.Status = MirrorFrameStatus::ProtectedBlankRequired;
        outFrame.ProtectedContentDetected = true;
        return S_OK;
    }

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
    const size_t slotIdx = m_copyRingCursor % 2U;
    m_copyRingCursor = (m_copyRingCursor + 1U) % 2U;
    ID3D11Texture2D* dstTex = m_workingCopyRing[slotIdx].Get();
    if (FAILED(copyHr) || dstTex == nullptr)
    {
        outFrame.Status = IsDeviceRemovedHr(copyHr) ? MirrorFrameStatus::DeviceLost : MirrorFrameStatus::FatalError;
        outFrame.RawHResult = copyHr;
        return copyHr;
    }

    if (useSubregion)
    {
        D3D11_BOX box{srcLeft, srcTop, 0U, srcLeft + copyW, srcTop + copyH, 1U};
        m_context->CopySubresourceRegion(dstTex, 0U, 0U, 0U, 0U, desktopTex.Get(), 0U, &box);
    }
    else
    {
        m_context->CopyResource(dstTex, desktopTex.Get());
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
    m_workingCopyRing[0].Reset();
    m_workingCopyRing[1].Reset();
    m_copyRingCursor = 0U;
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

WindowsMirrorSource::WindowsMirrorSource() noexcept
    : m_backend(std::make_unique<DxgiDesktopDuplicationBackend>())
{
    m_metrics.SourceMode = CaptureSourceMode::Mirror;
    m_metrics.IsRealDesktopExtension = false;
}

WindowsMirrorSource::WindowsMirrorSource(std::unique_ptr<IMirrorDuplicationBackend> backend) noexcept
    : m_backend(std::move(backend))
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
    if (m_backend == nullptr)
    {
        return E_POINTER;
    }

    m_backend->DestroySession();
    m_device.Reset();
    m_context.Reset();
    m_initialized = false;
    m_startQpc = QueryQpcNow();
    m_qpcFrequency = QueryQpcFreqSafe();
    m_config = config;

    m_metrics = MirrorSourceMetricsSnapshot{};
    m_metrics.SourceMode = CaptureSourceMode::Mirror;
    m_metrics.IsRealDesktopExtension = false;
    m_metrics.CaptureApiName = "DxgiDesktopDuplication";

    if (config.TargetKind == MirrorTargetKind::Window)
    {
        bool isProtected = false;
        if (m_backend->IsWindowTargetProtectedOrUnavailable(config.TargetHwnd, isProtected))
        {
            m_metrics.LastHResult = isProtected ? E_ACCESSDENIED : E_INVALIDARG;
            return m_metrics.LastHResult;
        }
    }

    MirrorMonitorDescriptor activeMon{};
    const HRESULT hr = m_backend->CreateSession(config, activeMon, m_device, m_context);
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
    if (m_backend == nullptr)
    {
        return E_POINTER;
    }

    const uint32_t prevWidth = m_metrics.Width;
    const uint32_t prevHeight = m_metrics.Height;
    const uint32_t prevRot = m_metrics.RotationDeg;

    m_backend->DestroySession();
    m_device.Reset();
    m_context.Reset();
    m_initialized = false;
    m_metrics.Initialized = false;

    MirrorMonitorDescriptor activeMon{};
    const HRESULT hr = m_backend->CreateSession(m_config, activeMon, m_device, m_context);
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
    MirrorFrameResult res{};
    res.SourceMode = CaptureSourceMode::Mirror;
    res.IsRealDesktopExtension = false;

    std::lock_guard<std::mutex> lock(m_mutex);
    res.QpcFrequency = m_qpcFrequency;
    if (!m_initialized || m_backend == nullptr)
    {
        res.Status = MirrorFrameStatus::FatalError;
        return res;
    }

    if (m_config.TargetKind == MirrorTargetKind::Window)
    {
        bool isProtected = false;
        if (m_backend->IsWindowTargetProtectedOrUnavailable(m_config.TargetHwnd, isProtected))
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
    const HRESULT hr = m_backend->AcquireNextFrame(m_config.AcquireTimeoutMs, m_config.IncludeCursor, raw);
    m_metrics.LastHResult = raw.RawHResult;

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
