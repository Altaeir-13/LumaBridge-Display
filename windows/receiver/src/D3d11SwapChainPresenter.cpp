// SPDX-License-Identifier: Apache-2.0
#include "D3d11SwapChainPresenter.h"

#include <d3d11_4.h>

#include <algorithm>
#include <cstring>

namespace lumabridge::win_rx {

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

bool
IsDeviceRemovedHr(HRESULT hr) noexcept
{
    return hr == DXGI_ERROR_DEVICE_REMOVED ||
           hr == DXGI_ERROR_DEVICE_RESET ||
           hr == DXGI_ERROR_DEVICE_HUNG ||
           hr == DXGI_ERROR_DRIVER_INTERNAL_ERROR;
}

constexpr const wchar_t* kWindowClassName = L"LumaBridgeWindowsReceiverWndClass";

} // namespace

D3d11SwapChainPresenter::~D3d11SwapChainPresenter() noexcept
{
    Shutdown();
}

LRESULT CALLBACK
D3d11SwapChainPresenter::WindowProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) noexcept
{
    auto* self = reinterpret_cast<D3d11SwapChainPresenter*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    switch (msg)
    {
    case WM_SIZE:
        if (self != nullptr && wParam != SIZE_MINIMIZED)
        {
            const uint32_t w = LOWORD(lParam);
            const uint32_t h = HIWORD(lParam);
            if (w > 0U && h > 0U)
            {
                self->ResizeSwapChain(w, h);
            }
        }
        return 0;
    case WM_KEYDOWN:
        if (self != nullptr && (wParam == VK_F11 || (wParam == VK_RETURN && (GetKeyState(VK_MENU) & 0x8000) != 0)))
        {
            self->ToggleFullscreen();
            return 0;
        }
        if (self != nullptr && wParam == VK_ESCAPE && self->m_fullscreen)
        {
            self->ToggleFullscreen();
            return 0;
        }
        break;
    case WM_CLOSE:
    case WM_DESTROY:
        if (self != nullptr)
        {
            self->m_quitRequested = true;
        }
        if (msg == WM_CLOSE)
        {
            DestroyWindow(hwnd);
            return 0;
        }
        break;
    default:
        break;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

HRESULT
D3d11SwapChainPresenter::Initialize(uint32_t width, uint32_t height, bool fullscreen, bool headless) noexcept
{
    Shutdown();
    m_headless = headless;
    m_fullscreen = fullscreen;
    m_quitRequested = false;
    m_width = (width > 0U) ? width : 1920U;
    m_height = (height > 0U) ? height : 1080U;
    m_metrics = PresenterMetricsSnapshot{};
    m_metrics.Headless = headless;
    m_metrics.Fullscreen = fullscreen;
    m_metrics.ViewportWidth = m_width;
    m_metrics.ViewportHeight = m_height;

    if (!headless)
    {
        WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.style = CS_HREDRAW | CS_VREDRAW;
        wc.lpfnWndProc = &D3d11SwapChainPresenter::WindowProc;
        wc.hInstance = GetModuleHandleW(nullptr);
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.lpszClassName = kWindowClassName;
        (void)RegisterClassExW(&wc);

        DWORD style = WS_OVERLAPPEDWINDOW;
        RECT rc{0, 0, static_cast<LONG>(m_width), static_cast<LONG>(m_height)};
        AdjustWindowRect(&rc, style, FALSE);

        m_hwnd = CreateWindowExW(
            0U,
            kWindowClassName,
            L"LumaBridge Display Receiver",
            style,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            rc.right - rc.left,
            rc.bottom - rc.top,
            nullptr,
            nullptr,
            wc.hInstance,
            nullptr);
        if (m_hwnd == nullptr)
        {
            m_metrics.LastHResult = HRESULT_FROM_WIN32(GetLastError());
            return m_metrics.LastHResult;
        }
        SetWindowLongPtrW(m_hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(this));
        ShowWindow(m_hwnd, SW_SHOW);
    }

    const HRESULT hr = CreateD3dDeviceAndSwapChain(m_width, m_height);
    if (FAILED(hr))
    {
        Shutdown();
        m_metrics.LastHResult = hr;
        return hr;
    }

    if (!headless && fullscreen)
    {
        m_fullscreen = false;
        ToggleFullscreen();
    }

    m_initialized = true;
    m_metrics.Initialized = true;
    m_metrics.LastHResult = S_OK;
    return S_OK;
}

HRESULT
D3d11SwapChainPresenter::CreateD3dDeviceAndSwapChain(uint32_t width, uint32_t height) noexcept
{
    static const D3D_FEATURE_LEVEL kLevels[] = {
        D3D_FEATURE_LEVEL_11_1,
        D3D_FEATURE_LEVEL_11_0,
    };
    D3D_FEATURE_LEVEL chosen = D3D_FEATURE_LEVEL_11_0;
    const UINT flags = D3D11_CREATE_DEVICE_BGRA_SUPPORT | D3D11_CREATE_DEVICE_VIDEO_SUPPORT;

    HRESULT hr = D3D11CreateDevice(
        nullptr,
        D3D_DRIVER_TYPE_HARDWARE,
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
        return FAILED(hr) ? hr : E_FAIL;
    }

    Microsoft::WRL::ComPtr<ID3D11Multithread> mt;
    if (SUCCEEDED(m_device.As(&mt)) && mt != nullptr)
    {
        (void)mt->SetMultithreadProtected(TRUE);
    }

    if (m_headless || m_hwnd == nullptr)
    {
        return S_OK;
    }

    Microsoft::WRL::ComPtr<IDXGIDevice> dxgiDev;
    hr = m_device.As(&dxgiDev);
    if (FAILED(hr) || dxgiDev == nullptr)
    {
        return FAILED(hr) ? hr : E_NOINTERFACE;
    }
    Microsoft::WRL::ComPtr<IDXGIAdapter> adapter;
    hr = dxgiDev->GetAdapter(&adapter);
    if (FAILED(hr) || adapter == nullptr)
    {
        return FAILED(hr) ? hr : E_FAIL;
    }
    Microsoft::WRL::ComPtr<IDXGIFactory2> factory2;
    hr = adapter->GetParent(IID_PPV_ARGS(&factory2));
    if (FAILED(hr) || factory2 == nullptr)
    {
        return FAILED(hr) ? hr : E_NOINTERFACE;
    }

    DXGI_SWAP_CHAIN_DESC1 scDesc{};
    scDesc.Width = width;
    scDesc.Height = height;
    scDesc.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
    scDesc.Stereo = FALSE;
    scDesc.SampleDesc.Count = 1U;
    scDesc.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    scDesc.BufferCount = 2U;
    scDesc.Scaling = DXGI_SCALING_STRETCH;
    scDesc.SwapEffect = DXGI_SWAP_EFFECT_FLIP_DISCARD;
    scDesc.AlphaMode = DXGI_ALPHA_MODE_IGNORE;

    hr = factory2->CreateSwapChainForHwnd(m_device.Get(), m_hwnd, &scDesc, nullptr, nullptr, &m_swapChain);
    if (FAILED(hr) || m_swapChain == nullptr)
    {
        return FAILED(hr) ? hr : E_FAIL;
    }
    (void)factory2->MakeWindowAssociation(m_hwnd, DXGI_MWA_NO_ALT_ENTER);
    return EnsureSwapChainResources(width, height);
}

HRESULT
D3d11SwapChainPresenter::EnsureSwapChainResources(uint32_t width, uint32_t height) noexcept
{
    m_vpOutView.Reset();
    m_rtv.Reset();
    m_backBuffer.Reset();
    if (m_swapChain == nullptr)
    {
        return S_OK;
    }
    HRESULT hr = m_swapChain->GetBuffer(0U, IID_PPV_ARGS(&m_backBuffer));
    if (FAILED(hr) || m_backBuffer == nullptr)
    {
        return FAILED(hr) ? hr : E_FAIL;
    }
    hr = m_device->CreateRenderTargetView(m_backBuffer.Get(), nullptr, &m_rtv);
    if (FAILED(hr) || m_rtv == nullptr)
    {
        return FAILED(hr) ? hr : E_FAIL;
    }
    m_width = width;
    m_height = height;
    m_metrics.ViewportWidth = width;
    m_metrics.ViewportHeight = height;
    return S_OK;
}

void
D3d11SwapChainPresenter::ResizeSwapChain(uint32_t newW, uint32_t newH) noexcept
{
    if (m_swapChain == nullptr || newW == 0U || newH == 0U)
    {
        return;
    }
    m_vpOutView.Reset();
    m_rtv.Reset();
    m_backBuffer.Reset();
    if (SUCCEEDED(m_swapChain->ResizeBuffers(0U, newW, newH, DXGI_FORMAT_UNKNOWN, 0U)))
    {
        (void)EnsureSwapChainResources(newW, newH);
    }
}

void
D3d11SwapChainPresenter::ToggleFullscreen() noexcept
{
    if (m_hwnd == nullptr || m_headless)
    {
        return;
    }
    const LONG_PTR style = GetWindowLongPtrW(m_hwnd, GWL_STYLE);
    if (!m_fullscreen)
    {
        MONITORINFO mi{sizeof(mi)};
        if (GetWindowPlacement(m_hwnd, &m_savedPlacement) != FALSE &&
            GetMonitorInfoW(MonitorFromWindow(m_hwnd, MONITOR_DEFAULTTOPRIMARY), &mi) != FALSE)
        {
            SetWindowLongPtrW(m_hwnd, GWL_STYLE, style & ~static_cast<LONG_PTR>(WS_OVERLAPPEDWINDOW));
            SetWindowPos(
                m_hwnd,
                HWND_TOP,
                mi.rcMonitor.left,
                mi.rcMonitor.top,
                mi.rcMonitor.right - mi.rcMonitor.left,
                mi.rcMonitor.bottom - mi.rcMonitor.top,
                SWP_NOOWNERZORDER | SWP_FRAMECHANGED);
            m_fullscreen = true;
        }
    }
    else
    {
        SetWindowLongPtrW(m_hwnd, GWL_STYLE, style | static_cast<LONG_PTR>(WS_OVERLAPPEDWINDOW));
        SetWindowPlacement(m_hwnd, &m_savedPlacement);
        SetWindowPos(m_hwnd, nullptr, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOOWNERZORDER | SWP_FRAMECHANGED);
        m_fullscreen = false;
    }
    m_metrics.Fullscreen = m_fullscreen;
}

HRESULT
D3d11SwapChainPresenter::EnsureVideoProcessor(uint32_t srcW, uint32_t srcH, uint32_t dstW, uint32_t dstH) noexcept
{
    if (m_videoProcessor != nullptr && m_vpOutView != nullptr &&
        m_vpSrcW == srcW && m_vpSrcH == srcH && m_vpDstW == dstW && m_vpDstH == dstH)
    {
        return S_OK;
    }

    m_vpOutView.Reset();
    m_videoProcessor.Reset();
    m_videoProcEnum.Reset();
    m_videoContext.Reset();
    m_videoDevice.Reset();

    HRESULT hr = m_device.As(&m_videoDevice);
    if (FAILED(hr) || m_videoDevice == nullptr)
    {
        return FAILED(hr) ? hr : E_NOINTERFACE;
    }
    hr = m_context.As(&m_videoContext);
    if (FAILED(hr) || m_videoContext == nullptr)
    {
        return FAILED(hr) ? hr : E_NOINTERFACE;
    }

    D3D11_VIDEO_PROCESSOR_CONTENT_DESC desc{};
    desc.InputFrameFormat = D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE;
    desc.InputWidth = srcW;
    desc.InputHeight = srcH;
    desc.OutputWidth = dstW;
    desc.OutputHeight = dstH;
    desc.Usage = D3D11_VIDEO_USAGE_PLAYBACK_NORMAL;

    hr = m_videoDevice->CreateVideoProcessorEnumerator(&desc, &m_videoProcEnum);
    if (FAILED(hr) || m_videoProcEnum == nullptr)
    {
        return FAILED(hr) ? hr : E_FAIL;
    }
    hr = m_videoDevice->CreateVideoProcessor(m_videoProcEnum.Get(), 0U, &m_videoProcessor);
    if (FAILED(hr) || m_videoProcessor == nullptr)
    {
        return FAILED(hr) ? hr : E_FAIL;
    }

    D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC ovDesc{};
    ovDesc.ViewDimension = D3D11_VPOV_DIMENSION_TEXTURE2D;
    ovDesc.Texture2D.MipSlice = 0U;
    hr = m_videoDevice->CreateVideoProcessorOutputView(m_backBuffer.Get(), m_videoProcEnum.Get(), &ovDesc, &m_vpOutView);
    if (FAILED(hr) || m_vpOutView == nullptr)
    {
        return FAILED(hr) ? hr : E_FAIL;
    }

    m_vpSrcW = srcW;
    m_vpSrcH = srcH;
    m_vpDstW = dstW;
    m_vpDstH = dstH;
    return S_OK;
}

HRESULT
D3d11SwapChainPresenter::UploadSwNv12ToGpu(const DecodedGpuFrame& frame, ID3D11Texture2D*& outTex, UINT& outSub) noexcept
{
    outTex = nullptr;
    outSub = 0U;
    const size_t minRequiredBytes = (static_cast<size_t>(frame.Width) * static_cast<size_t>(frame.Height) * 3U) / 2U;
    if (frame.SwNv12Bytes.empty() || frame.Width == 0U || frame.Height == 0U ||
        frame.SwNv12Bytes.size() < minRequiredBytes)
    {
        return E_INVALIDARG;
    }
    if (m_swUploadTex == nullptr || m_swTexW != frame.Width || m_swTexH != frame.Height)
    {
        m_swUploadTex.Reset();
        D3D11_TEXTURE2D_DESC desc{};
        desc.Width = frame.Width;
        desc.Height = frame.Height;
        desc.MipLevels = 1U;
        desc.ArraySize = 1U;
        desc.Format = DXGI_FORMAT_NV12;
        desc.SampleDesc.Count = 1U;
        desc.Usage = D3D11_USAGE_DEFAULT;
        desc.BindFlags = D3D11_BIND_SHADER_RESOURCE;
        const HRESULT hr = m_device->CreateTexture2D(&desc, nullptr, &m_swUploadTex);
        if (FAILED(hr) || m_swUploadTex == nullptr)
        {
            return FAILED(hr) ? hr : E_FAIL;
        }
        m_swTexW = frame.Width;
        m_swTexH = frame.Height;
    }
    m_context->UpdateSubresource(m_swUploadTex.Get(), 0U, nullptr, frame.SwNv12Bytes.data(), frame.Width, 0U);
    outTex = m_swUploadTex.Get();
    outSub = 0U;
    return S_OK;
}

bool
D3d11SwapChainPresenter::PumpMessages(bool& outQuitRequested) noexcept
{
    outQuitRequested = m_quitRequested;
    if (m_headless)
    {
        return !m_quitRequested;
    }
    MSG msg{};
    while (PeekMessageW(&msg, nullptr, 0U, 0U, PM_REMOVE) != FALSE)
    {
        if (msg.message == WM_QUIT)
        {
            m_quitRequested = true;
        }
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    outQuitRequested = m_quitRequested;
    return !m_quitRequested;
}

HRESULT
D3d11SwapChainPresenter::PresentFrame(const DecodedGpuFrame& frame, uint64_t& outPresentUs) noexcept
{
    outPresentUs = 0ULL;
    if (!m_initialized || m_device == nullptr || m_context == nullptr)
    {
        return E_NOT_VALID_STATE;
    }
    if (m_headless || m_swapChain == nullptr)
    {
        ++m_metrics.FramesPresented;
        return S_OK;
    }

    const uint64_t t0 = QueryQpcNow();
    const uint64_t freq = QueryQpcFreqSafe();

    ID3D11Texture2D* srcTex = nullptr;
    UINT srcSub = 0U;
    if (frame.IsD3d11Texture && frame.Texture != nullptr)
    {
        srcTex = frame.Texture.Get();
        srcSub = frame.SubresourceIndex;
    }
    else
    {
        const HRESULT upHr = UploadSwNv12ToGpu(frame, srcTex, srcSub);
        if (FAILED(upHr))
        {
            m_metrics.LastHResult = upHr;
            return upHr;
        }
    }

    const FLOAT black[4] = {0.0f, 0.0f, 0.0f, 1.0f};
    if (m_rtv != nullptr)
    {
        m_context->ClearRenderTargetView(m_rtv.Get(), black);
    }

    HRESULT hr = EnsureVideoProcessor(frame.Width, frame.Height, m_width, m_height);
    if (FAILED(hr))
    {
        m_metrics.LastHResult = hr;
        return hr;
    }

    D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC ivDesc{};
    ivDesc.ViewDimension = D3D11_VPIV_DIMENSION_TEXTURE2D;
    ivDesc.Texture2D.MipSlice = 0U;
    ivDesc.Texture2D.ArraySlice = srcSub;

    Microsoft::WRL::ComPtr<ID3D11VideoProcessorInputView> inView;
    hr = m_videoDevice->CreateVideoProcessorInputView(srcTex, m_videoProcEnum.Get(), &ivDesc, &inView);
    if (FAILED(hr) || inView == nullptr)
    {
        m_metrics.LastHResult = FAILED(hr) ? hr : E_FAIL;
        return m_metrics.LastHResult;
    }

    const LetterboxRect lb = ComputeLetterboxRect(frame.Width, frame.Height, m_width, m_height);
    RECT srcRect{0, 0, static_cast<LONG>(frame.Width), static_cast<LONG>(frame.Height)};
    RECT dstRect{lb.Left, lb.Top, lb.Right, lb.Bottom};
    RECT outTarget{0, 0, static_cast<LONG>(m_width), static_cast<LONG>(m_height)};
    m_videoContext->VideoProcessorSetStreamSourceRect(m_videoProcessor.Get(), 0U, TRUE, &srcRect);
    m_videoContext->VideoProcessorSetStreamDestRect(m_videoProcessor.Get(), 0U, TRUE, &dstRect);
    m_videoContext->VideoProcessorSetOutputTargetRect(m_videoProcessor.Get(), TRUE, &outTarget);

    D3D11_VIDEO_PROCESSOR_STREAM stream{};
    stream.Enable = TRUE;
    stream.pInputSurface = inView.Get();

    hr = m_videoContext->VideoProcessorBlt(m_videoProcessor.Get(), m_vpOutView.Get(), 0U, 1U, &stream);
    if (FAILED(hr))
    {
        m_metrics.LastHResult = hr;
        return hr;
    }

    hr = m_swapChain->Present(0U, 0U);
    if (IsDeviceRemovedHr(hr))
    {
        m_metrics.LastHResult = hr;
        return hr;
    }

    const uint64_t t1 = QueryQpcNow();
    outPresentUs = (t1 > t0) ? (((t1 - t0) * 1000000ULL) / freq) : 0ULL;
    ++m_metrics.FramesPresented;
    m_metrics.LastHResult = S_OK;
    return S_OK;
}

HRESULT
D3d11SwapChainPresenter::RenderProtectedBlank() noexcept
{
    if (!m_initialized)
    {
        return E_NOT_VALID_STATE;
    }
    ++m_metrics.ProtectedBlanksRendered;
    if (m_headless || m_swapChain == nullptr || m_rtv == nullptr)
    {
        return S_OK;
    }
    const FLOAT black[4] = {0.0f, 0.0f, 0.0f, 1.0f};
    m_context->ClearRenderTargetView(m_rtv.Get(), black);
    const HRESULT hr = m_swapChain->Present(0U, 0U);
    m_metrics.LastHResult = hr;
    return hr;
}

HRESULT
D3d11SwapChainPresenter::RecoverDevice() noexcept
{
    m_vpOutView.Reset();
    m_videoProcessor.Reset();
    m_videoProcEnum.Reset();
    m_videoContext.Reset();
    m_videoDevice.Reset();
    m_swUploadTex.Reset();
    m_rtv.Reset();
    m_backBuffer.Reset();
    m_swapChain.Reset();
    m_context.Reset();
    m_device.Reset();
    m_vpSrcW = 0U;
    m_vpSrcH = 0U;
    m_vpDstW = 0U;
    m_vpDstH = 0U;
    m_swTexW = 0U;
    m_swTexH = 0U;

    const HRESULT hr = CreateD3dDeviceAndSwapChain(m_width, m_height);
    if (SUCCEEDED(hr))
    {
        ++m_metrics.DeviceLossesRecovered;
    }
    m_metrics.LastHResult = hr;
    return hr;
}

void
D3d11SwapChainPresenter::Shutdown() noexcept
{
    m_initialized = false;
    m_metrics.Initialized = false;
    m_vpOutView.Reset();
    m_videoProcessor.Reset();
    m_videoProcEnum.Reset();
    m_videoContext.Reset();
    m_videoDevice.Reset();
    m_swUploadTex.Reset();
    m_rtv.Reset();
    m_backBuffer.Reset();
    m_swapChain.Reset();
    m_context.Reset();
    m_device.Reset();
    if (m_hwnd != nullptr)
    {
        SetWindowLongPtrW(m_hwnd, GWLP_USERDATA, 0);
        DestroyWindow(m_hwnd);
        m_hwnd = nullptr;
    }
}

PresenterMetricsSnapshot
D3d11SwapChainPresenter::GetMetricsSnapshot() const noexcept
{
    return m_metrics;
}

} // namespace lumabridge::win_rx
