// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <Windows.h>
#include <d3d11.h>
#include <dxgi1_2.h>
#include <wrl/client.h>

#include "D3d11MfVideoDecoder.h"

#include <cstdint>

namespace lumabridge::win_rx {

struct LetterboxRect
{
    int32_t Left{0};
    int32_t Top{0};
    int32_t Right{0};
    int32_t Bottom{0};
};

/// Computes aspect-ratio-preserving destination rectangle inside a viewport.
inline LetterboxRect
ComputeLetterboxRect(uint32_t srcWidth, uint32_t srcHeight, uint32_t dstWidth, uint32_t dstHeight) noexcept
{
    if (srcWidth == 0U || srcHeight == 0U || dstWidth == 0U || dstHeight == 0U)
    {
        return LetterboxRect{0, 0, static_cast<int32_t>(dstWidth), static_cast<int32_t>(dstHeight)};
    }
    const uint64_t lhs = static_cast<uint64_t>(srcWidth) * static_cast<uint64_t>(dstHeight);
    const uint64_t rhs = static_cast<uint64_t>(dstWidth) * static_cast<uint64_t>(srcHeight);
    if (lhs >= rhs)
    {
        // Source is wider than or equal to destination -> fit width, letterbox top/bottom.
        const uint32_t scaledH = static_cast<uint32_t>((rhs / srcWidth));
        const int32_t top = static_cast<int32_t>((dstHeight - scaledH) / 2U);
        return LetterboxRect{0, top, static_cast<int32_t>(dstWidth), top + static_cast<int32_t>(scaledH)};
    }
    else
    {
        // Source is taller than destination -> fit height, pillarbox left/right.
        const uint32_t scaledW = static_cast<uint32_t>((lhs / srcHeight));
        const int32_t left = static_cast<int32_t>((dstWidth - scaledW) / 2U);
        return LetterboxRect{left, 0, left + static_cast<int32_t>(scaledW), static_cast<int32_t>(dstHeight)};
    }
}

struct PresenterMetricsSnapshot
{
    bool Initialized{false};
    bool Headless{false};
    bool Fullscreen{false};
    uint32_t ViewportWidth{0U};
    uint32_t ViewportHeight{0U};
    uint64_t FramesPresented{0ULL};
    uint64_t ProtectedBlanksRendered{0ULL};
    uint64_t DeviceLossesRecovered{0ULL};
    HRESULT LastHResult{S_OK};
};

class D3d11SwapChainPresenter final
{
public:
    D3d11SwapChainPresenter() noexcept = default;
    ~D3d11SwapChainPresenter() noexcept;

    D3d11SwapChainPresenter(const D3d11SwapChainPresenter&) = delete;
    D3d11SwapChainPresenter& operator=(const D3d11SwapChainPresenter&) = delete;

    HRESULT Initialize(uint32_t width, uint32_t height, bool fullscreen, bool headless) noexcept;
    bool PumpMessages(bool& outQuitRequested) noexcept;

    HRESULT PresentFrame(const DecodedGpuFrame& frame, uint64_t& outPresentUs) noexcept;
    HRESULT RenderProtectedBlank() noexcept;
    HRESULT RecoverDevice() noexcept;
    void ToggleFullscreen() noexcept;
    void Shutdown() noexcept;

    ID3D11Device* GetD3d11Device() const noexcept { return m_device.Get(); }
    PresenterMetricsSnapshot GetMetricsSnapshot() const noexcept;

private:
    static LRESULT CALLBACK WindowProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) noexcept;
    HRESULT CreateD3dDeviceAndSwapChain(uint32_t width, uint32_t height) noexcept;
    HRESULT EnsureSwapChainResources(uint32_t width, uint32_t height) noexcept;
    HRESULT EnsureVideoProcessor(uint32_t srcW, uint32_t srcH, uint32_t dstW, uint32_t dstH) noexcept;
    HRESULT UploadSwNv12ToGpu(const DecodedGpuFrame& frame, ID3D11Texture2D*& outTex, UINT& outSub) noexcept;
    void ResizeSwapChain(uint32_t newW, uint32_t newH) noexcept;

    bool m_initialized{false};
    bool m_headless{false};
    bool m_fullscreen{false};
    bool m_quitRequested{false};
    uint32_t m_width{1920U};
    uint32_t m_height{1080U};
    WINDOWPLACEMENT m_savedPlacement{sizeof(WINDOWPLACEMENT)};

    HWND m_hwnd{nullptr};
    Microsoft::WRL::ComPtr<ID3D11Device> m_device{};
    Microsoft::WRL::ComPtr<ID3D11DeviceContext> m_context{};
    Microsoft::WRL::ComPtr<IDXGISwapChain1> m_swapChain{};
    Microsoft::WRL::ComPtr<ID3D11Texture2D> m_backBuffer{};
    Microsoft::WRL::ComPtr<ID3D11RenderTargetView> m_rtv{};

    Microsoft::WRL::ComPtr<ID3D11VideoDevice> m_videoDevice{};
    Microsoft::WRL::ComPtr<ID3D11VideoContext> m_videoContext{};
    Microsoft::WRL::ComPtr<ID3D11VideoProcessorEnumerator> m_videoProcEnum{};
    Microsoft::WRL::ComPtr<ID3D11VideoProcessor> m_videoProcessor{};
    Microsoft::WRL::ComPtr<ID3D11VideoProcessorOutputView> m_vpOutView{};
    uint32_t m_vpSrcW{0U};
    uint32_t m_vpSrcH{0U};
    uint32_t m_vpDstW{0U};
    uint32_t m_vpDstH{0U};

    Microsoft::WRL::ComPtr<ID3D11Texture2D> m_swUploadTex{};
    uint32_t m_swTexW{0U};
    uint32_t m_swTexH{0U};

    PresenterMetricsSnapshot m_metrics{};
};

} // namespace lumabridge::win_rx
