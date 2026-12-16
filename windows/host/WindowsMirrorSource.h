// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <Windows.h>
#include <d3d11.h>
#include <dxgi1_2.h>
#include <wrl/client.h>

#include "HostVideoPipeline.h"

#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace lumabridge::host {

enum class CaptureSourceMode : uint32_t
{
    Mirror = 1U,
    Extend = 2U,
};

inline const char*
CaptureSourceModeToString(CaptureSourceMode mode) noexcept
{
    switch (mode)
    {
    case CaptureSourceMode::Mirror:
        return "Mirror";
    case CaptureSourceMode::Extend:
        return "Extend";
    default:
        return "Unknown";
    }
}

enum class MirrorTargetKind : uint32_t
{
    Monitor = 1U,
    Window = 2U,
};

enum class MirrorFrameStatus : uint32_t
{
    Acquired = 0U,
    TimeoutNoNewFrame = 1U,
    ProtectedBlankRequired = 2U,
    ModeOrTopologyChanged = 3U,
    DeviceLost = 4U,
    FatalError = 5U,
};

inline const char*
MirrorFrameStatusToString(MirrorFrameStatus status) noexcept
{
    switch (status)
    {
    case MirrorFrameStatus::Acquired:
        return "Acquired";
    case MirrorFrameStatus::TimeoutNoNewFrame:
        return "TimeoutNoNewFrame";
    case MirrorFrameStatus::ProtectedBlankRequired:
        return "ProtectedBlankRequired";
    case MirrorFrameStatus::ModeOrTopologyChanged:
        return "ModeOrTopologyChanged";
    case MirrorFrameStatus::DeviceLost:
        return "DeviceLost";
    case MirrorFrameStatus::FatalError:
        return "FatalError";
    default:
        return "Unknown";
    }
}

struct MirrorMonitorDescriptor
{
    uint32_t OutputIndex{0U};
    LUID AdapterLuid{0, 0};
    uint32_t VendorId{0U};
    std::string AdapterDescription{};
    std::wstring DeviceName{};
    uint32_t Width{0U};
    uint32_t Height{0U};
    uint32_t RotationDeg{0U};
    bool IsPrimary{false};
    bool IsLumaBridgeVirtualDisplay{false};
};

struct MirrorSourceConfig
{
    MirrorTargetKind TargetKind{MirrorTargetKind::Monitor};
    uint32_t MonitorIndex{0U};
    std::wstring PreferredDeviceName{};
    HWND TargetHwnd{nullptr};
    uint32_t AcquireTimeoutMs{16U};
    bool IncludeCursor{true};
    bool ExcludeLumaBridgeVirtualDisplays{true};
};

struct MirrorFrameResult
{
    MirrorFrameStatus Status{MirrorFrameStatus::FatalError};
    CaptureSourceMode SourceMode{CaptureSourceMode::Mirror};
    bool IsRealDesktopExtension{false};
    uint64_t FrameSequence{0ULL};
    uint64_t CaptureQpcTime{0ULL};
    uint64_t QpcFrequency{10000000ULL};
    uint32_t Width{0U};
    uint32_t Height{0U};
    uint32_t RotationDeg{0U};
    bool PointerVisible{false};
    int32_t PointerX{0};
    int32_t PointerY{0};
    bool ProtectedContentDetected{false};
    Microsoft::WRL::ComPtr<ID3D11Texture2D> GpuTexture{};
};

struct MirrorSourceMetricsSnapshot
{
    CaptureSourceMode SourceMode{CaptureSourceMode::Mirror};
    bool IsRealDesktopExtension{false};
    bool Initialized{false};
    std::string CaptureApiName{"DxgiDesktopDuplication"};
    LUID AdapterLuid{0, 0};
    std::wstring ActiveDeviceName{};
    uint32_t Width{0U};
    uint32_t Height{0U};
    uint32_t RotationDeg{0U};
    uint64_t FramesAcquired{0ULL};
    uint64_t TimeoutNoChangeCount{0ULL};
    uint64_t CursorOnlyUpdatesSkipped{0ULL};
    uint64_t NonVisualAcquiresSkipped{0ULL};
    uint64_t FormatConversionsPerformed{0ULL};
    uint64_t ProtectedBlanksTriggered{0ULL};
    uint64_t SessionRecreations{0ULL};
    uint64_t ResolutionOrRotationChanges{0ULL};
    uint64_t HotplugEvents{0ULL};
    uint64_t DeviceLostEvents{0ULL};
    uint32_t TargetFps{60U};
    uint64_t FramesSelectedForEncode{0ULL};
    uint64_t FramesSkippedByPacer{0ULL};
    uint64_t FramesDiscardedForBlankHold{0ULL};
    uint64_t FramesDiscardedAtShutdown{0ULL};
    HRESULT LastHResult{S_OK};
};

struct MirrorBackendFrame
{
    MirrorFrameStatus Status{MirrorFrameStatus::FatalError};
    uint32_t Width{0U};
    uint32_t Height{0U};
    uint32_t RotationDeg{0U};
    bool PointerVisible{false};
    int32_t PointerX{0};
    int32_t PointerY{0};
    bool ProtectedContentDetected{false};
    HRESULT RawHResult{S_OK};
    uint64_t CursorOnlyUpdatesSkipped{0ULL};
    uint64_t NonVisualAcquiresSkipped{0ULL};
    uint64_t FormatConversionsPerformed{0ULL};
    Microsoft::WRL::ComPtr<ID3D11Texture2D> GpuTexture{};
};

/// Testability and platform abstraction seam for Windows desktop mirroring.
class IMirrorDuplicationBackend
{
public:
    virtual ~IMirrorDuplicationBackend() = default;

    virtual HRESULT EnumerateMonitors(
        std::vector<MirrorMonitorDescriptor>& outMonitors) noexcept = 0;

    virtual HRESULT CreateSession(
        const MirrorSourceConfig& config,
        MirrorMonitorDescriptor& outActiveMonitor,
        Microsoft::WRL::ComPtr<ID3D11Device>& outDevice,
        Microsoft::WRL::ComPtr<ID3D11DeviceContext>& outContext) noexcept = 0;

    virtual HRESULT AcquireNextFrame(
        uint32_t timeoutMs,
        bool includeCursor,
        MirrorBackendFrame& outFrame) noexcept = 0;

    virtual void DestroySession() noexcept = 0;

    virtual bool IsWindowTargetProtectedOrUnavailable(
        HWND hwnd,
        bool& outProtectedContent) noexcept = 0;
};

class DxgiDesktopDuplicationBackend final : public IMirrorDuplicationBackend
{
public:
    DxgiDesktopDuplicationBackend() noexcept = default;
    ~DxgiDesktopDuplicationBackend() noexcept override;

    HRESULT EnumerateMonitors(
        std::vector<MirrorMonitorDescriptor>& outMonitors) noexcept override;

    HRESULT CreateSession(
        const MirrorSourceConfig& config,
        MirrorMonitorDescriptor& outActiveMonitor,
        Microsoft::WRL::ComPtr<ID3D11Device>& outDevice,
        Microsoft::WRL::ComPtr<ID3D11DeviceContext>& outContext) noexcept override;

    HRESULT AcquireNextFrame(
        uint32_t timeoutMs,
        bool includeCursor,
        MirrorBackendFrame& outFrame) noexcept override;

    void DestroySession() noexcept override;

    bool IsWindowTargetProtectedOrUnavailable(
        HWND hwnd,
        bool& outProtectedContent) noexcept override;

private:
    struct WindowTargetInfo
    {
        bool IsWindow{false};
        HWND Hwnd{nullptr};
        RECT MonitorRect{};
    };

    HRESULT EnsureCopyTexture(uint32_t width, uint32_t height, DXGI_FORMAT format) noexcept;
    HRESULT EnsureFormatConverterProcessor(uint32_t srcWidth, uint32_t srcHeight, uint32_t dstWidth, uint32_t dstHeight) noexcept;
    HRESULT CopyOrConvertToBgraRingSlot(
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
        bool& outConverted) noexcept;
    void EnsureDwmLoaded() noexcept;

    static constexpr size_t kCopyRingSize = 3U;

    Microsoft::WRL::ComPtr<ID3D11Device> m_device{};
    Microsoft::WRL::ComPtr<ID3D11DeviceContext> m_context{};
    Microsoft::WRL::ComPtr<IDXGIOutputDuplication> m_duplication{};
    Microsoft::WRL::ComPtr<ID3D11Texture2D> m_workingCopyRing[kCopyRingSize]{};
    Microsoft::WRL::ComPtr<ID3D11VideoDevice> m_videoDevice{};
    Microsoft::WRL::ComPtr<ID3D11VideoContext> m_videoContext{};
    Microsoft::WRL::ComPtr<ID3D11VideoProcessorEnumerator> m_videoProcEnum{};
    Microsoft::WRL::ComPtr<ID3D11VideoProcessor> m_videoProcessor{};
    uint32_t m_vpSrcWidth{0U};
    uint32_t m_vpSrcHeight{0U};
    uint32_t m_vpDstWidth{0U};
    uint32_t m_vpDstHeight{0U};
    size_t m_copyRingCursor{0U};
    bool m_hasReceivedVisualFrame{false};
    WindowTargetInfo m_windowTarget{};
    HMODULE m_dwmModule{nullptr};
    HRESULT(WINAPI* m_pfnDwmGetWindowAttribute)(HWND, DWORD, PVOID, DWORD){nullptr};
    uint32_t m_width{0U};
    uint32_t m_height{0U};
    uint32_t m_rotationDeg{0U};
    DXGI_FORMAT m_format{DXGI_FORMAT_UNKNOWN};
};

class WgcWindowCaptureBackend final : public IMirrorDuplicationBackend
{
public:
    WgcWindowCaptureBackend() noexcept;
    ~WgcWindowCaptureBackend() noexcept override;

    HRESULT EnumerateMonitors(
        std::vector<MirrorMonitorDescriptor>& outMonitors) noexcept override;

    HRESULT CreateSession(
        const MirrorSourceConfig& config,
        MirrorMonitorDescriptor& outActiveMonitor,
        Microsoft::WRL::ComPtr<ID3D11Device>& outDevice,
        Microsoft::WRL::ComPtr<ID3D11DeviceContext>& outContext) noexcept override;

    HRESULT AcquireNextFrame(
        uint32_t timeoutMs,
        bool includeCursor,
        MirrorBackendFrame& outFrame) noexcept override;

    void DestroySession() noexcept override;

    bool IsWindowTargetProtectedOrUnavailable(
        HWND hwnd,
        bool& outProtectedContent) noexcept override;

private:
    struct Impl;
    std::unique_ptr<Impl> m_impl;
};

/// Windows desktop mirroring source (MIRROR mode) operating independently of LumaBridgeIddDriver.
class WindowsMirrorSource final : public IVideoFrameSource
{
public:
    WindowsMirrorSource() noexcept;
    explicit WindowsMirrorSource(std::unique_ptr<IMirrorDuplicationBackend> backend) noexcept;
    ~WindowsMirrorSource() noexcept override;

    WindowsMirrorSource(const WindowsMirrorSource&) = delete;
    WindowsMirrorSource& operator=(const WindowsMirrorSource&) = delete;

    HRESULT EnumerateMonitors(
        std::vector<MirrorMonitorDescriptor>& outMonitors,
        bool excludeLumaBridgeVirtual = true) const noexcept;

    HRESULT Initialize(const MirrorSourceConfig& config) noexcept;
    HRESULT RecreateSession() noexcept;
    MirrorFrameResult AcquireNextFrame() noexcept;
    MirrorFrameResult AcquireNextFrame(uint32_t timeoutMsOverride) noexcept;
    void Shutdown() noexcept;

    ID3D11Device* GetD3d11Device() const noexcept;
    ID3D11DeviceContext* GetD3d11Context() const noexcept;

    MirrorSourceMetricsSnapshot GetMirrorMetricsSnapshot() const noexcept;
    HostConsumerMetricsSnapshot GetMetricsSnapshot() const noexcept override;

private:
    mutable std::mutex m_mutex{};
    std::unique_ptr<IMirrorDuplicationBackend> m_backend{};
    std::unique_ptr<IMirrorDuplicationBackend> m_windowBackend{};
    bool m_useCustomBackend{false};
    MirrorSourceConfig m_config{};
    MirrorMonitorDescriptor m_activeMonitor{};
    Microsoft::WRL::ComPtr<ID3D11Device> m_device{};
    Microsoft::WRL::ComPtr<ID3D11DeviceContext> m_context{};
    bool m_initialized{false};
    uint64_t m_nextSequence{1ULL};
    uint64_t m_startQpc{0ULL};
    uint64_t m_qpcFrequency{10000000ULL};
    MirrorSourceMetricsSnapshot m_metrics{};
};

} // namespace lumabridge::host
