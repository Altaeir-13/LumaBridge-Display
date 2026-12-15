// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <Windows.h>
#include <d3d11.h>
#include <dxgi1_2.h>
#include <icodecapi.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mftransform.h>
#include <wrl/client.h>

#include "HostVideoPipeline.h"
#include "NvencH264Encoder.h"
#include "VideoEncoderTypes.h"

#include <array>
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <mutex>
#include <string>
#include <vector>

namespace lumabridge::host {

/// Deterministic testability seam for MfHardwareVideoEncoder (CPU-only unit tests + fault injection).
class IMfEncoderTestHooks
{
public:
    virtual ~IMfEncoderTestHooks() = default;

    virtual HRESULT OnBeforeBitrateUpdate(uint32_t requestedBitrateBps) noexcept
    {
        (void)requestedBitrateBps;
        return S_OK;
    }

    virtual HRESULT OnCheckDeviceRemoved() noexcept
    {
        return S_OK;
    }
};

struct MfHardwareEncoderCapabilityProbe
{
    bool H264Available{false};
    bool HevcAvailable{false};
    std::string H264FriendlyName{};
    std::string HevcFriendlyName{};
    std::string H264UnavailabilityReason{};
    std::string HevcUnavailabilityReason{};
};

/// Probes Media Foundation Hardware MFTs matching the adapter LUID of `device`.
MfHardwareEncoderCapabilityProbe ProbeMfHardwareEncoderCapabilities(ID3D11Device* device) noexcept;

class MfAsyncEventCallback;

/// Hardware video encoder using Windows Media Foundation Hardware MFT (`MFTEnumEx` + `IMFDXGIDeviceManager`).
/// Supports AMD (AMF MFT), Intel (QSV/oneVPL MFT), Qualcomm, and NVIDIA (NVENC MFT) without vendor SDK coupling.
class MfHardwareVideoEncoder final : public IVideoEncoder
{
public:
    MfHardwareVideoEncoder() noexcept = default;
    ~MfHardwareVideoEncoder() noexcept override;

    MfHardwareVideoEncoder(const MfHardwareVideoEncoder&) = delete;
    MfHardwareVideoEncoder& operator=(const MfHardwareVideoEncoder&) = delete;

    HRESULT Initialize(
        ID3D11Device* device,
        ID3D11DeviceContext* context,
        const VideoEncoderConfig& config) noexcept override;

    void Shutdown() noexcept override;

    HRESULT EncodeGpuTexture(
        ID3D11Texture2D* sourceGpuTexture,
        uint64_t frameSequence,
        uint32_t presentationFrameNumber,
        uint64_t presentDisplayQpcTime,
        uint64_t extractCompleteQpcTime,
        uint64_t qpcFrequency) noexcept override;

    bool TryPopEncodedFrame(EncodedFramePacket& outPacket) noexcept override;
    HRESULT FlushAndDrain(uint32_t timeoutMs = 250U) noexcept;
    void RequestForceIdr() noexcept override;
    HRESULT SetTargetBitrateBps(uint32_t targetBitrateBps) noexcept override;
    EncoderBackendKind GetBackendKind() const noexcept override;
    VideoCodec GetCodec() const noexcept override;
    VideoEncoderMetricsSnapshot GetMetricsSnapshot() const noexcept override;
    bool IsDeviceRemovedOrReset() const noexcept override;

    void SetTestHooks(IMfEncoderTestHooks* hooks) noexcept;

    /// Clamps requested bitrate to safe operational bounds [1 Mbps, 100 Mbps].
    static uint32_t ClampBitrateBps(uint32_t requestedBitrateBps) noexcept;

private:
    static constexpr size_t kNv12PoolSize = 4U;

    struct PendingInputMetadata
    {
        uint64_t FrameSequence{0ULL};
        uint32_t PresentationFrameNumber{0U};
        uint64_t PresentDisplayQpcTime{0ULL};
        uint64_t ExtractCompleteQpcTime{0ULL};
        uint64_t SubmitQpcTime{0ULL};
        uint64_t FormatPrepareUs{0ULL};
        uint64_t QpcFrequency{10000000ULL};
    };

    HRESULT EnsureVideoProcessorAndNv12Pool(
        uint32_t width,
        uint32_t height,
        DXGI_FORMAT srcFormat) noexcept;

    HRESULT PrepareNv12TextureForInput(
        ID3D11Texture2D* sourceGpuTexture,
        uint32_t& outPoolIndex,
        bool& outUsedCrossAdapterStaging) noexcept;

    HRESULT ConfigureMftMediaTypesAndCodecApi() noexcept;
    HRESULT DrainMftEvents(DWORD waitTimeoutMs, bool expectNeedInput, bool waitForOutput = false) noexcept;
    HRESULT PullOutputSampleAndEnqueue(const PendingInputMetadata& meta) noexcept;
    void ReleaseResourcesLocked() noexcept;

    mutable std::mutex m_mutex{};
    IMfEncoderTestHooks* m_hooks{nullptr};

    bool m_mfStarted{false};
    bool m_initialized{false};
    bool m_isAsyncMft{false};
    uint32_t m_asyncNeedInputTokens{0U};
    std::atomic<bool> m_forceIdrNextFrame{true};

    VideoEncoderConfig m_config{};
    AdapterIdentity m_adapterIdentity{};
    Microsoft::WRL::ComPtr<ID3D11Device> m_d3dDevice{};
    Microsoft::WRL::ComPtr<ID3D11DeviceContext> m_d3dContext{};
    Microsoft::WRL::ComPtr<IMFDXGIDeviceManager> m_dxgiManager{};
    UINT m_dxgiResetToken{0U};

    Microsoft::WRL::ComPtr<IMFTransform> m_mft{};
    Microsoft::WRL::ComPtr<IMFMediaEventGenerator> m_eventGen{};
    Microsoft::WRL::ComPtr<ICodecAPI> m_codecApi{};
    DWORD m_inputStreamId{0U};
    DWORD m_outputStreamId{0U};
    bool m_outputBufferAllocatedByMft{false};
    DWORD m_outputBufferSize{0U};
    std::vector<uint8_t> m_sequenceHeaderAnnexB{};

    Microsoft::WRL::ComPtr<ID3D11VideoDevice> m_videoDevice{};
    Microsoft::WRL::ComPtr<ID3D11VideoContext> m_videoContext{};
    Microsoft::WRL::ComPtr<ID3D11VideoProcessorEnumerator> m_videoProcEnum{};
    Microsoft::WRL::ComPtr<ID3D11VideoProcessor> m_videoProcessor{};
    uint32_t m_vpWidth{0U};
    uint32_t m_vpHeight{0U};

    std::array<Microsoft::WRL::ComPtr<ID3D11Texture2D>, kNv12PoolSize> m_nv12Pool{};
    size_t m_nv12PoolCursor{0U};
    Microsoft::WRL::ComPtr<ID3D11Texture2D> m_crossAdapterStagingSrc{};
    Microsoft::WRL::ComPtr<ID3D11Texture2D> m_crossAdapterUploadDst{};
    uint32_t m_stagingWidth{0U};
    uint32_t m_stagingHeight{0U};
    DXGI_FORMAT m_stagingFormat{DXGI_FORMAT_UNKNOWN};

    HANDLE m_asyncEventHandle{nullptr};
    std::atomic<bool> m_shuttingDown{false};
    std::mutex m_asyncEventMutex{};
    std::condition_variable m_asyncEventCv{};
    std::deque<Microsoft::WRL::ComPtr<IMFMediaEvent>> m_asyncEventQueue{};
    bool m_asyncGetEventPending{false};
    Microsoft::WRL::ComPtr<IMFAsyncCallback> m_asyncCallback{};
    friend class MfAsyncEventCallback;

    std::deque<PendingInputMetadata> m_pendingInputs{};
    EncodedFrameQueue m_encodedQueue{};

    VideoEncoderMetricsSnapshot m_metrics{};
    uint64_t m_firstEncodedQpc{0ULL};
    uint64_t m_lastEncodedQpc{0ULL};
    uint64_t m_qpcFrequency{10000000ULL};
    ReservoirLatencyAccumulator m_encodeLatencyTracker{};
    ReservoirLatencyAccumulator m_formatPrepareTracker{};
    ReservoirLatencyAccumulator m_encodePictureTracker{};
    ReservoirLatencyAccumulator m_bitstreamLockCopyTracker{};
};

} // namespace lumabridge::host
