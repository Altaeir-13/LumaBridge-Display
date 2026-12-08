// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <Windows.h>
#include <d3d11.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mftransform.h>
#include <wrl/client.h>

#include "Config.h"

#include <cstdint>
#include <deque>
#include <vector>

namespace lumabridge::win_rx {

struct DecodedGpuFrame
{
    uint32_t Width{0U};
    uint32_t Height{0U};
    bool IsD3d11Texture{false};
    Microsoft::WRL::ComPtr<ID3D11Texture2D> Texture{};
    UINT SubresourceIndex{0U};
    std::vector<uint8_t> SwNv12Bytes{};
};

struct DecoderMetricsSnapshot
{
    bool Initialized{false};
    bool HardwareDecodeActive{false};
    bool SoftwareFallbackUsed{false};
    std::string DecoderName{"None"};
    uint32_t Width{0U};
    uint32_t Height{0U};
    uint64_t PacketsSubmitted{0ULL};
    uint64_t FramesDecoded{0ULL};
    uint64_t DecodeErrors{0ULL};
    uint64_t DrainFailures{0ULL};
    uint64_t StreamChanges{0ULL};
    uint64_t Flushes{0ULL};
    uint64_t PendingPacketsSinceFlush{0ULL};
    uint64_t ExtraFramesBeyondSubmitted{0ULL};
    uint64_t ResidualPacketsAfterDrain{0ULL};
    HRESULT LastHResult{S_OK};
};

class D3d11MfVideoDecoder final
{
public:
    D3d11MfVideoDecoder() noexcept = default;
    ~D3d11MfVideoDecoder() noexcept;

    D3d11MfVideoDecoder(const D3d11MfVideoDecoder&) = delete;
    D3d11MfVideoDecoder& operator=(const D3d11MfVideoDecoder&) = delete;

    HRESULT Initialize(
        ID3D11Device* device,
        ReceiverCodec codec,
        uint32_t width,
        uint32_t height,
        bool allowSwFallback) noexcept;

    HRESULT SubmitPacket(
        const uint8_t* annexBData,
        size_t sizeBytes,
        bool isKeyframe,
        std::vector<DecodedGpuFrame>& outFrames) noexcept;

    HRESULT Flush() noexcept;
    HRESULT Drain(std::vector<DecodedGpuFrame>& outFrames) noexcept;
    void Shutdown() noexcept;

    uint64_t UnresolvedPendingPackets() const noexcept;
    DecoderMetricsSnapshot GetMetricsSnapshot() const noexcept;

private:
    HRESULT ConfigureMediaTypes(ReceiverCodec codec, uint32_t width, uint32_t height) noexcept;
    HRESULT PullAvailableOutputs(std::vector<DecodedGpuFrame>& outFrames) noexcept;
    HRESULT ExtractFrameFromSample(IMFSample* sample, DecodedGpuFrame& outFrame) noexcept;

    bool m_mfStarted{false};
    bool m_initialized{false};
    bool m_allowSwFallback{false};
    bool m_outputProvidedByMft{false};
    DWORD m_outputBufferSize{0U};
    ReceiverCodec m_codec{ReceiverCodec::H264};

    Microsoft::WRL::ComPtr<ID3D11Device> m_device{};
    Microsoft::WRL::ComPtr<IMFDXGIDeviceManager> m_dxgiManager{};
    UINT m_dxgiResetToken{0U};
    Microsoft::WRL::ComPtr<IMFTransform> m_mft{};
    DWORD m_inStreamId{0U};
    DWORD m_outStreamId{0U};

    DecoderMetricsSnapshot m_metrics{};
};

} // namespace lumabridge::win_rx
