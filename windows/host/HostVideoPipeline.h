// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <d3d11.h>
#include <cstdint>
#include <memory>

#include "NvencH264Encoder.h"
#include "VideoEncoderTypes.h"

namespace lumabridge::host {

/// Platform-native GPU frame consumer boundary matching UNIVERSAL_ROADMAP M2 (`IVideoFrameSource`).
class IVideoFrameSource {
public:
    virtual ~IVideoFrameSource() = default;
    virtual HostConsumerMetricsSnapshot GetMetricsSnapshot() const noexcept = 0;
};

/// Platform-native GPU video encoder boundary matching UNIVERSAL_ROADMAP M2/M3 (`IVideoEncoder`).
class IVideoEncoder {
public:
    virtual ~IVideoEncoder() = default;

    virtual HRESULT Initialize(
        ID3D11Device* device,
        ID3D11DeviceContext* context,
        const VideoEncoderConfig& config) noexcept = 0;

    virtual void Shutdown() noexcept = 0;

    virtual HRESULT EncodeGpuTexture(
        ID3D11Texture2D* sourceGpuTexture,
        uint64_t frameSequence,
        uint32_t presentationFrameNumber,
        uint64_t presentDisplayQpcTime,
        uint64_t extractCompleteQpcTime,
        uint64_t qpcFrequency) noexcept = 0;

    virtual bool TryPopEncodedFrame(EncodedFramePacket& outPacket) noexcept = 0;
    virtual void RequestForceIdr() noexcept = 0;
    virtual HRESULT SetTargetBitrateBps(uint32_t targetBitrateBps) noexcept = 0;
    virtual EncoderBackendKind GetBackendKind() const noexcept = 0;
    virtual VideoCodec GetCodec() const noexcept = 0;
    virtual VideoEncoderMetricsSnapshot GetMetricsSnapshot() const noexcept = 0;
    virtual bool IsDeviceRemovedOrReset() const noexcept = 0;
};

/// Concrete zero-CPU-readback NVENC adapter behind `IVideoEncoder`.
class NvencVideoEncoderAdapter final : public IVideoEncoder {
public:
    NvencVideoEncoderAdapter() noexcept
        : m_ownedEncoder(std::make_unique<NvencH264Encoder>()),
          m_encoder(*m_ownedEncoder)
    {
    }

    explicit NvencVideoEncoderAdapter(NvencH264Encoder& encoder) noexcept
        : m_ownedEncoder(nullptr),
          m_encoder(encoder)
    {
    }

    HRESULT Initialize(
        ID3D11Device* device,
        ID3D11DeviceContext* context,
        const VideoEncoderConfig& config) noexcept override
    {
        if (config.Codec != VideoCodec::H264)
        {
            return DXGI_ERROR_UNSUPPORTED;
        }
        NvencEncoderConfig nvCfg{};
        nvCfg.Width = config.Width;
        nvCfg.Height = config.Height;
        nvCfg.TargetFps = config.TargetFps;
        nvCfg.BitrateBps = config.BitrateBps;
        nvCfg.MaxBitrateBps = config.MaxBitrateBps;
        nvCfg.GopLength = config.GopLength;
        nvCfg.LowLatencyTuning = config.LowLatencyTuning;
        nvCfg.RepeatSpsPpsEveryIdr = config.RepeatSpsPpsEveryIdr;
        nvCfg.ColorMode = config.ColorMode;
        nvCfg.MaxEncodedQueueDepth = config.MaxEncodedQueueDepth;
        m_fallbackPolicy = config.FallbackPolicy;
        (void)QueryDeviceAdapterIdentity(device, m_adapterIdentity);
        return m_encoder.Initialize(device, context, nvCfg);
    }

    void Shutdown() noexcept override
    {
        m_encoder.Shutdown();
    }

    HRESULT EncodeGpuTexture(
        ID3D11Texture2D* sourceGpuTexture,
        uint64_t frameSequence,
        uint32_t presentationFrameNumber,
        uint64_t presentDisplayQpcTime,
        uint64_t extractCompleteQpcTime,
        uint64_t qpcFrequency) noexcept override
    {
        return m_encoder.EncodeGpuTexture(
            sourceGpuTexture,
            frameSequence,
            presentationFrameNumber,
            presentDisplayQpcTime,
            extractCompleteQpcTime,
            qpcFrequency);
    }

    bool TryPopEncodedFrame(EncodedFramePacket& outPacket) noexcept override
    {
        return m_encoder.TryPopEncodedFrame(outPacket);
    }

    void RequestForceIdr() noexcept override
    {
        ++m_forceIdrRequests;
        m_encoder.RequestForceIdrOnNextFrame();
    }

    HRESULT SetTargetBitrateBps(uint32_t targetBitrateBps) noexcept override
    {
        const HRESULT hr = m_encoder.UpdateDynamicBitrate(targetBitrateBps);
        if (SUCCEEDED(hr))
        {
            ++m_bitrateSuccessCount;
        }
        else
        {
            ++m_bitrateFailCount;
        }
        return hr;
    }

    EncoderBackendKind GetBackendKind() const noexcept override
    {
        return EncoderBackendKind::Nvenc;
    }

    VideoCodec GetCodec() const noexcept override
    {
        return VideoCodec::H264;
    }

    VideoEncoderMetricsSnapshot GetMetricsSnapshot() const noexcept override
    {
        const NvencMetricsSnapshot nv = m_encoder.GetMetricsSnapshot();
        VideoEncoderMetricsSnapshot snap{};
        snap.ActiveBackend = EncoderBackendKind::Nvenc;
        snap.Codec = VideoCodec::H264;
        snap.Adapter = m_adapterIdentity;
        snap.FallbackPolicy = m_fallbackPolicy;
        snap.HardwareEncoded = nv.Initialized || (nv.NvencFramesEncoded > 0ULL);
        snap.GpuOnlyTransfer = nv.Initialized || (nv.NvencFramesEncoded > 0ULL);
        snap.ZeroCopyInput =
            (nv.Capabilities.SelectedInputFormatName == "ARGB" ||
             nv.Capabilities.SelectedInputFormatName == "ABGR");
        snap.CrossAdapterStagingUsed = false;
        snap.SoftwareFallbackUsed = false;
        snap.Initialized = nv.Initialized;
        snap.DeviceRemovedOrReset = nv.DeviceRemovedOrReset;
        snap.Width = nv.Width;
        snap.Height = nv.Height;
        snap.TargetFps = nv.TargetFps;
        snap.ConfiguredBitrateBps = nv.ConfiguredBitrateBps;
        snap.ObservedBitrateBps = nv.NvencBitrateBps;
        snap.EncoderOutputFps = nv.EncoderOutputFps;
        snap.FramesSubmitted = nv.NvencFramesSubmitted;
        snap.FramesEncoded = nv.NvencFramesEncoded;
        snap.KeyFramesEncoded = nv.NvencKeyFramesEncoded;
        snap.DroppedFrames = nv.NvencDroppedFrames;
        snap.EncoderResets = nv.NvencEncoderResets;
        snap.EncodedQueueDrops = nv.EncodedQueueDrops;
        snap.EncodedQueueDepth = nv.EncodedQueueDepth;
        snap.EncodedQueuePeakDepth = nv.EncodedQueuePeakDepth;
        snap.TotalBitstreamBytes = nv.TotalBitstreamBytes;
        snap.LastEncodedFrameSizeBytes = nv.LastEncodedFrameSizeBytes;
        snap.DynamicBitrateChangesSucceeded = m_bitrateSuccessCount;
        snap.DynamicBitrateChangesFailed = m_bitrateFailCount;
        snap.ForceIdrRequests = m_forceIdrRequests;
        snap.LastHResult = nv.LastHResult;
        snap.SessionInitializeLatencyUs = nv.SessionInitializeLatencyUs;
        snap.EncodeLatencyUs = nv.EncodeLatencyUs;
        snap.FormatPrepareLatencyUs = nv.FormatPrepareLatencyUs;
        snap.EncodePictureLatencyUs = nv.EncodePictureLatencyUs;
        snap.BitstreamLockCopyLatencyUs = nv.BitstreamLockCopyLatencyUs;
        snap.SelectedInputFormatName = nv.Capabilities.SelectedInputFormatName;
        snap.AdapterLuidMatched = (!m_adapterIdentity.IsSoftware && !IsZeroLuid(m_adapterIdentity.AdapterLuid));
        return snap;
    }

    void SetAdapterIdentityFromDevice(ID3D11Device* device) noexcept
    {
        (void)QueryDeviceAdapterIdentity(device, m_adapterIdentity);
    }

    bool IsDeviceRemovedOrReset() const noexcept override
    {
        return m_encoder.GetMetricsSnapshot().DeviceRemovedOrReset;
    }

    NvencH264Encoder& RawNvencEncoder() noexcept { return m_encoder; }
    const NvencH264Encoder& RawNvencEncoder() const noexcept { return m_encoder; }

private:
    std::unique_ptr<NvencH264Encoder> m_ownedEncoder;
    NvencH264Encoder& m_encoder;
    AdapterIdentity m_adapterIdentity{};
    EncoderFallbackPolicy m_fallbackPolicy{EncoderFallbackPolicy::StrictHardwareSameAdapter};
    uint64_t m_bitrateSuccessCount{0ULL};
    uint64_t m_bitrateFailCount{0ULL};
    uint64_t m_forceIdrRequests{0ULL};
};

} // namespace lumabridge::host
