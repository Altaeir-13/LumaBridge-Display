// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <Windows.h>
#include <d3d11.h>
#include <dxgi1_2.h>
#include <wrl/client.h>

#include "FrameConsumer.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace lumabridge::host {

enum class VideoCodec : uint32_t
{
    H264 = 1U,
    Hevc = 2U,
};

inline const char*
VideoCodecToString(VideoCodec codec) noexcept
{
    switch (codec)
    {
    case VideoCodec::H264:
        return "H264";
    case VideoCodec::Hevc:
        return "HEVC";
    default:
        return "Unknown";
    }
}

enum class EncoderBackendKind : uint32_t
{
    Auto = 0U,
    Nvenc = 1U,
    MediaFoundationHardware = 2U,
};

inline const char*
EncoderBackendKindToString(EncoderBackendKind backend) noexcept
{
    switch (backend)
    {
    case EncoderBackendKind::Auto:
        return "Auto";
    case EncoderBackendKind::Nvenc:
        return "Nvenc";
    case EncoderBackendKind::MediaFoundationHardware:
        return "MediaFoundationHardware";
    default:
        return "Unknown";
    }
}

enum class EncoderFallbackPolicy : uint32_t
{
    StrictHardwareSameAdapter = 0U,
    AllowCrossAdapterStaging = 1U,
    AllowSoftwareDiagnostic = 2U,
};

inline const char*
EncoderFallbackPolicyToString(EncoderFallbackPolicy policy) noexcept
{
    switch (policy)
    {
    case EncoderFallbackPolicy::StrictHardwareSameAdapter:
        return "StrictHardwareSameAdapter";
    case EncoderFallbackPolicy::AllowCrossAdapterStaging:
        return "AllowCrossAdapterStaging";
    case EncoderFallbackPolicy::AllowSoftwareDiagnostic:
        return "AllowSoftwareDiagnostic";
    default:
        return "Unknown";
    }
}

enum class NvencColorConversionMode : uint32_t
{
    Auto = 0U,
    DirectArgb = 1U,
    GpuVideoProcessorNv12 = 2U,
};

struct AdapterIdentity
{
    LUID AdapterLuid{0, 0};
    uint32_t VendorId{0U};
    uint32_t DeviceId{0U};
    uint32_t SubSysId{0U};
    uint32_t Revision{0U};
    std::string Description{};
    bool IsSoftware{false};
};

inline bool
AreLuidsEqual(LUID a, LUID b) noexcept
{
    return (a.LowPart == b.LowPart) && (a.HighPart == b.HighPart);
}

inline bool
IsZeroLuid(LUID a) noexcept
{
    return (a.LowPart == 0UL) && (a.HighPart == 0L);
}

inline std::string
NarrowAsciiFromWideLimited(const wchar_t* wide, size_t maxChars = 128U)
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

inline HRESULT
QueryDeviceAdapterIdentity(
    ID3D11Device* device,
    AdapterIdentity& outIdentity
    ) noexcept
{
    outIdentity = AdapterIdentity{};
    if (device == nullptr)
    {
        return E_INVALIDARG;
    }

    Microsoft::WRL::ComPtr<IDXGIDevice> dxgiDevice;
    HRESULT hr = device->QueryInterface(IID_PPV_ARGS(&dxgiDevice));
    if (FAILED(hr) || dxgiDevice == nullptr)
    {
        return FAILED(hr) ? hr : E_NOINTERFACE;
    }

    Microsoft::WRL::ComPtr<IDXGIAdapter> adapter;
    hr = dxgiDevice->GetAdapter(&adapter);
    if (FAILED(hr) || adapter == nullptr)
    {
        return FAILED(hr) ? hr : E_FAIL;
    }

    Microsoft::WRL::ComPtr<IDXGIAdapter1> adapter1;
    if (SUCCEEDED(adapter.As(&adapter1)) && adapter1 != nullptr)
    {
        DXGI_ADAPTER_DESC1 desc1{};
        hr = adapter1->GetDesc1(&desc1);
        if (FAILED(hr))
        {
            return hr;
        }
        outIdentity.AdapterLuid = desc1.AdapterLuid;
        outIdentity.VendorId = desc1.VendorId;
        outIdentity.DeviceId = desc1.DeviceId;
        outIdentity.SubSysId = desc1.SubSysId;
        outIdentity.Revision = desc1.Revision;
        outIdentity.Description = NarrowAsciiFromWideLimited(desc1.Description);
        outIdentity.IsSoftware = (desc1.Flags & DXGI_ADAPTER_FLAG_SOFTWARE) != 0U;
        return S_OK;
    }

    DXGI_ADAPTER_DESC desc{};
    hr = adapter->GetDesc(&desc);
    if (FAILED(hr))
    {
        return hr;
    }
    outIdentity.AdapterLuid = desc.AdapterLuid;
    outIdentity.VendorId = desc.VendorId;
    outIdentity.DeviceId = desc.DeviceId;
    outIdentity.SubSysId = desc.SubSysId;
    outIdentity.Revision = desc.Revision;
    outIdentity.Description = NarrowAsciiFromWideLimited(desc.Description);
    outIdentity.IsSoftware = false;
    return S_OK;
}

struct EncoderBackendCapability
{
    EncoderBackendKind Backend{EncoderBackendKind::Auto};
    VideoCodec Codec{VideoCodec::H264};
    AdapterIdentity Adapter{};
    bool Available{false};
    bool HardwareAccelerated{false};
    bool SupportsGpuInput{false};
    bool SupportsZeroCopySameAdapter{false};
    bool SupportsDynamicBitrate{false};
    bool SupportsForceIdr{false};
    std::string FriendlyName{};
    std::string UnavailabilityReason{};
};

struct VideoEncoderConfig
{
    uint32_t Width{1920U};
    uint32_t Height{1080U};
    uint32_t TargetFps{60U};
    uint32_t BitrateBps{15000000U};
    uint32_t MaxBitrateBps{20000000U};
    uint32_t GopLength{120U};
    VideoCodec Codec{VideoCodec::H264};
    EncoderBackendKind RequestedBackend{EncoderBackendKind::Auto};
    EncoderFallbackPolicy FallbackPolicy{EncoderFallbackPolicy::StrictHardwareSameAdapter};
    bool LowLatencyTuning{true};
    bool RepeatSpsPpsEveryIdr{true};
    size_t MaxEncodedQueueDepth{8U};
    NvencColorConversionMode ColorMode{NvencColorConversionMode::Auto};
};

struct VideoEncoderMetricsSnapshot
{
    EncoderBackendKind ActiveBackend{EncoderBackendKind::Auto};
    VideoCodec Codec{VideoCodec::H264};
    AdapterIdentity Adapter{};
    EncoderFallbackPolicy FallbackPolicy{EncoderFallbackPolicy::StrictHardwareSameAdapter};

    // Orthogonal hardware / transfer / zero-copy / fallback telemetry flags.
    bool HardwareEncoded{false};
    bool GpuOnlyTransfer{false};
    bool ZeroCopyInput{false};
    bool CrossAdapterStagingUsed{false};
    bool SoftwareFallbackUsed{false};
    bool AdapterLuidMatched{false};
    bool HardwareUrlPresent{false};
    bool D3d11AwareVerified{false};

    bool Initialized{false};
    bool DeviceRemovedOrReset{false};
    uint32_t Width{0U};
    uint32_t Height{0U};
    uint32_t TargetFps{60U};
    uint32_t ConfiguredBitrateBps{0U};
    uint64_t ObservedBitrateBps{0ULL};
    double EncoderOutputFps{0.0};
    uint64_t FramesSubmitted{0ULL};
    uint64_t FramesEncoded{0ULL};
    uint64_t KeyFramesEncoded{0ULL};
    uint64_t DroppedFrames{0ULL};
    uint64_t EncoderResets{0ULL};
    uint64_t EncodedQueueDrops{0ULL};
    uint64_t EncodedQueueDepth{0ULL};
    uint64_t EncodedQueuePeakDepth{0ULL};
    uint64_t TotalBitstreamBytes{0ULL};
    uint32_t LastEncodedFrameSizeBytes{0U};
    uint64_t DynamicBitrateChangesSucceeded{0ULL};
    uint64_t DynamicBitrateChangesFailed{0ULL};
    uint64_t ForceIdrRequests{0ULL};
    uint64_t CrossAdapterFramesRejected{0ULL};
    uint64_t CrossAdapterFramesStaged{0ULL};
    HRESULT LastHResult{S_OK};
    uint64_t SessionInitializeLatencyUs{0ULL};
    LatencySummaryStats EncodeLatencyUs{};
    LatencySummaryStats FormatPrepareLatencyUs{};
    LatencySummaryStats EncodePictureLatencyUs{};
    LatencySummaryStats BitstreamLockCopyLatencyUs{};
    std::string SelectedInputFormatName{"None"};
};

/// Returns true if an Annex-B elementary stream contains an H.264 IDR (NAL 5) or HEVC IDR/CRA (NAL 19/20/21).
inline bool
IsH264OrHevcKeyFrameAnnexB(
    VideoCodec codec,
    const uint8_t* data,
    size_t size
    ) noexcept
{
    if (data == nullptr || size < 4U)
    {
        return false;
    }

    size_t i = 0U;
    while (i + 3U < size)
    {
        size_t startCodeLen = 0U;
        if (data[i] == 0x00U && data[i + 1U] == 0x00U && data[i + 2U] == 0x01U)
        {
            startCodeLen = 3U;
        }
        else if (i + 4U < size &&
                 data[i] == 0x00U &&
                 data[i + 1U] == 0x00U &&
                 data[i + 2U] == 0x00U &&
                 data[i + 3U] == 0x01U)
        {
            startCodeLen = 4U;
        }

        if (startCodeLen == 0U)
        {
            ++i;
            continue;
        }

        const size_t nalOffset = i + startCodeLen;
        if (nalOffset >= size)
        {
            break;
        }

        const uint8_t nalHeader = data[nalOffset];
        if (codec == VideoCodec::H264)
        {
            const uint8_t nalType = nalHeader & 0x1FU;
            if (nalType == 5U)
            {
                return true;
            }
        }
        else if (codec == VideoCodec::Hevc)
        {
            const uint8_t nalType = static_cast<uint8_t>((nalHeader >> 1U) & 0x3FU);
            // HEVC IRAP: BLA_W_LP(16)..CRA_NUT(21); specifically IDR_W_RADL(19), IDR_N_LP(20), CRA_NUT(21)
            if (nalType >= 16U && nalType <= 21U)
            {
                return true;
            }
        }

        i = nalOffset + 1U;
    }

    return false;
}

} // namespace lumabridge::host
