// SPDX-License-Identifier: Apache-2.0
#include "MfHardwareVideoEncoder.h"

#include <codecapi.h>
#include <d3d11_4.h>
#include <mferror.h>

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

uint64_t
QpcDeltaUs(uint64_t startQpc, uint64_t endQpc, uint64_t freq) noexcept
{
    if (endQpc <= startQpc || freq == 0ULL)
    {
        return 0ULL;
    }
    return ((endQpc - startQpc) * 1000000ULL) / freq;
}

bool
IsDeviceRemovedHr(HRESULT hr) noexcept
{
    return hr == DXGI_ERROR_DEVICE_REMOVED ||
           hr == DXGI_ERROR_DEVICE_RESET ||
           hr == DXGI_ERROR_DEVICE_HUNG ||
           hr == DXGI_ERROR_DRIVER_INTERNAL_ERROR;
}

bool
IsSupportedSourceFormat(DXGI_FORMAT fmt) noexcept
{
    return fmt == DXGI_FORMAT_B8G8R8A8_UNORM ||
           fmt == DXGI_FORMAT_B8G8R8A8_UNORM_SRGB ||
           fmt == DXGI_FORMAT_R8G8B8A8_UNORM ||
           fmt == DXGI_FORMAT_R8G8B8A8_UNORM_SRGB ||
           fmt == DXGI_FORMAT_NV12;
}

std::string
GetActivateFriendlyName(IMFActivate* activate)
{
    if (activate == nullptr)
    {
        return {};
    }
    WCHAR* wideName = nullptr;
    UINT32 cch = 0U;
    if (FAILED(activate->GetAllocatedString(MFT_FRIENDLY_NAME_Attribute, &wideName, &cch)) || wideName == nullptr)
    {
        return {};
    }
    std::string result = NarrowAsciiFromWideLimited(wideName, 128U);
    CoTaskMemFree(wideName);
    return result;
}

bool
TryGetActivateAdapterLuid(IMFActivate* activate, LUID& outLuid) noexcept
{
    outLuid = LUID{0, 0};
    if (activate == nullptr)
    {
        return false;
    }
    UINT8 blob[sizeof(LUID)]{};
    UINT32 blobSize = 0U;
    if (FAILED(activate->GetBlob(MFT_ENUM_ADAPTER_LUID, blob, sizeof(blob), &blobSize)) ||
        blobSize != sizeof(LUID))
    {
        return false;
    }
    std::memcpy(&outLuid, blob, sizeof(LUID));
    return true;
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
IsKnownSoftwareEncoderName(const std::string& name) noexcept
{
    return ContainsCaseInsensitive(name, "microsoft h264 video encoder") ||
           ContainsCaseInsensitive(name, "microsoft h265") ||
           ContainsCaseInsensitive(name, "microsoft hevc") ||
           ContainsCaseInsensitive(name, "software");
}

bool
TryGetHardwareUrlPresent(IMFActivate* activate) noexcept
{
    if (activate == nullptr)
    {
        return false;
    }
    WCHAR* hwUrl = nullptr;
    UINT32 cch = 0U;
    if (SUCCEEDED(activate->GetAllocatedString(MFT_ENUM_HARDWARE_URL_Attribute, &hwUrl, &cch)) &&
        hwUrl != nullptr)
    {
        const bool nonEmpty = (cch > 0U && hwUrl[0] != L'\0');
        CoTaskMemFree(hwUrl);
        return nonEmpty;
    }
    return false;
}

bool
VendorMatchesFriendlyName(uint32_t vendorId, const std::string& name) noexcept
{
    if (IsKnownSoftwareEncoderName(name))
    {
        return false;
    }
    if (vendorId == 0x10DEU)
    {
        return ContainsCaseInsensitive(name, "nvidia");
    }
    if (vendorId == 0x1002U)
    {
        return ContainsCaseInsensitive(name, "amd") || ContainsCaseInsensitive(name, "radeon");
    }
    if (vendorId == 0x8086U)
    {
        return ContainsCaseInsensitive(name, "intel") || ContainsCaseInsensitive(name, "qsv");
    }
    return false;
}

HRESULT
FindMatchingHardwareEncoderActivate(
    VideoCodec codec,
    const AdapterIdentity& targetAdapter,
    bool requireSameLuid,
    Microsoft::WRL::ComPtr<IMFActivate>& outActivate,
    std::string& outFriendlyName,
    bool& outLuidMatched,
    bool& outHardwareUrlPresent,
    std::string& outReason
    ) noexcept
{
    outActivate.Reset();
    outFriendlyName.clear();
    outLuidMatched = false;
    outHardwareUrlPresent = false;
    outReason.clear();

    if (targetAdapter.IsSoftware)
    {
        outReason = "Software/WARP adapter cannot host hardware MFT.";
        return DXGI_ERROR_UNSUPPORTED;
    }

    MFT_REGISTER_TYPE_INFO outputType{};
    outputType.guidMajorType = MFMediaType_Video;
    outputType.guidSubtype = (codec == VideoCodec::Hevc) ? MFVideoFormat_HEVC : MFVideoFormat_H264;

    // Pass 1: Strict MFT_ENUM_FLAG_HARDWARE with exact MFT_ENUM_ADAPTER_LUID match (AMD/Intel/Qualcomm HW MFTs).
    // Pass 2: Vendor/DX12 MFT_ENUM_FLAG_ASYNCMFT (excluding known software MFTs) for drivers like NVIDIA
    // that register as ASYNCMFT without MFT_ENUM_FLAG_HARDWARE or MFT_ENUM_ADAPTER_LUID.
    const UINT32 passFlags[2] = {
        MFT_ENUM_FLAG_HARDWARE | MFT_ENUM_FLAG_SORTANDFILTER,
        MFT_ENUM_FLAG_ASYNCMFT | MFT_ENUM_FLAG_HARDWARE | MFT_ENUM_FLAG_SORTANDFILTER,
    };

    for (int pass = 0; pass < 2; ++pass)
    {
        IMFActivate** activates = nullptr;
        UINT32 count = 0U;
        const HRESULT hr = MFTEnumEx(
            MFT_CATEGORY_VIDEO_ENCODER,
            passFlags[pass],
            nullptr,
            &outputType,
            &activates,
            &count);
        if (FAILED(hr) || count == 0U || activates == nullptr)
        {
            if (activates != nullptr)
            {
                CoTaskMemFree(activates);
            }
            continue;
        }

        Microsoft::WRL::ComPtr<IMFActivate> vendorOrDx12Candidate;
        std::string vendorOrDx12Name;
        bool vendorOrDx12HwUrl = false;
        Microsoft::WRL::ComPtr<IMFActivate> fallbackCandidate;
        std::string fallbackName;
        bool fallbackHwUrl = false;

        for (UINT32 i = 0U; i < count; ++i)
        {
            if (activates[i] == nullptr)
            {
                continue;
            }
            const std::string name = GetActivateFriendlyName(activates[i]);
            if (IsKnownSoftwareEncoderName(name))
            {
                continue;
            }
            LUID mftLuid{0, 0};
            const bool hasLuid = TryGetActivateAdapterLuid(activates[i], mftLuid);
            const bool hasHwUrl = TryGetHardwareUrlPresent(activates[i]);
            if (hasLuid)
            {
                if (AreLuidsEqual(mftLuid, targetAdapter.AdapterLuid))
                {
                    outActivate = activates[i];
                    outFriendlyName = name;
                    outLuidMatched = true;
                    outHardwareUrlPresent = hasHwUrl;
                    break;
                }
                if (!requireSameLuid && fallbackCandidate == nullptr)
                {
                    fallbackCandidate = activates[i];
                    fallbackName = name;
                    fallbackHwUrl = hasHwUrl;
                }
                continue;
            }

            if (pass == 1 && VendorMatchesFriendlyName(targetAdapter.VendorId, name))
            {
                if (vendorOrDx12Candidate == nullptr)
                {
                    vendorOrDx12Candidate = activates[i];
                    vendorOrDx12Name = name;
                    vendorOrDx12HwUrl = hasHwUrl;
                }
            }
        }

        for (UINT32 i = 0U; i < count; ++i)
        {
            if (activates[i] != nullptr)
            {
                activates[i]->Release();
            }
        }
        CoTaskMemFree(activates);

        if (outActivate != nullptr)
        {
            return S_OK;
        }
        if (vendorOrDx12Candidate != nullptr)
        {
            outActivate = vendorOrDx12Candidate;
            outFriendlyName = vendorOrDx12Name;
            outLuidMatched = false;
            outHardwareUrlPresent = vendorOrDx12HwUrl;
            return S_OK;
        }
        if (!requireSameLuid && fallbackCandidate != nullptr)
        {
            outActivate = fallbackCandidate;
            outFriendlyName = fallbackName;
            outLuidMatched = false;
            outHardwareUrlPresent = fallbackHwUrl;
            return S_OK;
        }
    }

    outReason = "No hardware MFT matched the capture adapter LUID or vendor.";
    return DXGI_ERROR_UNSUPPORTED;
}

class ScopedMediaBufferLock final
{
public:
    explicit ScopedMediaBufferLock(IMFMediaBuffer* buffer) noexcept
        : m_buffer(buffer)
    {
    }

    ~ScopedMediaBufferLock()
    {
        Unlock();
    }

    HRESULT Lock(BYTE** data, DWORD* maxLen, DWORD* curLen) noexcept
    {
        if (m_buffer == nullptr)
        {
            return E_INVALIDARG;
        }
        const HRESULT hr = m_buffer->Lock(data, maxLen, curLen);
        if (SUCCEEDED(hr))
        {
            m_locked = true;
        }
        return hr;
    }

    void Unlock() noexcept
    {
        if (m_locked && m_buffer != nullptr)
        {
            (void)m_buffer->Unlock();
            m_locked = false;
        }
    }

    ScopedMediaBufferLock(const ScopedMediaBufferLock&) = delete;
    ScopedMediaBufferLock& operator=(const ScopedMediaBufferLock&) = delete;

private:
    IMFMediaBuffer* m_buffer;
    bool m_locked{false};
};

} // namespace

uint32_t
MfHardwareVideoEncoder::ClampBitrateBps(uint32_t requestedBitrateBps) noexcept
{
    constexpr uint32_t kMinBitrateBps = 1000000U;
    constexpr uint32_t kMaxBitrateBps = 100000000U;
    if (requestedBitrateBps < kMinBitrateBps)
    {
        return kMinBitrateBps;
    }
    if (requestedBitrateBps > kMaxBitrateBps)
    {
        return kMaxBitrateBps;
    }
    return requestedBitrateBps;
}

MfHardwareEncoderCapabilityProbe
ProbeMfHardwareEncoderCapabilities(ID3D11Device* device) noexcept
{
    MfHardwareEncoderCapabilityProbe probe{};
    if (device == nullptr)
    {
        probe.H264UnavailabilityReason = "D3D11 device is null.";
        probe.HevcUnavailabilityReason = "D3D11 device is null.";
        return probe;
    }

    AdapterIdentity adapter{};
    if (FAILED(QueryDeviceAdapterIdentity(device, adapter)))
    {
        probe.H264UnavailabilityReason = "Failed querying D3D11 adapter identity.";
        probe.HevcUnavailabilityReason = "Failed querying D3D11 adapter identity.";
        return probe;
    }
    if (adapter.IsSoftware)
    {
        probe.H264UnavailabilityReason = "Software/WARP adapter cannot host hardware MFT.";
        probe.HevcUnavailabilityReason = "Software/WARP adapter cannot host hardware MFT.";
        return probe;
    }

    const bool mfOk = SUCCEEDED(MFStartup(MF_VERSION, MFSTARTUP_LITE));
    if (!mfOk)
    {
        probe.H264UnavailabilityReason = "MFStartup failed.";
        probe.HevcUnavailabilityReason = "MFStartup failed.";
        return probe;
    }

    Microsoft::WRL::ComPtr<IMFActivate> act;
    bool luidMatched = false;
    bool hwUrlPresent = false;
    if (SUCCEEDED(FindMatchingHardwareEncoderActivate(
            VideoCodec::H264,
            adapter,
            true,
            act,
            probe.H264FriendlyName,
            luidMatched,
            hwUrlPresent,
            probe.H264UnavailabilityReason)))
    {
        probe.H264Available = true;
    }
    act.Reset();

    if (SUCCEEDED(FindMatchingHardwareEncoderActivate(
            VideoCodec::Hevc,
            adapter,
            true,
            act,
            probe.HevcFriendlyName,
            luidMatched,
            hwUrlPresent,
            probe.HevcUnavailabilityReason)))
    {
        probe.HevcAvailable = true;
    }

    (void)MFShutdown();
    return probe;
}

MfHardwareVideoEncoder::~MfHardwareVideoEncoder() noexcept
{
    Shutdown();
}

void
MfHardwareVideoEncoder::SetTestHooks(IMfEncoderTestHooks* hooks) noexcept
{
    std::lock_guard<std::mutex> lock(m_mutex);
    m_hooks = hooks;
}

HRESULT
MfHardwareVideoEncoder::Initialize(
    ID3D11Device* device,
    ID3D11DeviceContext* context,
    const VideoEncoderConfig& config) noexcept
{
    std::lock_guard<std::mutex> lock(m_mutex);
    ReleaseResourcesLocked();

    const uint64_t initStartQpc = QueryQpcNow();
    m_qpcFrequency = QueryQpcFreqSafe();

    if (device == nullptr || context == nullptr || config.Width == 0U || config.Height == 0U ||
        config.TargetFps == 0U || (config.Width % 2U) != 0U || (config.Height % 2U) != 0U)
    {
        m_metrics.LastHResult = E_INVALIDARG;
        return E_INVALIDARG;
    }

    HRESULT hr = QueryDeviceAdapterIdentity(device, m_adapterIdentity);
    if (FAILED(hr))
    {
        m_metrics.LastHResult = hr;
        return hr;
    }
    if (m_adapterIdentity.IsSoftware && config.FallbackPolicy != EncoderFallbackPolicy::AllowSoftwareDiagnostic)
    {
        m_metrics.LastHResult = DXGI_ERROR_UNSUPPORTED;
        return DXGI_ERROR_UNSUPPORTED;
    }

    // Enable D3D11 multithread protection before sharing the device with IMFDXGIDeviceManager.
    Microsoft::WRL::ComPtr<ID3D11Multithread> multithread;
    if (SUCCEEDED(device->QueryInterface(IID_PPV_ARGS(&multithread))) && multithread != nullptr)
    {
        (void)multithread->SetMultithreadProtected(TRUE);
    }

    hr = MFStartup(MF_VERSION, MFSTARTUP_LITE);
    if (FAILED(hr))
    {
        m_metrics.LastHResult = hr;
        return hr;
    }
    m_mfStarted = true;

    m_config = config;
    m_config.BitrateBps = ClampBitrateBps(config.BitrateBps);
    m_config.MaxBitrateBps = (std::max)(m_config.BitrateBps, ClampBitrateBps(config.MaxBitrateBps));
    m_d3dDevice = device;
    m_d3dContext = context;
    m_encodedQueue.SetCapacity(config.MaxEncodedQueueDepth);
    m_encodedQueue.Clear();
    m_pendingInputs.clear();
    m_sequenceHeaderAnnexB.clear();
    m_forceIdrNextFrame.store(true, std::memory_order_release);
    m_firstEncodedQpc = 0ULL;
    m_lastEncodedQpc = 0ULL;

    m_metrics = VideoEncoderMetricsSnapshot{};
    m_metrics.ActiveBackend = EncoderBackendKind::MediaFoundationHardware;
    m_metrics.Codec = m_config.Codec;
    m_metrics.Adapter = m_adapterIdentity;
    m_metrics.FallbackPolicy = m_config.FallbackPolicy;
    m_metrics.Width = m_config.Width;
    m_metrics.Height = m_config.Height;
    m_metrics.TargetFps = m_config.TargetFps;
    m_metrics.ConfiguredBitrateBps = m_config.BitrateBps;
    m_metrics.ObservedBitrateBps = m_config.BitrateBps;
    m_metrics.SelectedInputFormatName = "NV12";

    Microsoft::WRL::ComPtr<IMFActivate> activate;
    std::string friendlyName;
    bool luidMatched = false;
    bool hwUrlPresent = false;
    std::string reason;
    const bool requireSameLuid = true;
    hr = FindMatchingHardwareEncoderActivate(
        m_config.Codec,
        m_adapterIdentity,
        requireSameLuid,
        activate,
        friendlyName,
        luidMatched,
        hwUrlPresent,
        reason);
    if (FAILED(hr) || activate == nullptr)
    {
        ReleaseResourcesLocked();
        m_metrics.LastHResult = FAILED(hr) ? hr : DXGI_ERROR_UNSUPPORTED;
        return m_metrics.LastHResult;
    }
    m_metrics.AdapterLuidMatched = luidMatched;
    m_metrics.HardwareUrlPresent = hwUrlPresent;

    hr = activate->ActivateObject(IID_PPV_ARGS(&m_mft));
    if (FAILED(hr) || m_mft == nullptr)
    {
        ReleaseResourcesLocked();
        m_metrics.LastHResult = FAILED(hr) ? hr : E_FAIL;
        return m_metrics.LastHResult;
    }

    // Unlock async hardware MFTs and verify D3D11 hardware capability before configuring streams.
    Microsoft::WRL::ComPtr<IMFAttributes> mftAttrs;
    if (SUCCEEDED(m_mft->GetAttributes(&mftAttrs)) && mftAttrs != nullptr)
    {
        UINT32 d3d11Aware = 0U;
        if (SUCCEEDED(mftAttrs->GetUINT32(MF_SA_D3D11_AWARE, &d3d11Aware)) && d3d11Aware != 0U)
        {
            m_metrics.D3d11AwareVerified = true;
        }
        UINT32 isAsync = 0U;
        if (SUCCEEDED(mftAttrs->GetUINT32(MF_TRANSFORM_ASYNC, &isAsync)) && isAsync != 0U)
        {
            hr = mftAttrs->SetUINT32(MF_TRANSFORM_ASYNC_UNLOCK, TRUE);
            if (FAILED(hr))
            {
                ReleaseResourcesLocked();
                m_metrics.LastHResult = hr;
                return hr;
            }
            m_isAsyncMft = true;
            (void)m_mft.As(&m_eventGen);
        }
    }
    if (m_config.FallbackPolicy != EncoderFallbackPolicy::AllowSoftwareDiagnostic &&
        !m_metrics.HardwareUrlPresent && !m_metrics.D3d11AwareVerified)
    {
        ReleaseResourcesLocked();
        m_metrics.LastHResult = DXGI_ERROR_UNSUPPORTED;
        return DXGI_ERROR_UNSUPPORTED;
    }

    hr = MFCreateDXGIDeviceManager(&m_dxgiResetToken, &m_dxgiManager);
    if (FAILED(hr) || m_dxgiManager == nullptr)
    {
        ReleaseResourcesLocked();
        m_metrics.LastHResult = FAILED(hr) ? hr : E_FAIL;
        return m_metrics.LastHResult;
    }

    hr = m_dxgiManager->ResetDevice(m_d3dDevice.Get(), m_dxgiResetToken);
    if (FAILED(hr))
    {
        ReleaseResourcesLocked();
        m_metrics.LastHResult = hr;
        return hr;
    }

    hr = m_mft->ProcessMessage(
        MFT_MESSAGE_SET_D3D_MANAGER,
        reinterpret_cast<ULONG_PTR>(m_dxgiManager.Get()));
    if (FAILED(hr))
    {
        ReleaseResourcesLocked();
        m_metrics.LastHResult = hr;
        return hr;
    }

    hr = ConfigureMftMediaTypesAndCodecApi();
    if (FAILED(hr))
    {
        ReleaseResourcesLocked();
        m_metrics.LastHResult = hr;
        return hr;
    }

    hr = EnsureVideoProcessorAndNv12Pool(m_config.Width, m_config.Height, DXGI_FORMAT_B8G8R8A8_UNORM);
    if (FAILED(hr))
    {
        ReleaseResourcesLocked();
        m_metrics.LastHResult = hr;
        return hr;
    }

    hr = m_mft->ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0);
    if (FAILED(hr))
    {
        ReleaseResourcesLocked();
        m_metrics.LastHResult = hr;
        return hr;
    }
    hr = m_mft->ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0);
    if (FAILED(hr))
    {
        ReleaseResourcesLocked();
        m_metrics.LastHResult = hr;
        return hr;
    }

    m_initialized = true;
    m_metrics.Initialized = true;
    m_metrics.HardwareEncoded = true;
    m_metrics.GpuOnlyTransfer = true;
    m_metrics.ZeroCopyInput = false;
    m_metrics.CrossAdapterStagingUsed = false;
    m_metrics.SoftwareFallbackUsed = false;
    m_metrics.LastHResult = S_OK;
    m_metrics.SessionInitializeLatencyUs = QpcDeltaUs(initStartQpc, QueryQpcNow(), m_qpcFrequency);
    return S_OK;
}

HRESULT
MfHardwareVideoEncoder::ConfigureMftMediaTypesAndCodecApi() noexcept
{
    DWORD inputCount = 0U;
    DWORD outputCount = 0U;
    HRESULT hr = m_mft->GetStreamCount(&inputCount, &outputCount);
    if (FAILED(hr) || inputCount == 0U || outputCount == 0U)
    {
        return FAILED(hr) ? hr : E_FAIL;
    }

    std::vector<DWORD> inIds(inputCount, 0U);
    std::vector<DWORD> outIds(outputCount, 0U);
    hr = m_mft->GetStreamIDs(inputCount, inIds.data(), outputCount, outIds.data());
    if (SUCCEEDED(hr))
    {
        m_inputStreamId = inIds[0];
        m_outputStreamId = outIds[0];
    }
    else if (hr == E_NOTIMPL)
    {
        m_inputStreamId = 0U;
        m_outputStreamId = 0U;
    }
    else
    {
        return hr;
    }

    // Configure ICodecAPI properties (best-effort for optional knobs, bitrate applied cleanly).
    if (SUCCEEDED(m_mft.As(&m_codecApi)) && m_codecApi != nullptr)
    {
        if (m_config.LowLatencyTuning)
        {
            VARIANT vLowLat{};
            vLowLat.vt = VT_BOOL;
            vLowLat.boolVal = VARIANT_TRUE;
            (void)m_codecApi->SetValue(&CODECAPI_AVLowLatencyMode, &vLowLat);
        }

        VARIANT vRateMode{};
        vRateMode.vt = VT_UI4;
        vRateMode.ulVal = eAVEncCommonRateControlMode_CBR;
        if (FAILED(m_codecApi->SetValue(&CODECAPI_AVEncCommonRateControlMode, &vRateMode)))
        {
            vRateMode.ulVal = eAVEncCommonRateControlMode_UnconstrainedVBR;
            (void)m_codecApi->SetValue(&CODECAPI_AVEncCommonRateControlMode, &vRateMode);
        }

        VARIANT vBitrate{};
        vBitrate.vt = VT_UI4;
        vBitrate.ulVal = m_config.BitrateBps;
        (void)m_codecApi->SetValue(&CODECAPI_AVEncCommonMeanBitRate, &vBitrate);

        VARIANT vMaxBitrate{};
        vMaxBitrate.vt = VT_UI4;
        vMaxBitrate.ulVal = m_config.MaxBitrateBps;
        (void)m_codecApi->SetValue(&CODECAPI_AVEncCommonMaxBitRate, &vMaxBitrate);

        VARIANT vBFrames{};
        vBFrames.vt = VT_UI4;
        vBFrames.ulVal = 0U;
        (void)m_codecApi->SetValue(&CODECAPI_AVEncMPVDefaultBPictureCount, &vBFrames);

        VARIANT vGop{};
        vGop.vt = VT_UI4;
        vGop.ulVal = m_config.GopLength;
        (void)m_codecApi->SetValue(&CODECAPI_AVEncMPVGOPSize, &vGop);
    }

    // Set output media type first (standard MF encoder negotiation order).
    const UINT32 profilesH264[] = {
        eAVEncH264VProfile_High,
        eAVEncH264VProfile_Main,
        eAVEncH264VProfile_Base,
    };
    const UINT32 profilesHevc[] = {
        eAVEncH265VProfile_Main_420_8,
    };

    const UINT32* profiles = (m_config.Codec == VideoCodec::Hevc) ? profilesHevc : profilesH264;
    const size_t profileCount = (m_config.Codec == VideoCodec::Hevc) ? 1U : 3U;

    hr = E_FAIL;
    for (size_t pIdx = 0U; pIdx < profileCount; ++pIdx)
    {
        Microsoft::WRL::ComPtr<IMFMediaType> outType;
        hr = MFCreateMediaType(&outType);
        if (FAILED(hr) || outType == nullptr)
        {
            return FAILED(hr) ? hr : E_OUTOFMEMORY;
        }
        (void)outType->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
        (void)outType->SetGUID(
            MF_MT_SUBTYPE,
            (m_config.Codec == VideoCodec::Hevc) ? MFVideoFormat_HEVC : MFVideoFormat_H264);
        (void)outType->SetUINT32(MF_MT_AVG_BITRATE, m_config.BitrateBps);
        (void)outType->SetUINT32(MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive);
        (void)MFSetAttributeSize(outType.Get(), MF_MT_FRAME_SIZE, m_config.Width, m_config.Height);
        (void)MFSetAttributeRatio(outType.Get(), MF_MT_FRAME_RATE, m_config.TargetFps, 1U);
        (void)MFSetAttributeRatio(outType.Get(), MF_MT_PIXEL_ASPECT_RATIO, 1U, 1U);
        (void)outType->SetUINT32(MF_MT_MPEG2_PROFILE, profiles[pIdx]);

        hr = m_mft->SetOutputType(m_outputStreamId, outType.Get(), 0);
        if (SUCCEEDED(hr))
        {
            break;
        }
    }
    if (FAILED(hr))
    {
        return hr;
    }

    // Set input media type (prefer NV12).
    bool inputSet = false;
    for (DWORD idx = 0U;; ++idx)
    {
        Microsoft::WRL::ComPtr<IMFMediaType> availIn;
        const HRESULT enumHr = m_mft->GetInputAvailableType(m_inputStreamId, idx, &availIn);
        if (enumHr == MF_E_NO_MORE_TYPES)
        {
            break;
        }
        if (FAILED(enumHr) || availIn == nullptr)
        {
            continue;
        }
        GUID subtype = GUID_NULL;
        if (FAILED(availIn->GetGUID(MF_MT_SUBTYPE, &subtype)) || subtype != MFVideoFormat_NV12)
        {
            continue;
        }
        (void)availIn->SetUINT32(MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive);
        (void)MFSetAttributeSize(availIn.Get(), MF_MT_FRAME_SIZE, m_config.Width, m_config.Height);
        (void)MFSetAttributeRatio(availIn.Get(), MF_MT_FRAME_RATE, m_config.TargetFps, 1U);
        (void)MFSetAttributeRatio(availIn.Get(), MF_MT_PIXEL_ASPECT_RATIO, 1U, 1U);
        if (SUCCEEDED(m_mft->SetInputType(m_inputStreamId, availIn.Get(), 0)))
        {
            inputSet = true;
            break;
        }
    }
    if (!inputSet)
    {
        Microsoft::WRL::ComPtr<IMFMediaType> inType;
        hr = MFCreateMediaType(&inType);
        if (FAILED(hr) || inType == nullptr)
        {
            return FAILED(hr) ? hr : E_OUTOFMEMORY;
        }
        (void)inType->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
        (void)inType->SetGUID(MF_MT_SUBTYPE, MFVideoFormat_NV12);
        (void)inType->SetUINT32(MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive);
        (void)MFSetAttributeSize(inType.Get(), MF_MT_FRAME_SIZE, m_config.Width, m_config.Height);
        (void)MFSetAttributeRatio(inType.Get(), MF_MT_FRAME_RATE, m_config.TargetFps, 1U);
        (void)MFSetAttributeRatio(inType.Get(), MF_MT_PIXEL_ASPECT_RATIO, 1U, 1U);
        hr = m_mft->SetInputType(m_inputStreamId, inType.Get(), 0);
        if (FAILED(hr))
        {
            return hr;
        }
    }

    // Query output stream buffer requirements and optional sequence header.
    MFT_OUTPUT_STREAM_INFO outInfo{};
    hr = m_mft->GetOutputStreamInfo(m_outputStreamId, &outInfo);
    if (FAILED(hr))
    {
        return hr;
    }
    m_outputBufferAllocatedByMft =
        ((outInfo.dwFlags & MFT_OUTPUT_STREAM_PROVIDES_SAMPLES) != 0U) ||
        ((outInfo.dwFlags & MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES) != 0U);
    m_outputBufferSize = (outInfo.cbSize > 0U) ? outInfo.cbSize : (2U * 1024U * 1024U);

    Microsoft::WRL::ComPtr<IMFMediaType> curOut;
    if (SUCCEEDED(m_mft->GetOutputCurrentType(m_outputStreamId, &curOut)) && curOut != nullptr)
    {
        UINT32 seqLen = 0U;
        if (SUCCEEDED(curOut->GetBlobSize(MF_MT_MPEG_SEQUENCE_HEADER, &seqLen)) && seqLen > 0U && seqLen <= 4096U)
        {
            m_sequenceHeaderAnnexB.resize(seqLen);
            if (FAILED(curOut->GetBlob(MF_MT_MPEG_SEQUENCE_HEADER, m_sequenceHeaderAnnexB.data(), seqLen, &seqLen)))
            {
                m_sequenceHeaderAnnexB.clear();
            }
        }
    }

    return S_OK;
}

HRESULT
MfHardwareVideoEncoder::EnsureVideoProcessorAndNv12Pool(
    uint32_t width,
    uint32_t height,
    DXGI_FORMAT srcFormat) noexcept
{
    if (m_d3dDevice == nullptr || m_d3dContext == nullptr)
    {
        return E_NOT_VALID_STATE;
    }

    if (m_nv12Pool[0] == nullptr || m_vpWidth != width || m_vpHeight != height)
    {
        for (auto& tex : m_nv12Pool)
        {
            tex.Reset();
        }

        D3D11_TEXTURE2D_DESC nv12Desc{};
        nv12Desc.Width = width;
        nv12Desc.Height = height;
        nv12Desc.MipLevels = 1U;
        nv12Desc.ArraySize = 1U;
        nv12Desc.Format = DXGI_FORMAT_NV12;
        nv12Desc.SampleDesc.Count = 1U;
        nv12Desc.Usage = D3D11_USAGE_DEFAULT;
        nv12Desc.BindFlags = D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE;

        for (size_t i = 0U; i < kNv12PoolSize; ++i)
        {
            const HRESULT hr = m_d3dDevice->CreateTexture2D(&nv12Desc, nullptr, &m_nv12Pool[i]);
            if (FAILED(hr) || m_nv12Pool[i] == nullptr)
            {
                return FAILED(hr) ? hr : E_FAIL;
            }
        }
        m_nv12PoolCursor = 0U;
    }

    if (srcFormat == DXGI_FORMAT_NV12)
    {
        m_vpWidth = width;
        m_vpHeight = height;
        return S_OK;
    }

    if (m_videoProcessor != nullptr && m_vpWidth == width && m_vpHeight == height)
    {
        return S_OK;
    }

    m_videoProcessor.Reset();
    m_videoProcEnum.Reset();
    m_videoContext.Reset();
    m_videoDevice.Reset();

    HRESULT hr = m_d3dDevice.As(&m_videoDevice);
    if (FAILED(hr) || m_videoDevice == nullptr)
    {
        return FAILED(hr) ? hr : E_NOINTERFACE;
    }
    hr = m_d3dContext.As(&m_videoContext);
    if (FAILED(hr) || m_videoContext == nullptr)
    {
        return FAILED(hr) ? hr : E_NOINTERFACE;
    }

    D3D11_VIDEO_PROCESSOR_CONTENT_DESC contentDesc{};
    contentDesc.InputFrameFormat = D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE;
    contentDesc.InputWidth = width;
    contentDesc.InputHeight = height;
    contentDesc.OutputWidth = width;
    contentDesc.OutputHeight = height;
    contentDesc.Usage = D3D11_VIDEO_USAGE_PLAYBACK_NORMAL;

    hr = m_videoDevice->CreateVideoProcessorEnumerator(&contentDesc, &m_videoProcEnum);
    if (FAILED(hr) || m_videoProcEnum == nullptr)
    {
        return FAILED(hr) ? hr : E_FAIL;
    }
    hr = m_videoDevice->CreateVideoProcessor(m_videoProcEnum.Get(), 0U, &m_videoProcessor);
    if (FAILED(hr) || m_videoProcessor == nullptr)
    {
        return FAILED(hr) ? hr : E_FAIL;
    }

    m_vpWidth = width;
    m_vpHeight = height;
    return S_OK;
}

HRESULT
MfHardwareVideoEncoder::PrepareNv12TextureForInput(
    ID3D11Texture2D* sourceGpuTexture,
    uint32_t& outPoolIndex,
    bool& outUsedCrossAdapterStaging) noexcept
{
    outPoolIndex = 0U;
    outUsedCrossAdapterStaging = false;

    D3D11_TEXTURE2D_DESC srcDesc{};
    sourceGpuTexture->GetDesc(&srcDesc);
    if (!IsSupportedSourceFormat(srcDesc.Format))
    {
        return DXGI_ERROR_UNSUPPORTED;
    }
    if (srcDesc.Width != m_config.Width || srcDesc.Height != m_config.Height)
    {
        return E_INVALIDARG;
    }

    Microsoft::WRL::ComPtr<ID3D11Device> srcDevice;
    sourceGpuTexture->GetDevice(&srcDevice);
    ID3D11Texture2D* sameAdapterTexture = sourceGpuTexture;
    DXGI_FORMAT sameAdapterFormat = srcDesc.Format;

    if (srcDevice != nullptr && srcDevice.Get() != m_d3dDevice.Get())
    {
        AdapterIdentity srcAdapter{};
        const HRESULT idHr = QueryDeviceAdapterIdentity(srcDevice.Get(), srcAdapter);
        if (FAILED(idHr) || !AreLuidsEqual(srcAdapter.AdapterLuid, m_adapterIdentity.AdapterLuid))
        {
            if (m_config.FallbackPolicy != EncoderFallbackPolicy::AllowCrossAdapterStaging)
            {
                ++m_metrics.CrossAdapterFramesRejected;
                return DXGI_ERROR_UNSUPPORTED;
            }

            // Explicit opt-in cross-adapter CPU staging copy.
            Microsoft::WRL::ComPtr<ID3D11DeviceContext> srcContext;
            srcDevice->GetImmediateContext(&srcContext);
            if (srcContext == nullptr)
            {
                return E_FAIL;
            }

            if (m_crossAdapterStagingSrc == nullptr ||
                m_crossAdapterUploadDst == nullptr ||
                m_stagingWidth != srcDesc.Width ||
                m_stagingHeight != srcDesc.Height ||
                m_stagingFormat != srcDesc.Format)
            {
                m_crossAdapterStagingSrc.Reset();
                m_crossAdapterUploadDst.Reset();

                D3D11_TEXTURE2D_DESC stDesc = srcDesc;
                stDesc.MipLevels = 1U;
                stDesc.ArraySize = 1U;
                stDesc.Usage = D3D11_USAGE_STAGING;
                stDesc.BindFlags = 0U;
                stDesc.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
                stDesc.MiscFlags = 0U;
                HRESULT hr = srcDevice->CreateTexture2D(&stDesc, nullptr, &m_crossAdapterStagingSrc);
                if (FAILED(hr) || m_crossAdapterStagingSrc == nullptr)
                {
                    return FAILED(hr) ? hr : E_FAIL;
                }

                D3D11_TEXTURE2D_DESC upDesc = srcDesc;
                upDesc.MipLevels = 1U;
                upDesc.ArraySize = 1U;
                upDesc.Usage = D3D11_USAGE_DEFAULT;
                upDesc.BindFlags = D3D11_BIND_SHADER_RESOURCE;
                upDesc.CPUAccessFlags = 0U;
                upDesc.MiscFlags = 0U;
                hr = m_d3dDevice->CreateTexture2D(&upDesc, nullptr, &m_crossAdapterUploadDst);
                if (FAILED(hr) || m_crossAdapterUploadDst == nullptr)
                {
                    return FAILED(hr) ? hr : E_FAIL;
                }

                m_stagingWidth = srcDesc.Width;
                m_stagingHeight = srcDesc.Height;
                m_stagingFormat = srcDesc.Format;
            }

            srcContext->CopySubresourceRegion(m_crossAdapterStagingSrc.Get(), 0U, 0U, 0U, 0U, sourceGpuTexture, 0U, nullptr);
            D3D11_MAPPED_SUBRESOURCE mapped{};
            const HRESULT mapHr = srcContext->Map(m_crossAdapterStagingSrc.Get(), 0U, D3D11_MAP_READ, 0U, &mapped);
            if (FAILED(mapHr))
            {
                return mapHr;
            }
            m_d3dContext->UpdateSubresource(m_crossAdapterUploadDst.Get(), 0U, nullptr, mapped.pData, mapped.RowPitch, 0U);
            srcContext->Unmap(m_crossAdapterStagingSrc.Get(), 0U);

            sameAdapterTexture = m_crossAdapterUploadDst.Get();
            sameAdapterFormat = srcDesc.Format;
            outUsedCrossAdapterStaging = true;
            ++m_metrics.CrossAdapterFramesStaged;
            m_metrics.CrossAdapterStagingUsed = true;
            m_metrics.GpuOnlyTransfer = false;
        }
    }

    const HRESULT vpHr = EnsureVideoProcessorAndNv12Pool(srcDesc.Width, srcDesc.Height, sameAdapterFormat);
    if (FAILED(vpHr))
    {
        return vpHr;
    }

    const size_t poolIdx = m_nv12PoolCursor % kNv12PoolSize;
    m_nv12PoolCursor = (m_nv12PoolCursor + 1U) % kNv12PoolSize;
    ID3D11Texture2D* dstNv12 = m_nv12Pool[poolIdx].Get();

    if (sameAdapterFormat == DXGI_FORMAT_NV12)
    {
        m_d3dContext->CopySubresourceRegion(dstNv12, 0U, 0U, 0U, 0U, sameAdapterTexture, 0U, nullptr);
        outPoolIndex = static_cast<uint32_t>(poolIdx);
        return S_OK;
    }

    D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC inViewDesc{};
    inViewDesc.FourCC = 0U;
    inViewDesc.ViewDimension = D3D11_VPIV_DIMENSION_TEXTURE2D;
    inViewDesc.Texture2D.MipSlice = 0U;
    inViewDesc.Texture2D.ArraySlice = 0U;

    Microsoft::WRL::ComPtr<ID3D11VideoProcessorInputView> inView;
    HRESULT hr = m_videoDevice->CreateVideoProcessorInputView(
        sameAdapterTexture,
        m_videoProcEnum.Get(),
        &inViewDesc,
        &inView);
    if (FAILED(hr) || inView == nullptr)
    {
        return FAILED(hr) ? hr : E_FAIL;
    }

    D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC outViewDesc{};
    outViewDesc.ViewDimension = D3D11_VPOV_DIMENSION_TEXTURE2D;
    outViewDesc.Texture2D.MipSlice = 0U;

    Microsoft::WRL::ComPtr<ID3D11VideoProcessorOutputView> outView;
    hr = m_videoDevice->CreateVideoProcessorOutputView(
        dstNv12,
        m_videoProcEnum.Get(),
        &outViewDesc,
        &outView);
    if (FAILED(hr) || outView == nullptr)
    {
        return FAILED(hr) ? hr : E_FAIL;
    }

    D3D11_VIDEO_PROCESSOR_STREAM stream{};
    stream.Enable = TRUE;
    stream.pInputSurface = inView.Get();

    RECT rect{0, 0, static_cast<LONG>(srcDesc.Width), static_cast<LONG>(srcDesc.Height)};
    m_videoContext->VideoProcessorSetStreamSourceRect(m_videoProcessor.Get(), 0U, TRUE, &rect);
    m_videoContext->VideoProcessorSetStreamDestRect(m_videoProcessor.Get(), 0U, TRUE, &rect);
    m_videoContext->VideoProcessorSetOutputTargetRect(m_videoProcessor.Get(), TRUE, &rect);

    D3D11_VIDEO_PROCESSOR_COLOR_SPACE colorSpace{};
    colorSpace.Usage = 0U;
    colorSpace.RGB_Range = 0U;
    colorSpace.YCbCr_Matrix = 1U;
    colorSpace.YCbCr_xvYCC = 0U;
    colorSpace.Nominal_Range = D3D11_VIDEO_PROCESSOR_NOMINAL_RANGE_16_235;
    m_videoContext->VideoProcessorSetOutputColorSpace(m_videoProcessor.Get(), &colorSpace);

    hr = m_videoContext->VideoProcessorBlt(
        m_videoProcessor.Get(),
        outView.Get(),
        0U,
        1U,
        &stream);
    if (FAILED(hr))
    {
        return hr;
    }

    outPoolIndex = static_cast<uint32_t>(poolIdx);
    return S_OK;
}

HRESULT
MfHardwareVideoEncoder::PullOutputSampleAndEnqueue(const PendingInputMetadata& meta) noexcept
{
    MFT_OUTPUT_DATA_BUFFER outData{};
    outData.dwStreamID = m_outputStreamId;

    Microsoft::WRL::ComPtr<IMFSample> allocatedSample;
    if (!m_outputBufferAllocatedByMft)
    {
        HRESULT hr = MFCreateSample(&allocatedSample);
        if (FAILED(hr) || allocatedSample == nullptr)
        {
            return FAILED(hr) ? hr : E_OUTOFMEMORY;
        }
        Microsoft::WRL::ComPtr<IMFMediaBuffer> buf;
        hr = MFCreateMemoryBuffer(m_outputBufferSize, &buf);
        if (FAILED(hr) || buf == nullptr)
        {
            return FAILED(hr) ? hr : E_OUTOFMEMORY;
        }
        hr = allocatedSample->AddBuffer(buf.Get());
        if (FAILED(hr))
        {
            return hr;
        }
        outData.pSample = allocatedSample.Get();
    }

    DWORD status = 0U;
    const uint64_t lockStartQpc = QueryQpcNow();
    const HRESULT procHr = m_mft->ProcessOutput(0U, 1U, &outData, &status);

    Microsoft::WRL::ComPtr<IMFSample> outSample;
    if (m_outputBufferAllocatedByMft && outData.pSample != nullptr)
    {
        outSample.Attach(outData.pSample);
    }
    else if (outData.pSample != nullptr && outData.pSample != allocatedSample.Get())
    {
        outSample.Attach(outData.pSample);
    }
    else
    {
        outSample = allocatedSample;
    }
    if (outData.pEvents != nullptr)
    {
        outData.pEvents->Release();
        outData.pEvents = nullptr;
    }

    if (procHr == MF_E_TRANSFORM_NEED_MORE_INPUT)
    {
        return MF_E_TRANSFORM_NEED_MORE_INPUT;
    }
    if (procHr == MF_E_TRANSFORM_STREAM_CHANGE)
    {
        // Re-negotiate output type via GetOutputAvailableType, refresh stream info/sequence header, and retry once.
        Microsoft::WRL::ComPtr<IMFMediaType> newOutType;
        if (SUCCEEDED(m_mft->GetOutputAvailableType(m_outputStreamId, 0U, &newOutType)) && newOutType != nullptr)
        {
            if (SUCCEEDED(m_mft->SetOutputType(m_outputStreamId, newOutType.Get(), 0U)))
            {
                MFT_OUTPUT_STREAM_INFO refreshedInfo{};
                if (SUCCEEDED(m_mft->GetOutputStreamInfo(m_outputStreamId, &refreshedInfo)))
                {
                    m_outputBufferAllocatedByMft =
                        ((refreshedInfo.dwFlags & MFT_OUTPUT_STREAM_PROVIDES_SAMPLES) != 0U) ||
                        ((refreshedInfo.dwFlags & MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES) != 0U);
                    m_outputBufferSize = (refreshedInfo.cbSize > 0U) ? refreshedInfo.cbSize : m_outputBufferSize;
                }
                UINT32 seqLen = 0U;
                if (SUCCEEDED(newOutType->GetBlobSize(MF_MT_MPEG_SEQUENCE_HEADER, &seqLen)) && seqLen > 0U && seqLen <= 4096U)
                {
                    m_sequenceHeaderAnnexB.resize(seqLen);
                    if (FAILED(newOutType->GetBlob(MF_MT_MPEG_SEQUENCE_HEADER, m_sequenceHeaderAnnexB.data(), seqLen, &seqLen)))
                    {
                        m_sequenceHeaderAnnexB.clear();
                    }
                }
            }
        }
        return S_FALSE;
    }
    if (FAILED(procHr) || outSample == nullptr)
    {
        return FAILED(procHr) ? procHr : E_FAIL;
    }

    Microsoft::WRL::ComPtr<IMFMediaBuffer> contiguous;
    HRESULT hr = outSample->ConvertToContiguousBuffer(&contiguous);
    if (FAILED(hr) || contiguous == nullptr)
    {
        return FAILED(hr) ? hr : E_FAIL;
    }

    BYTE* rawBytes = nullptr;
    DWORD maxLen = 0U;
    DWORD curLen = 0U;
    ScopedMediaBufferLock bufLock(contiguous.Get());
    hr = bufLock.Lock(&rawBytes, &maxLen, &curLen);
    if (FAILED(hr) || rawBytes == nullptr || curLen == 0U)
    {
        return FAILED(hr) ? hr : E_FAIL;
    }

    UINT32 cleanPoint = 0U;
    const bool attrClean = SUCCEEDED(outSample->GetUINT32(MFSampleExtension_CleanPoint, &cleanPoint)) && (cleanPoint != 0U);
    const bool annexBKey = IsH264OrHevcKeyFrameAnnexB(m_config.Codec, rawBytes, curLen);
    const bool isKeyFrame = attrClean || annexBKey;

    EncodedFramePacket pkt{};
    pkt.FrameSequence = meta.FrameSequence;
    pkt.PresentationFrameNumber = meta.PresentationFrameNumber;
    pkt.Width = m_config.Width;
    pkt.Height = m_config.Height;
    pkt.IsKeyFrame = isKeyFrame;
    pkt.PresentDisplayQpcTime = meta.PresentDisplayQpcTime;
    pkt.ExtractCompleteQpcTime = meta.ExtractCompleteQpcTime;
    pkt.HostReceiveQpcTime = 0ULL;
    pkt.QpcFrequency = meta.QpcFrequency;
    pkt.FormatPrepareUs = meta.FormatPrepareUs;
    pkt.PictureType = isKeyFrame ? 1U : 0U;

    if (isKeyFrame && !m_sequenceHeaderAnnexB.empty())
    {
        // Prepend cached SPS/PPS if the MFT did not emit inline parameter sets before IDR.
        bool hasParamSet = false;
        if (curLen >= 5U)
        {
            const uint8_t firstNal = rawBytes[0] == 0x00U && rawBytes[1] == 0x00U && rawBytes[2] == 0x00U && rawBytes[3] == 0x01U
                                         ? rawBytes[4]
                                         : (rawBytes[0] == 0x00U && rawBytes[1] == 0x00U && rawBytes[2] == 0x01U ? rawBytes[3] : 0U);
            if (m_config.Codec == VideoCodec::H264 && ((firstNal & 0x1FU) == 7U))
            {
                hasParamSet = true;
            }
            else if (m_config.Codec == VideoCodec::Hevc && (((firstNal >> 1U) & 0x3FU) == 32U))
            {
                hasParamSet = true;
            }
        }
        if (!hasParamSet)
        {
            pkt.Bitstream.reserve(m_sequenceHeaderAnnexB.size() + curLen);
            pkt.Bitstream.insert(pkt.Bitstream.end(), m_sequenceHeaderAnnexB.begin(), m_sequenceHeaderAnnexB.end());
            pkt.Bitstream.insert(pkt.Bitstream.end(), rawBytes, rawBytes + curLen);
        }
        else
        {
            pkt.Bitstream.assign(rawBytes, rawBytes + curLen);
        }
    }
    else
    {
        pkt.Bitstream.assign(rawBytes, rawBytes + curLen);
    }

    bufLock.Unlock();

    const uint64_t readyQpc = QueryQpcNow();
    pkt.BitstreamReadyQpcTime = readyQpc;
    pkt.BitstreamLockCopyUs = QpcDeltaUs(lockStartQpc, readyQpc, m_qpcFrequency);
    pkt.EncodeLatencyUs = QpcDeltaUs(meta.SubmitQpcTime, readyQpc, m_qpcFrequency);
    pkt.EncodePictureUs = (pkt.EncodeLatencyUs > (pkt.FormatPrepareUs + pkt.BitstreamLockCopyUs))
                              ? (pkt.EncodeLatencyUs - pkt.FormatPrepareUs - pkt.BitstreamLockCopyUs)
                              : 0ULL;

    ++m_metrics.FramesEncoded;
    if (isKeyFrame)
    {
        ++m_metrics.KeyFramesEncoded;
    }
    m_metrics.TotalBitstreamBytes += pkt.Bitstream.size();
    m_metrics.LastEncodedFrameSizeBytes = static_cast<uint32_t>(pkt.Bitstream.size());

    if (m_firstEncodedQpc == 0ULL)
    {
        m_firstEncodedQpc = readyQpc;
    }
    m_lastEncodedQpc = readyQpc;
    if (m_lastEncodedQpc > m_firstEncodedQpc && m_metrics.FramesEncoded > 1ULL)
    {
        const double elapsedSec = static_cast<double>(m_lastEncodedQpc - m_firstEncodedQpc) / static_cast<double>(m_qpcFrequency);
        if (elapsedSec > 0.0)
        {
            m_metrics.EncoderOutputFps = static_cast<double>(m_metrics.FramesEncoded - 1ULL) / elapsedSec;
            m_metrics.ObservedBitrateBps = static_cast<uint64_t>((static_cast<double>(m_metrics.TotalBitstreamBytes) * 8.0) / elapsedSec);
        }
    }

    m_encodeLatencyTracker.Record(pkt.EncodeLatencyUs);
    m_formatPrepareTracker.Record(pkt.FormatPrepareUs);
    m_encodePictureTracker.Record(pkt.EncodePictureUs);
    m_bitstreamLockCopyTracker.Record(pkt.BitstreamLockCopyUs);
    m_metrics.EncodeLatencyUs = m_encodeLatencyTracker.Summarize();
    m_metrics.FormatPrepareLatencyUs = m_formatPrepareTracker.Summarize();
    m_metrics.EncodePictureLatencyUs = m_encodePictureTracker.Summarize();
    m_metrics.BitstreamLockCopyLatencyUs = m_bitstreamLockCopyTracker.Summarize();

    if (m_encodedQueue.PushDropOldest(std::move(pkt)))
    {
        ++m_metrics.EncodedQueueDrops;
    }
    m_metrics.EncodedQueueDepth = m_encodedQueue.Size();
    if (m_metrics.EncodedQueueDepth > m_metrics.EncodedQueuePeakDepth)
    {
        m_metrics.EncodedQueuePeakDepth = m_metrics.EncodedQueueDepth;
    }

    return S_OK;
}

class MfAsyncEventCallback final : public IMFAsyncCallback
{
public:
    explicit MfAsyncEventCallback(MfHardwareVideoEncoder* owner) noexcept
        : m_owner(owner)
    {
    }

    STDMETHODIMP QueryInterface(REFIID riid, void** ppv) override
    {
        if (ppv == nullptr)
        {
            return E_POINTER;
        }
        if (riid == __uuidof(IUnknown) || riid == __uuidof(IMFAsyncCallback))
        {
            *ppv = static_cast<IMFAsyncCallback*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }

    STDMETHODIMP_(ULONG) AddRef() override
    {
        return static_cast<ULONG>(m_refCount.fetch_add(1U, std::memory_order_relaxed) + 1U);
    }

    STDMETHODIMP_(ULONG) Release() override
    {
        const uint32_t next = m_refCount.fetch_sub(1U, std::memory_order_acq_rel) - 1U;
        if (next == 0U)
        {
            delete this;
        }
        return static_cast<ULONG>(next);
    }

    STDMETHODIMP GetParameters(DWORD* pdwFlags, DWORD* pdwQueue) override
    {
        if (pdwFlags != nullptr)
        {
            *pdwFlags = 0U;
        }
        if (pdwQueue != nullptr)
        {
            *pdwQueue = MFASYNC_CALLBACK_QUEUE_MULTITHREADED;
        }
        return S_OK;
    }

    void DetachOwner() noexcept
    {
        std::lock_guard<std::mutex> lock(m_ownerMutex);
        m_owner = nullptr;
    }

    STDMETHODIMP Invoke(IMFAsyncResult* pAsyncResult) override
    {
        std::lock_guard<std::mutex> lock(m_ownerMutex);
        if (m_owner == nullptr || m_owner->m_shuttingDown.load(std::memory_order_acquire))
        {
            return S_OK;
        }
        Microsoft::WRL::ComPtr<IMFMediaEventGenerator> gen = m_owner->m_eventGen;
        if (gen == nullptr)
        {
            return S_OK;
        }
        Microsoft::WRL::ComPtr<IMFMediaEvent> evt;
        const HRESULT hr = gen->EndGetEvent(pAsyncResult, &evt);
        if (SUCCEEDED(hr) && evt != nullptr)
        {
            {
                std::lock_guard<std::mutex> evLock(m_owner->m_asyncEventMutex);
                m_owner->m_asyncEventQueue.push_back(evt);
                m_owner->m_asyncGetEventPending = false;
            }
            m_owner->m_asyncEventCv.notify_all();
            if (!m_owner->m_shuttingDown.load(std::memory_order_acquire))
            {
                std::lock_guard<std::mutex> evLock(m_owner->m_asyncEventMutex);
                if (!m_owner->m_asyncGetEventPending)
                {
                    if (SUCCEEDED(gen->BeginGetEvent(this, nullptr)))
                    {
                        m_owner->m_asyncGetEventPending = true;
                    }
                }
            }
        }
        else
        {
            std::lock_guard<std::mutex> evLock(m_owner->m_asyncEventMutex);
            m_owner->m_asyncGetEventPending = false;
            m_owner->m_asyncEventCv.notify_all();
        }
        return S_OK;
    }

private:
    std::atomic<uint32_t> m_refCount{1U};
    std::mutex m_ownerMutex{};
    MfHardwareVideoEncoder* m_owner{nullptr};
};

HRESULT
MfHardwareVideoEncoder::DrainMftEvents(DWORD waitTimeoutMs, bool expectNeedInput, bool waitForOutput) noexcept
{
    if (!m_isAsyncMft || m_eventGen == nullptr)
    {
        return S_OK;
    }

    if (m_asyncCallback == nullptr)
    {
        m_asyncCallback.Attach(new (std::nothrow) MfAsyncEventCallback(this));
        if (m_asyncCallback != nullptr)
        {
            std::lock_guard<std::mutex> evLock(m_asyncEventMutex);
            if (!m_asyncGetEventPending && SUCCEEDED(m_eventGen->BeginGetEvent(m_asyncCallback.Get(), nullptr)))
            {
                m_asyncGetEventPending = true;
            }
        }
    }

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(waitTimeoutMs);
    bool pulledOutput = false;
    while (true)
    {
        Microsoft::WRL::ComPtr<IMFMediaEvent> evt;
        {
            std::lock_guard<std::mutex> evLock(m_asyncEventMutex);
            if (!m_asyncEventQueue.empty())
            {
                evt = m_asyncEventQueue.front();
                m_asyncEventQueue.pop_front();
            }
        }

        if (evt == nullptr)
        {
            const bool needInputSatisfied = !expectNeedInput || (m_asyncNeedInputTokens > 0U);
            const bool outputSatisfied = !waitForOutput || pulledOutput || m_pendingInputs.empty();
            if (needInputSatisfied && outputSatisfied)
            {
                return S_OK;
            }
            if (waitTimeoutMs == 0U || std::chrono::steady_clock::now() >= deadline)
            {
                if (expectNeedInput && m_asyncNeedInputTokens == 0U)
                {
                    return HRESULT_FROM_WIN32(ERROR_TIMEOUT);
                }
                return S_OK;
            }
            std::unique_lock<std::mutex> evLock(m_asyncEventMutex);
            m_asyncEventCv.wait_until(evLock, deadline, [this]() {
                return !m_asyncEventQueue.empty() || m_shuttingDown.load(std::memory_order_acquire);
            });
            continue;
        }

        MediaEventType evType = MEUnknown;
        (void)evt->GetType(&evType);
        HRESULT evStatus = S_OK;
        (void)evt->GetStatus(&evStatus);
        if (FAILED(evStatus))
        {
            return evStatus;
        }

        if (evType == METransformNeedInput)
        {
            ++m_asyncNeedInputTokens;
        }
        else if (evType == METransformHaveOutput)
        {
            PendingInputMetadata meta{};
            if (!m_pendingInputs.empty())
            {
                meta = m_pendingInputs.front();
            }
            const HRESULT pullHr = PullOutputSampleAndEnqueue(meta);
            if (pullHr == S_OK)
            {
                pulledOutput = true;
                if (!m_pendingInputs.empty())
                {
                    m_pendingInputs.pop_front();
                }
            }
            if (FAILED(pullHr) && pullHr != MF_E_TRANSFORM_NEED_MORE_INPUT)
            {
                return pullHr;
            }
        }
        else if (evType == METransformDrainComplete)
        {
            return S_OK;
        }
        else if (evType == MEError)
        {
            return FAILED(evStatus) ? evStatus : E_FAIL;
        }
    }
}

HRESULT
MfHardwareVideoEncoder::EncodeGpuTexture(
    ID3D11Texture2D* sourceGpuTexture,
    uint64_t frameSequence,
    uint32_t presentationFrameNumber,
    uint64_t presentDisplayQpcTime,
    uint64_t extractCompleteQpcTime,
    uint64_t qpcFrequency) noexcept
{
    std::lock_guard<std::mutex> lock(m_mutex);
    if (!m_initialized || m_mft == nullptr || m_d3dDevice == nullptr || m_d3dContext == nullptr)
    {
        m_metrics.LastHResult = E_NOT_VALID_STATE;
        return E_NOT_VALID_STATE;
    }
    if (sourceGpuTexture == nullptr)
    {
        m_metrics.LastHResult = E_INVALIDARG;
        return E_INVALIDARG;
    }

    if (m_hooks != nullptr)
    {
        const HRESULT hookHr = m_hooks->OnCheckDeviceRemoved();
        if (IsDeviceRemovedHr(hookHr))
        {
            m_metrics.DeviceRemovedOrReset = true;
            ++m_metrics.EncoderResets;
            m_metrics.LastHResult = hookHr;
            return hookHr;
        }
    }

    const HRESULT removedReason = m_d3dDevice->GetDeviceRemovedReason();
    if (IsDeviceRemovedHr(removedReason))
    {
        m_metrics.DeviceRemovedOrReset = true;
        ++m_metrics.EncoderResets;
        m_metrics.LastHResult = removedReason;
        return removedReason;
    }

    const uint64_t submitQpc = QueryQpcNow();
    ++m_metrics.FramesSubmitted;

    uint32_t poolIndex = 0U;
    bool usedCrossAdapterStaging = false;
    HRESULT hr = PrepareNv12TextureForInput(sourceGpuTexture, poolIndex, usedCrossAdapterStaging);
    if (FAILED(hr))
    {
        ++m_metrics.DroppedFrames;
        if (IsDeviceRemovedHr(hr))
        {
            m_metrics.DeviceRemovedOrReset = true;
            ++m_metrics.EncoderResets;
        }
        m_metrics.LastHResult = hr;
        return hr;
    }
    const uint64_t prepDoneQpc = QueryQpcNow();

    if (m_isAsyncMft)
    {
        hr = DrainMftEvents(250U, true);
        if (FAILED(hr) || m_asyncNeedInputTokens == 0U)
        {
            ++m_metrics.DroppedFrames;
            m_metrics.LastHResult = FAILED(hr) ? hr : HRESULT_FROM_WIN32(ERROR_BUSY);
            return m_metrics.LastHResult;
        }
    }

    if (m_forceIdrNextFrame.exchange(false, std::memory_order_acq_rel) && m_codecApi != nullptr)
    {
        VARIANT vt{};
        vt.vt = VT_UI4;
        vt.ulVal = 1U;
        (void)m_codecApi->SetValue(&CODECAPI_AVEncVideoForceKeyFrame, &vt);
    }

    Microsoft::WRL::ComPtr<IMFMediaBuffer> dxgiBuf;
    hr = MFCreateDXGISurfaceBuffer(__uuidof(ID3D11Texture2D), m_nv12Pool[poolIndex].Get(), 0U, FALSE, &dxgiBuf);
    if (FAILED(hr) || dxgiBuf == nullptr)
    {
        ++m_metrics.DroppedFrames;
        m_metrics.LastHResult = FAILED(hr) ? hr : E_FAIL;
        return m_metrics.LastHResult;
    }

    Microsoft::WRL::ComPtr<IMF2DBuffer> twoDBuf;
    if (SUCCEEDED(dxgiBuf.As(&twoDBuf)) && twoDBuf != nullptr)
    {
        DWORD contLen = 0U;
        if (SUCCEEDED(twoDBuf->GetContiguousLength(&contLen)) && contLen > 0U)
        {
            (void)dxgiBuf->SetCurrentLength(contLen);
        }
    }

    Microsoft::WRL::ComPtr<IMFSample> inSample;
    hr = MFCreateSample(&inSample);
    if (FAILED(hr) || inSample == nullptr)
    {
        ++m_metrics.DroppedFrames;
        m_metrics.LastHResult = FAILED(hr) ? hr : E_OUTOFMEMORY;
        return m_metrics.LastHResult;
    }
    (void)inSample->AddBuffer(dxgiBuf.Get());

    const LONGLONG frameDuration100Ns = 10000000LL / static_cast<LONGLONG>((std::max)(1U, m_config.TargetFps));
    const LONGLONG sampleTime100Ns = static_cast<LONGLONG>(frameSequence) * frameDuration100Ns;
    (void)inSample->SetSampleTime(sampleTime100Ns);
    (void)inSample->SetSampleDuration(frameDuration100Ns);

    PendingInputMetadata meta{};
    meta.FrameSequence = frameSequence;
    meta.PresentationFrameNumber = presentationFrameNumber;
    meta.PresentDisplayQpcTime = presentDisplayQpcTime;
    meta.ExtractCompleteQpcTime = extractCompleteQpcTime;
    meta.SubmitQpcTime = submitQpc;
    meta.FormatPrepareUs = QpcDeltaUs(submitQpc, prepDoneQpc, m_qpcFrequency);
    meta.QpcFrequency = (qpcFrequency > 0ULL) ? qpcFrequency : m_qpcFrequency;
    m_pendingInputs.push_back(meta);
    if (m_pendingInputs.size() > 16U)
    {
        m_pendingInputs.pop_front();
    }

    hr = m_mft->ProcessInput(m_inputStreamId, inSample.Get(), 0U);
    if (FAILED(hr))
    {
        if (!m_pendingInputs.empty())
        {
            m_pendingInputs.pop_back();
        }
        ++m_metrics.DroppedFrames;
        if (IsDeviceRemovedHr(hr))
        {
            m_metrics.DeviceRemovedOrReset = true;
            ++m_metrics.EncoderResets;
        }
        m_metrics.LastHResult = hr;
        return hr;
    }

    if (m_isAsyncMft)
    {
        if (m_asyncNeedInputTokens > 0U)
        {
            --m_asyncNeedInputTokens;
        }
        const DWORD outputWaitMs = m_config.LowLatencyTuning ? 12U : 0U;
        hr = DrainMftEvents(outputWaitMs, false, m_config.LowLatencyTuning);
        if (FAILED(hr))
        {
            m_metrics.LastHResult = hr;
            return hr;
        }
    }
    else
    {
        // Synchronous MFT: drain available output immediately.
        for (int iter = 0; iter < 4; ++iter)
        {
            PendingInputMetadata outMeta = meta;
            if (!m_pendingInputs.empty())
            {
                outMeta = m_pendingInputs.front();
            }
            const HRESULT outHr = PullOutputSampleAndEnqueue(outMeta);
            if (outHr == MF_E_TRANSFORM_NEED_MORE_INPUT)
            {
                break;
            }
            if (!m_pendingInputs.empty() && outHr == S_OK)
            {
                m_pendingInputs.pop_front();
            }
            if (FAILED(outHr))
            {
                m_metrics.LastHResult = outHr;
                return outHr;
            }
        }
    }

    m_metrics.LastHResult = S_OK;
    return S_OK;
}

bool
MfHardwareVideoEncoder::TryPopEncodedFrame(EncodedFramePacket& outPacket) noexcept
{
    bool popped = m_encodedQueue.TryPop(outPacket);
    if (!popped)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_initialized && m_isAsyncMft)
        {
            (void)DrainMftEvents(0U, false);
            popped = m_encodedQueue.TryPop(outPacket);
        }
        m_metrics.EncodedQueueDepth = m_encodedQueue.Size();
        return popped;
    }
    std::lock_guard<std::mutex> lock(m_mutex);
    m_metrics.EncodedQueueDepth = m_encodedQueue.Size();
    return true;
}

HRESULT
MfHardwareVideoEncoder::FlushAndDrain(uint32_t timeoutMs) noexcept
{
    std::lock_guard<std::mutex> lock(m_mutex);
    if (!m_initialized || m_mft == nullptr)
    {
        return E_NOT_VALID_STATE;
    }
    (void)m_mft->ProcessMessage(MFT_MESSAGE_COMMAND_DRAIN, 0);
    if (m_isAsyncMft)
    {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
        while (!m_pendingInputs.empty() && std::chrono::steady_clock::now() < deadline)
        {
            const HRESULT hr = DrainMftEvents(25U, false, true);
            if (FAILED(hr))
            {
                return hr;
            }
            if (m_asyncEventQueue.empty() && m_pendingInputs.empty())
            {
                break;
            }
        }
    }
    return S_OK;
}

void
MfHardwareVideoEncoder::RequestForceIdr() noexcept
{
    m_forceIdrNextFrame.store(true, std::memory_order_release);
    std::lock_guard<std::mutex> lock(m_mutex);
    ++m_metrics.ForceIdrRequests;
}

HRESULT
MfHardwareVideoEncoder::SetTargetBitrateBps(uint32_t targetBitrateBps) noexcept
{
    std::lock_guard<std::mutex> lock(m_mutex);
    const uint32_t clamped = ClampBitrateBps(targetBitrateBps);
    if (m_hooks != nullptr)
    {
        const HRESULT hookHr = m_hooks->OnBeforeBitrateUpdate(clamped);
        if (FAILED(hookHr))
        {
            ++m_metrics.DynamicBitrateChangesFailed;
            m_metrics.LastHResult = hookHr;
            return hookHr;
        }
    }
    if (!m_initialized || m_codecApi == nullptr)
    {
        ++m_metrics.DynamicBitrateChangesFailed;
        m_metrics.LastHResult = E_NOT_VALID_STATE;
        return E_NOT_VALID_STATE;
    }

    VARIANT vMean{};
    vMean.vt = VT_UI4;
    vMean.ulVal = clamped;
    HRESULT hr = m_codecApi->SetValue(&CODECAPI_AVEncCommonMeanBitRate, &vMean);
    if (FAILED(hr))
    {
        ++m_metrics.DynamicBitrateChangesFailed;
        m_metrics.LastHResult = hr;
        return hr;
    }

    if (m_config.MaxBitrateBps < clamped)
    {
        VARIANT vMax{};
        vMax.vt = VT_UI4;
        vMax.ulVal = clamped;
        (void)m_codecApi->SetValue(&CODECAPI_AVEncCommonMaxBitRate, &vMax);
        m_config.MaxBitrateBps = clamped;
    }

    m_config.BitrateBps = clamped;
    m_metrics.ConfiguredBitrateBps = clamped;
    ++m_metrics.DynamicBitrateChangesSucceeded;
    m_metrics.LastHResult = S_OK;
    return S_OK;
}

EncoderBackendKind
MfHardwareVideoEncoder::GetBackendKind() const noexcept
{
    return EncoderBackendKind::MediaFoundationHardware;
}

VideoCodec
MfHardwareVideoEncoder::GetCodec() const noexcept
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_config.Codec;
}

VideoEncoderMetricsSnapshot
MfHardwareVideoEncoder::GetMetricsSnapshot() const noexcept
{
    std::lock_guard<std::mutex> lock(m_mutex);
    VideoEncoderMetricsSnapshot snap = m_metrics;
    snap.EncodedQueueDepth = m_encodedQueue.Size();
    return snap;
}

bool
MfHardwareVideoEncoder::IsDeviceRemovedOrReset() const noexcept
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_metrics.DeviceRemovedOrReset;
}

void
MfHardwareVideoEncoder::Shutdown() noexcept
{
    std::lock_guard<std::mutex> lock(m_mutex);
    ReleaseResourcesLocked();
}

void
MfHardwareVideoEncoder::ReleaseResourcesLocked() noexcept
{
    m_shuttingDown.store(true, std::memory_order_release);
    m_asyncEventCv.notify_all();
    if (m_asyncCallback != nullptr)
    {
        static_cast<MfAsyncEventCallback*>(m_asyncCallback.Get())->DetachOwner();
    }
    m_initialized = false;
    m_metrics.Initialized = false;

    if (m_mft != nullptr)
    {
        (void)m_mft->ProcessMessage(MFT_MESSAGE_NOTIFY_END_OF_STREAM, 0);
        (void)m_mft->ProcessMessage(MFT_MESSAGE_COMMAND_FLUSH, 0);

        Microsoft::WRL::ComPtr<IMFShutdown> mfShutdown;
        if (SUCCEEDED(m_mft.As(&mfShutdown)) && mfShutdown != nullptr)
        {
            (void)mfShutdown->Shutdown();
        }
    }

    {
        std::lock_guard<std::mutex> evLock(m_asyncEventMutex);
        m_asyncEventQueue.clear();
        m_asyncGetEventPending = false;
    }
    m_asyncCallback.Reset();
    m_shuttingDown.store(false, std::memory_order_release);

    m_codecApi.Reset();
    m_eventGen.Reset();
    m_mft.Reset();
    m_dxgiManager.Reset();
    m_dxgiResetToken = 0U;
    m_isAsyncMft = false;
    m_asyncNeedInputTokens = 0U;

    m_videoProcessor.Reset();
    m_videoProcEnum.Reset();
    m_videoContext.Reset();
    m_videoDevice.Reset();
    m_vpWidth = 0U;
    m_vpHeight = 0U;

    for (auto& tex : m_nv12Pool)
    {
        tex.Reset();
    }
    m_crossAdapterStagingSrc.Reset();
    m_crossAdapterUploadDst.Reset();
    m_stagingWidth = 0U;
    m_stagingHeight = 0U;
    m_stagingFormat = DXGI_FORMAT_UNKNOWN;

    m_d3dContext.Reset();
    m_d3dDevice.Reset();
    m_pendingInputs.clear();
    m_sequenceHeaderAnnexB.clear();

    if (m_mfStarted)
    {
        (void)MFShutdown();
        m_mfStarted = false;
    }
}

} // namespace lumabridge::host
