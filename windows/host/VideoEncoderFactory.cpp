// SPDX-License-Identifier: Apache-2.0
#include "VideoEncoderFactory.h"

#include "MfHardwareVideoEncoder.h"

namespace lumabridge::host {

namespace {

bool
ProbeNvencRuntimePresentOnSystem() noexcept
{
    HMODULE mod = LoadLibraryExW(L"nvEncodeAPI64.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (mod == nullptr)
    {
        return false;
    }
    const bool hasEntry = (GetProcAddress(mod, "NvEncodeAPICreateInstance") != nullptr);
    FreeLibrary(mod);
    return hasEntry;
}

int
BackendPriorityForAuto(EncoderBackendKind backend, uint32_t vendorId, VideoCodec codec) noexcept
{
    // H.264 on NVIDIA prioritizes the M2-qualified direct NVENC backend first, with MF HW MFT as secondary.
    // Non-NVIDIA GPUs (AMD 0x1002, Intel 0x8086, Qualcomm, etc.) and explicit HEVC prioritize MF HW MFT.
    if (codec == VideoCodec::H264 && vendorId == 0x10DEU)
    {
        if (backend == EncoderBackendKind::Nvenc)
        {
            return 0;
        }
        if (backend == EncoderBackendKind::MediaFoundationHardware)
        {
            return 1;
        }
    }
    else
    {
        if (backend == EncoderBackendKind::MediaFoundationHardware)
        {
            return 0;
        }
        if (backend == EncoderBackendKind::Nvenc)
        {
            return 1;
        }
    }
    return 100;
}

} // namespace

EncoderSelectionResult
SelectVideoEncoderFromCapabilities(
    const std::vector<EncoderBackendCapability>& capabilities,
    const AdapterIdentity& captureAdapter,
    const VideoEncoderConfig& config) noexcept
{
    EncoderSelectionResult result{};
    result.Codec = config.Codec;
    result.Adapter = captureAdapter;

    auto findBest = [&](bool allowCrossAdapter, bool allowSoftware) -> const EncoderBackendCapability* {
        const EncoderBackendCapability* best = nullptr;
        int bestPriority = 999999;

        for (const auto& cap : capabilities)
        {
            if (!cap.Available || cap.Codec != config.Codec)
            {
                continue;
            }
            if (config.RequestedBackend != EncoderBackendKind::Auto &&
                cap.Backend != config.RequestedBackend)
            {
                continue;
            }
            if (!cap.HardwareAccelerated && !allowSoftware)
            {
                continue;
            }
            if (cap.HardwareAccelerated && !cap.SupportsGpuInput)
            {
                continue;
            }

            const bool sameLuid = AreLuidsEqual(cap.Adapter.AdapterLuid, captureAdapter.AdapterLuid);
            if (cap.HardwareAccelerated && !sameLuid && !allowCrossAdapter)
            {
                continue;
            }

            int prio = BackendPriorityForAuto(cap.Backend, captureAdapter.VendorId, config.Codec);
            if (!cap.HardwareAccelerated)
            {
                prio += 1000;
            }
            else if (!sameLuid)
            {
                prio += 500;
            }

            if (best == nullptr || prio < bestPriority)
            {
                best = &cap;
                bestPriority = prio;
            }
        }
        return best;
    };

    // 1. Prefer same-adapter hardware encoder unconditionally first.
    if (const EncoderBackendCapability* sameHw = findBest(false, false))
    {
        result.Selected = true;
        result.Backend = sameHw->Backend;
        result.Adapter = sameHw->Adapter;
        result.Reason = "Selected same-adapter hardware encoder.";
        return result;
    }

    // 2. Cross-adapter hardware only when explicitly permitted by policy.
    if (config.FallbackPolicy == EncoderFallbackPolicy::AllowCrossAdapterStaging ||
        config.FallbackPolicy == EncoderFallbackPolicy::AllowSoftwareDiagnostic)
    {
        if (const EncoderBackendCapability* crossHw = findBest(true, false))
        {
            result.Selected = true;
            result.Backend = crossHw->Backend;
            result.Adapter = crossHw->Adapter;
            result.RequiresCrossAdapterStaging = true;
            result.Reason = "Selected cross-adapter hardware encoder under explicit staging policy.";
            return result;
        }
    }

    // 3. Software fallback only when explicitly permitted for diagnostic mode.
    if (config.FallbackPolicy == EncoderFallbackPolicy::AllowSoftwareDiagnostic)
    {
        if (const EncoderBackendCapability* swCap = findBest(true, true))
        {
            result.Selected = true;
            result.Backend = swCap->Backend;
            result.Adapter = swCap->Adapter;
            result.UsesSoftwareFallback = true;
            result.Reason = "Selected diagnostic software encoder under explicit AllowSoftwareDiagnostic policy.";
            return result;
        }
    }

    result.Selected = false;
    result.Reason = "No eligible encoder matched codec, backend, adapter LUID, and fallback policy.";
    return result;
}

std::vector<EncoderBackendCapability>
DiscoverWindowsEncoderCapabilities(ID3D11Device* device) noexcept
{
    std::vector<EncoderBackendCapability> caps;
    if (device == nullptr)
    {
        return caps;
    }

    AdapterIdentity adapter{};
    if (FAILED(QueryDeviceAdapterIdentity(device, adapter)))
    {
        return caps;
    }

    // Probe NVENC only when adapter is NVIDIA and nvEncodeAPI64.dll is present in System32.
    EncoderBackendCapability nvencCap{};
    nvencCap.Backend = EncoderBackendKind::Nvenc;
    nvencCap.Codec = VideoCodec::H264;
    nvencCap.Adapter = adapter;
    nvencCap.HardwareAccelerated = !adapter.IsSoftware;
    nvencCap.SupportsGpuInput = true;
    nvencCap.SupportsZeroCopySameAdapter = true;
    nvencCap.SupportsDynamicBitrate = true;
    nvencCap.SupportsForceIdr = true;
    nvencCap.FriendlyName = "NVIDIA NVENC H.264";
    if (adapter.IsSoftware)
    {
        nvencCap.Available = false;
        nvencCap.UnavailabilityReason = "Software adapter does not support NVENC.";
    }
    else if (adapter.VendorId != 0x10DEU)
    {
        nvencCap.Available = false;
        nvencCap.UnavailabilityReason = "Adapter is not NVIDIA (VendorId != 0x10DE).";
    }
    else if (!ProbeNvencRuntimePresentOnSystem())
    {
        nvencCap.Available = false;
        nvencCap.UnavailabilityReason = "nvEncodeAPI64.dll not available in System32.";
    }
    else
    {
        nvencCap.Available = true;
    }
    caps.push_back(nvencCap);

    // Probe Media Foundation Hardware MFTs (covers AMD, Intel, Qualcomm, NVIDIA) for H.264 and HEVC.
    const MfHardwareEncoderCapabilityProbe mfProbe = ProbeMfHardwareEncoderCapabilities(device);

    EncoderBackendCapability mfH264{};
    mfH264.Backend = EncoderBackendKind::MediaFoundationHardware;
    mfH264.Codec = VideoCodec::H264;
    mfH264.Adapter = adapter;
    mfH264.Available = mfProbe.H264Available;
    mfH264.HardwareAccelerated = !adapter.IsSoftware;
    mfH264.SupportsGpuInput = true;
    mfH264.SupportsZeroCopySameAdapter = false;
    mfH264.SupportsDynamicBitrate = true;
    mfH264.SupportsForceIdr = true;
    mfH264.FriendlyName = mfProbe.H264FriendlyName.empty() ? "MF Hardware H.264 MFT" : mfProbe.H264FriendlyName;
    mfH264.UnavailabilityReason = mfProbe.H264UnavailabilityReason;
    caps.push_back(mfH264);

    EncoderBackendCapability mfHevc{};
    mfHevc.Backend = EncoderBackendKind::MediaFoundationHardware;
    mfHevc.Codec = VideoCodec::Hevc;
    mfHevc.Adapter = adapter;
    mfHevc.Available = mfProbe.HevcAvailable;
    mfHevc.HardwareAccelerated = !adapter.IsSoftware;
    mfHevc.SupportsGpuInput = true;
    mfHevc.SupportsZeroCopySameAdapter = false;
    mfHevc.SupportsDynamicBitrate = true;
    mfHevc.SupportsForceIdr = true;
    mfHevc.FriendlyName = mfProbe.HevcFriendlyName.empty() ? "MF Hardware HEVC MFT" : mfProbe.HevcFriendlyName;
    mfHevc.UnavailabilityReason = mfProbe.HevcUnavailabilityReason;
    caps.push_back(mfHevc);

    return caps;
}

std::unique_ptr<IVideoEncoder>
CreateAndInitializeVideoEncoder(
    ID3D11Device* device,
    ID3D11DeviceContext* context,
    const VideoEncoderConfig& config,
    EncoderSelectionResult* outSelection,
    HRESULT* outHr) noexcept
{
    if (outHr != nullptr)
    {
        *outHr = E_FAIL;
    }

    if (device == nullptr || context == nullptr)
    {
        if (outHr != nullptr)
        {
            *outHr = E_INVALIDARG;
        }
        return nullptr;
    }

    AdapterIdentity captureAdapter{};
    const HRESULT idHr = QueryDeviceAdapterIdentity(device, captureAdapter);
    if (FAILED(idHr))
    {
        if (outHr != nullptr)
        {
            *outHr = idHr;
        }
        return nullptr;
    }

    const std::vector<EncoderBackendCapability> caps = DiscoverWindowsEncoderCapabilities(device);
    const EncoderSelectionResult sel = SelectVideoEncoderFromCapabilities(caps, captureAdapter, config);
    if (outSelection != nullptr)
    {
        *outSelection = sel;
    }
    if (!sel.Selected)
    {
        if (outHr != nullptr)
        {
            *outHr = DXGI_ERROR_UNSUPPORTED;
        }
        return nullptr;
    }

    auto tryInit = [&](EncoderBackendKind kind) -> std::unique_ptr<IVideoEncoder> {
        std::unique_ptr<IVideoEncoder> enc;
        if (kind == EncoderBackendKind::Nvenc)
        {
            enc = std::make_unique<NvencVideoEncoderAdapter>();
        }
        else if (kind == EncoderBackendKind::MediaFoundationHardware)
        {
            enc = std::make_unique<MfHardwareVideoEncoder>();
        }
        if (enc == nullptr)
        {
            return nullptr;
        }
        const HRESULT initHr = enc->Initialize(device, context, config);
        if (outHr != nullptr)
        {
            *outHr = initHr;
        }
        if (FAILED(initHr))
        {
            enc->Shutdown();
            return nullptr;
        }
        return enc;
    };

    if (auto enc = tryInit(sel.Backend))
    {
        return enc;
    }

    // If Auto selected NVENC and session creation failed (e.g. session limit), try same-LUID MF HW MFT.
    if (config.RequestedBackend == EncoderBackendKind::Auto &&
        sel.Backend == EncoderBackendKind::Nvenc)
    {
        VideoEncoderConfig mfFallbackCfg = config;
        mfFallbackCfg.RequestedBackend = EncoderBackendKind::MediaFoundationHardware;
        const EncoderSelectionResult mfSel =
            SelectVideoEncoderFromCapabilities(caps, captureAdapter, mfFallbackCfg);
        if (mfSel.Selected)
        {
            if (auto enc = tryInit(mfSel.Backend))
            {
                if (outSelection != nullptr)
                {
                    *outSelection = mfSel;
                }
                return enc;
            }
        }
    }

    return nullptr;
}

} // namespace lumabridge::host
