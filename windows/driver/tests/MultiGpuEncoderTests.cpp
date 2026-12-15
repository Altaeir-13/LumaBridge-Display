// SPDX-License-Identifier: Apache-2.0
#include <Windows.h>
#include <d3d11.h>
#include <dxgi1_2.h>
#include <wrl/client.h>

#include "../../host/H264BitstreamValidator.h"
#include "../../host/HostVideoPipeline.h"
#include "../../host/MfHardwareVideoEncoder.h"
#include "../../host/VideoEncoderFactory.h"
#include "../../host/VideoEncoderTypes.h"
#include "../LumaBridgeIddDriver/FrameIpcProtocol.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

using Microsoft::WRL::ComPtr;
using namespace lumabridge::host;

namespace {

int g_failures = 0;

void
ReportFailure(const char* testName, const char* expr, int line)
{
    std::fprintf(stderr, "[FAIL] %s (line %d): %s\n", testName, line, expr);
    ++g_failures;
}

#define ASSERT_TRUE(cond)                                \
    do                                                   \
    {                                                    \
        if (!(cond))                                     \
        {                                                \
            ReportFailure(kTestName, #cond, __LINE__);   \
            return false;                                \
        }                                                \
    } while (false)

AdapterIdentity
MakeMockAdapter(uint32_t vendorId, uint32_t deviceId, DWORD lowLuid, LONG highLuid, const char* desc, bool isSw = false)
{
    AdapterIdentity id{};
    id.AdapterLuid = LUID{lowLuid, highLuid};
    id.VendorId = vendorId;
    id.DeviceId = deviceId;
    id.Description = desc;
    id.IsSoftware = isSw;
    return id;
}

EncoderBackendCapability
MakeMockCap(
    EncoderBackendKind backend,
    VideoCodec codec,
    const AdapterIdentity& adapter,
    bool available = true,
    bool hwAccel = true)
{
    EncoderBackendCapability cap{};
    cap.Backend = backend;
    cap.Codec = codec;
    cap.Adapter = adapter;
    cap.Available = available;
    cap.HardwareAccelerated = hwAccel;
    cap.SupportsGpuInput = hwAccel;
    cap.SupportsZeroCopySameAdapter = (backend == EncoderBackendKind::Nvenc);
    cap.SupportsDynamicBitrate = true;
    cap.SupportsForceIdr = true;
    cap.FriendlyName = EncoderBackendKindToString(backend);
    return cap;
}

bool
TestSelectsNvencFirstOnNvidiaH264AndFallsBackToSameLuidMfHwWhenNvencUnavailable()
{
    static constexpr const char* kTestName =
        "SelectsNvencFirstOnNvidiaH264AndFallsBackToSameLuidMfHwWhenNvencUnavailable";

    const AdapterIdentity nv = MakeMockAdapter(0x10DEU, 0x2486U, 101, 0, "NVIDIA RTX 3060 Ti");
    VideoEncoderConfig cfg{};
    cfg.Codec = VideoCodec::H264;
    cfg.RequestedBackend = EncoderBackendKind::Auto;
    cfg.FallbackPolicy = EncoderFallbackPolicy::StrictHardwareSameAdapter;

    std::vector<EncoderBackendCapability> caps = {
        MakeMockCap(EncoderBackendKind::MediaFoundationHardware, VideoCodec::H264, nv, true, true),
        MakeMockCap(EncoderBackendKind::Nvenc, VideoCodec::H264, nv, true, true),
    };
    const EncoderSelectionResult sel1 = SelectVideoEncoderFromCapabilities(caps, nv, cfg);
    ASSERT_TRUE(sel1.Selected);
    ASSERT_TRUE(sel1.Backend == EncoderBackendKind::Nvenc);
    ASSERT_TRUE(!sel1.RequiresCrossAdapterStaging);
    ASSERT_TRUE(!sel1.UsesSoftwareFallback);

    caps[1].Available = false;
    const EncoderSelectionResult sel2 = SelectVideoEncoderFromCapabilities(caps, nv, cfg);
    ASSERT_TRUE(sel2.Selected);
    ASSERT_TRUE(sel2.Backend == EncoderBackendKind::MediaFoundationHardware);
    ASSERT_TRUE(!sel2.RequiresCrossAdapterStaging);
    ASSERT_TRUE(!sel2.UsesSoftwareFallback);
    return true;
}

bool
TestSelectsMfHwOnAmdGpuWithoutRequiringNvenc()
{
    static constexpr const char* kTestName = "SelectsMfHwOnAmdGpuWithoutRequiringNvenc";
    const AdapterIdentity amd = MakeMockAdapter(0x1002U, 0x744CU, 202, 0, "AMD Radeon RX");
    VideoEncoderConfig cfg{};
    cfg.Codec = VideoCodec::H264;
    cfg.RequestedBackend = EncoderBackendKind::Auto;
    cfg.FallbackPolicy = EncoderFallbackPolicy::StrictHardwareSameAdapter;

    const std::vector<EncoderBackendCapability> caps = {
        MakeMockCap(EncoderBackendKind::Nvenc, VideoCodec::H264, amd, false, true),
        MakeMockCap(EncoderBackendKind::MediaFoundationHardware, VideoCodec::H264, amd, true, true),
    };
    const EncoderSelectionResult sel = SelectVideoEncoderFromCapabilities(caps, amd, cfg);
    ASSERT_TRUE(sel.Selected);
    ASSERT_TRUE(sel.Backend == EncoderBackendKind::MediaFoundationHardware);
    ASSERT_TRUE(sel.Adapter.VendorId == 0x1002U);
    return true;
}

bool
TestSelectsMfHwOnIntelGpuWithoutRequiringNvenc()
{
    static constexpr const char* kTestName = "SelectsMfHwOnIntelGpuWithoutRequiringNvenc";
    const AdapterIdentity intel = MakeMockAdapter(0x8086U, 0xA7A0U, 303, 0, "Intel Iris Xe Graphics");
    VideoEncoderConfig cfg{};
    cfg.Codec = VideoCodec::H264;
    cfg.RequestedBackend = EncoderBackendKind::Auto;

    const std::vector<EncoderBackendCapability> caps = {
        MakeMockCap(EncoderBackendKind::MediaFoundationHardware, VideoCodec::H264, intel, true, true),
    };
    const EncoderSelectionResult sel = SelectVideoEncoderFromCapabilities(caps, intel, cfg);
    ASSERT_TRUE(sel.Selected);
    ASSERT_TRUE(sel.Backend == EncoderBackendKind::MediaFoundationHardware);
    ASSERT_TRUE(sel.Adapter.VendorId == 0x8086U);
    return true;
}

bool
TestExplicitBackendRequestNeverSilentlyFallsBack()
{
    static constexpr const char* kTestName = "ExplicitBackendRequestNeverSilentlyFallsBack";
    const AdapterIdentity amd = MakeMockAdapter(0x1002U, 0x744CU, 202, 0, "AMD Radeon");
    VideoEncoderConfig cfg{};
    cfg.Codec = VideoCodec::H264;
    cfg.RequestedBackend = EncoderBackendKind::Nvenc;
    cfg.FallbackPolicy = EncoderFallbackPolicy::AllowSoftwareDiagnostic;

    const std::vector<EncoderBackendCapability> caps = {
        MakeMockCap(EncoderBackendKind::Nvenc, VideoCodec::H264, amd, false, true),
        MakeMockCap(EncoderBackendKind::MediaFoundationHardware, VideoCodec::H264, amd, true, true),
    };
    const EncoderSelectionResult sel = SelectVideoEncoderFromCapabilities(caps, amd, cfg);
    ASSERT_TRUE(!sel.Selected);
    return true;
}

bool
TestHybridGpuLuidMismatchRejectedByStrictPolicyAndAllowedOnlyWithExplicitStaging()
{
    static constexpr const char* kTestName =
        "HybridGpuLuidMismatchRejectedByStrictPolicyAndAllowedOnlyWithExplicitStaging";

    const AdapterIdentity igpu = MakeMockAdapter(0x8086U, 0xA7A0U, 10, 0, "Intel iGPU");
    const AdapterIdentity dgpu = MakeMockAdapter(0x10DEU, 0x2486U, 20, 0, "NVIDIA dGPU");
    const std::vector<EncoderBackendCapability> caps = {
        MakeMockCap(EncoderBackendKind::Nvenc, VideoCodec::H264, dgpu, true, true),
    };

    VideoEncoderConfig strictCfg{};
    strictCfg.Codec = VideoCodec::H264;
    strictCfg.RequestedBackend = EncoderBackendKind::Auto;
    strictCfg.FallbackPolicy = EncoderFallbackPolicy::StrictHardwareSameAdapter;
    const EncoderSelectionResult strictSel = SelectVideoEncoderFromCapabilities(caps, igpu, strictCfg);
    ASSERT_TRUE(!strictSel.Selected);

    VideoEncoderConfig stagingCfg = strictCfg;
    stagingCfg.FallbackPolicy = EncoderFallbackPolicy::AllowCrossAdapterStaging;
    const EncoderSelectionResult stagingSel = SelectVideoEncoderFromCapabilities(caps, igpu, stagingCfg);
    ASSERT_TRUE(stagingSel.Selected);
    ASSERT_TRUE(stagingSel.Backend == EncoderBackendKind::Nvenc);
    ASSERT_TRUE(stagingSel.RequiresCrossAdapterStaging);
    ASSERT_TRUE(!stagingSel.UsesSoftwareFallback);
    return true;
}

bool
TestSoftwareFallbackDeniedUnderDefaultAndStagingPoliciesAllowedOnlyForDiagnostic()
{
    static constexpr const char* kTestName =
        "SoftwareFallbackDeniedUnderDefaultAndStagingPoliciesAllowedOnlyForDiagnostic";

    const AdapterIdentity adapter = MakeMockAdapter(0x8086U, 0x1234U, 50, 0, "DisplayOnly");
    const std::vector<EncoderBackendCapability> caps = {
        MakeMockCap(EncoderBackendKind::MediaFoundationHardware, VideoCodec::H264, adapter, true, false),
    };

    VideoEncoderConfig cfg{};
    cfg.Codec = VideoCodec::H264;
    cfg.FallbackPolicy = EncoderFallbackPolicy::StrictHardwareSameAdapter;
    ASSERT_TRUE(!SelectVideoEncoderFromCapabilities(caps, adapter, cfg).Selected);

    cfg.FallbackPolicy = EncoderFallbackPolicy::AllowCrossAdapterStaging;
    ASSERT_TRUE(!SelectVideoEncoderFromCapabilities(caps, adapter, cfg).Selected);

    cfg.FallbackPolicy = EncoderFallbackPolicy::AllowSoftwareDiagnostic;
    const EncoderSelectionResult diagSel = SelectVideoEncoderFromCapabilities(caps, adapter, cfg);
    ASSERT_TRUE(diagSel.Selected);
    ASSERT_TRUE(diagSel.UsesSoftwareFallback);
    return true;
}

bool
TestHevcSelectedOnlyWhenExplicitlyRequestedAndAvailable()
{
    static constexpr const char* kTestName = "HevcSelectedOnlyWhenExplicitlyRequestedAndAvailable";
    const AdapterIdentity intel = MakeMockAdapter(0x8086U, 0xA7A0U, 303, 0, "Intel Iris Xe");

    const std::vector<EncoderBackendCapability> caps = {
        MakeMockCap(EncoderBackendKind::MediaFoundationHardware, VideoCodec::H264, intel, true, true),
        MakeMockCap(EncoderBackendKind::MediaFoundationHardware, VideoCodec::Hevc, intel, true, true),
    };

    VideoEncoderConfig h264Cfg{};
    h264Cfg.Codec = VideoCodec::H264;
    const EncoderSelectionResult selH264 = SelectVideoEncoderFromCapabilities(caps, intel, h264Cfg);
    ASSERT_TRUE(selH264.Selected);
    ASSERT_TRUE(selH264.Codec == VideoCodec::H264);

    VideoEncoderConfig hevcCfg{};
    hevcCfg.Codec = VideoCodec::Hevc;
    const EncoderSelectionResult selHevc = SelectVideoEncoderFromCapabilities(caps, intel, hevcCfg);
    ASSERT_TRUE(selHevc.Selected);
    ASSERT_TRUE(selHevc.Codec == VideoCodec::Hevc);
    ASSERT_TRUE(selHevc.Backend == EncoderBackendKind::MediaFoundationHardware);
    return true;
}

bool
TestAnnexBKeyframeParserIdentifiesH264AndHevcIdrAndRejectsMalformedInputs()
{
    static constexpr const char* kTestName =
        "AnnexBKeyframeParserIdentifiesH264AndHevcIdrAndRejectsMalformedInputs";

    const uint8_t h264SpsIdr[] = {0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00, 0x00, 0x01, 0x65, 0x88};
    const uint8_t h264PFrame[] = {0x00, 0x00, 0x00, 0x01, 0x41, 0x9A};
    const uint8_t hevcIdr[] = {0x00, 0x00, 0x00, 0x01, 0x26, 0x01, 0xAF}; // NAL type 19 ((0x26>>1)&0x3F == 19)
    const uint8_t hevcTrail[] = {0x00, 0x00, 0x01, 0x02, 0x01, 0xAA};     // NAL type 1
    const uint8_t truncated[] = {0x00, 0x00, 0x01};

    ASSERT_TRUE(IsH264OrHevcKeyFrameAnnexB(VideoCodec::H264, h264SpsIdr, sizeof(h264SpsIdr)));
    ASSERT_TRUE(!IsH264OrHevcKeyFrameAnnexB(VideoCodec::H264, h264PFrame, sizeof(h264PFrame)));
    ASSERT_TRUE(IsH264OrHevcKeyFrameAnnexB(VideoCodec::Hevc, hevcIdr, sizeof(hevcIdr)));
    ASSERT_TRUE(!IsH264OrHevcKeyFrameAnnexB(VideoCodec::Hevc, hevcTrail, sizeof(hevcTrail)));
    ASSERT_TRUE(!IsH264OrHevcKeyFrameAnnexB(VideoCodec::H264, truncated, sizeof(truncated)));
    ASSERT_TRUE(!IsH264OrHevcKeyFrameAnnexB(VideoCodec::H264, nullptr, 16));
    return true;
}

class MockFaultHooks final : public IMfEncoderTestHooks
{
public:
    HRESULT BitrateHr{S_OK};
    HRESULT DeviceRemovedHr{S_OK};

    HRESULT OnBeforeBitrateUpdate(uint32_t) noexcept override { return BitrateHr; }
    HRESULT OnCheckDeviceRemoved() noexcept override { return DeviceRemovedHr; }
};

bool
TestMfHardwareEncoderLifecycleBitrateClampingAndHookedFaultTransitions()
{
    static constexpr const char* kTestName =
        "MfHardwareEncoderLifecycleBitrateClampingAndHookedFaultTransitions";

    ASSERT_TRUE(MfHardwareVideoEncoder::ClampBitrateBps(1000U) == 1000000U);
    ASSERT_TRUE(MfHardwareVideoEncoder::ClampBitrateBps(15000000U) == 15000000U);
    ASSERT_TRUE(MfHardwareVideoEncoder::ClampBitrateBps(500000000U) == 100000000U);

    MfHardwareVideoEncoder enc;
    ASSERT_TRUE(enc.GetBackendKind() == EncoderBackendKind::MediaFoundationHardware);

    VideoEncoderConfig badCfg{};
    badCfg.Width = 1921U; // Odd dimension invalid for NV12
    badCfg.Height = 1080U;
    ASSERT_TRUE(enc.Initialize(nullptr, nullptr, badCfg) == E_INVALIDARG);
    ASSERT_TRUE(enc.EncodeGpuTexture(nullptr, 1ULL, 1U, 0ULL, 0ULL, 10000000ULL) == E_NOT_VALID_STATE);
    ASSERT_TRUE(enc.SetTargetBitrateBps(8000000U) == E_NOT_VALID_STATE);

    MockFaultHooks hooks;
    hooks.BitrateHr = E_ACCESSDENIED;
    enc.SetTestHooks(&hooks);
    ASSERT_TRUE(enc.SetTargetBitrateBps(8000000U) == E_ACCESSDENIED);
    const VideoEncoderMetricsSnapshot snap = enc.GetMetricsSnapshot();
    ASSERT_TRUE(snap.DynamicBitrateChangesFailed == 2ULL);

    enc.RequestForceIdr();
    ASSERT_TRUE(enc.GetMetricsSnapshot().ForceIdrRequests == 1ULL);

    enc.Shutdown();
    enc.Shutdown(); // Idempotent shutdown
    ASSERT_TRUE(!enc.GetMetricsSnapshot().Initialized);
    return true;
}

bool
TestTelemetryHonestySeparatesHardwareGpuOnlyZeroCopyAndFallbackFlags()
{
    static constexpr const char* kTestName =
        "TelemetryHonestySeparatesHardwareGpuOnlyZeroCopyAndFallbackFlags";

    MfHardwareVideoEncoder mfEnc;
    const VideoEncoderMetricsSnapshot mfSnap = mfEnc.GetMetricsSnapshot();
    ASSERT_TRUE(!mfSnap.HardwareEncoded);
    ASSERT_TRUE(!mfSnap.GpuOnlyTransfer);
    ASSERT_TRUE(!mfSnap.ZeroCopyInput);
    ASSERT_TRUE(!mfSnap.CrossAdapterStagingUsed);
    ASSERT_TRUE(!mfSnap.SoftwareFallbackUsed);

    NvencH264Encoder rawNvenc;
    NvencVideoEncoderAdapter nvAdapter(rawNvenc);
    const VideoEncoderMetricsSnapshot nvSnap = nvAdapter.GetMetricsSnapshot();
    ASSERT_TRUE(nvSnap.ActiveBackend == EncoderBackendKind::Nvenc);
    ASSERT_TRUE(!nvSnap.HardwareEncoded);
    ASSERT_TRUE(!nvSnap.ZeroCopyInput);
    ASSERT_TRUE(!nvSnap.SoftwareFallbackUsed);
    return true;
}

bool
RunRealGpuTests(uint32_t soakFrames)
{
    static constexpr const char* kTestName = "RealGpuMfHardwareEncoder";
    std::printf("[INFO] Running real-GPU MF Hardware MFT validation...\n");

    ComPtr<ID3D11Device> device;
    ComPtr<ID3D11DeviceContext> context;
    const D3D_FEATURE_LEVEL levels[] = {D3D_FEATURE_LEVEL_11_1, D3D_FEATURE_LEVEL_11_0};
    D3D_FEATURE_LEVEL level = D3D_FEATURE_LEVEL_11_0;
    HRESULT hr = D3D11CreateDevice(
        nullptr,
        D3D_DRIVER_TYPE_HARDWARE,
        nullptr,
        D3D11_CREATE_DEVICE_BGRA_SUPPORT | D3D11_CREATE_DEVICE_VIDEO_SUPPORT,
        levels,
        ARRAYSIZE(levels),
        D3D11_SDK_VERSION,
        &device,
        &level,
        &context);
    if (FAILED(hr) || device == nullptr || context == nullptr)
    {
        std::fprintf(stderr, "[BLOCKED_BY_ENVIRONMENT] D3D11 hardware device unavailable (hr=0x%08lX).\n",
                     static_cast<unsigned long>(hr));
        return false;
    }

    AdapterIdentity adapter{};
    ASSERT_TRUE(SUCCEEDED(QueryDeviceAdapterIdentity(device.Get(), adapter)));
    const auto caps = DiscoverWindowsEncoderCapabilities(device.Get());
    bool foundMfH264 = false;
    bool foundMfHevc = false;
    for (const auto& c : caps)
    {
        std::printf("[GPU-CAP] backend=%s codec=%s avail=%u hw=%u name=%s reason=%s\n",
                    EncoderBackendKindToString(c.Backend),
                    VideoCodecToString(c.Codec),
                    c.Available ? 1U : 0U,
                    c.HardwareAccelerated ? 1U : 0U,
                    c.FriendlyName.c_str(),
                    c.UnavailabilityReason.c_str());
        if (c.Backend == EncoderBackendKind::MediaFoundationHardware && c.Codec == VideoCodec::H264 && c.Available)
        {
            foundMfH264 = true;
        }
        if (c.Backend == EncoderBackendKind::MediaFoundationHardware && c.Codec == VideoCodec::Hevc && c.Available)
        {
            foundMfHevc = true;
        }
    }
    ASSERT_TRUE(foundMfH264);

    constexpr uint32_t kWidth = 1920U;
    constexpr uint32_t kHeight = 1080U;
    constexpr uint32_t kFps = 60U;
    const uint32_t kFrames = (soakFrames >= 60U) ? soakFrames : 60U;

    VideoEncoderConfig cfg{};
    cfg.Width = kWidth;
    cfg.Height = kHeight;
    cfg.TargetFps = kFps;
    cfg.BitrateBps = 15000000U;
    cfg.MaxBitrateBps = 20000000U;
    cfg.GopLength = 60U;
    cfg.Codec = VideoCodec::H264;
    cfg.RequestedBackend = EncoderBackendKind::MediaFoundationHardware;
    cfg.FallbackPolicy = EncoderFallbackPolicy::StrictHardwareSameAdapter;

    EncoderSelectionResult sel{};
    HRESULT initHr = S_OK;
    std::unique_ptr<lumabridge::host::IVideoEncoder> encoder =
        CreateAndInitializeVideoEncoder(device.Get(), context.Get(), cfg, &sel, &initHr);
    ASSERT_TRUE(encoder != nullptr);
    ASSERT_TRUE(sel.Selected && sel.Backend == EncoderBackendKind::MediaFoundationHardware);

    D3D11_TEXTURE2D_DESC texDesc{};
    texDesc.Width = kWidth;
    texDesc.Height = kHeight;
    texDesc.MipLevels = 1U;
    texDesc.ArraySize = 1U;
    texDesc.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
    texDesc.SampleDesc.Count = 1U;
    texDesc.Usage = D3D11_USAGE_DEFAULT;
    texDesc.BindFlags = D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE;

    ComPtr<ID3D11Texture2D> gpuTex;
    ASSERT_TRUE(SUCCEEDED(device->CreateTexture2D(&texDesc, nullptr, &gpuTex)) && gpuTex != nullptr);
    ComPtr<ID3D11RenderTargetView> rtv;
    ASSERT_TRUE(SUCCEEDED(device->CreateRenderTargetView(gpuTex.Get(), nullptr, &rtv)) && rtv != nullptr);

    H264StreamValidationSession validator;
    validator.Configure(true, kFps, false, 25.0);
    ASSERT_TRUE(SUCCEEDED(validator.PrewarmDecoder(kWidth, kHeight, kFps)));

    for (uint32_t i = 0U; i < kFrames; ++i)
    {
        const float t = static_cast<float>(i) / static_cast<float>(kFrames);
        const FLOAT color[4] = {0.15f + 0.6f * t, 0.35f, 0.85f - 0.5f * t, 1.0f};
        context->ClearRenderTargetView(rtv.Get(), color);

        if (i == (kFrames / 3U))
        {
            ASSERT_TRUE(SUCCEEDED(encoder->SetTargetBitrateBps(8000000U)));
        }
        if (i == ((kFrames * 2U) / 3U))
        {
            ASSERT_TRUE(SUCCEEDED(encoder->SetTargetBitrateBps(12000000U)));
            encoder->RequestForceIdr();
        }

        LARGE_INTEGER qpc{};
        (void)QueryPerformanceCounter(&qpc);
        ASSERT_TRUE(SUCCEEDED(encoder->EncodeGpuTexture(
            gpuTex.Get(),
            i + 1ULL,
            i + 1U,
            static_cast<uint64_t>(qpc.QuadPart),
            static_cast<uint64_t>(qpc.QuadPart),
            10000000ULL)));

        EncodedFramePacket pkt{};
        while (encoder->TryPopEncodedFrame(pkt))
        {
            validator.SubmitPacket(pkt);
        }
    }

    if (auto* mfEncPtr = dynamic_cast<MfHardwareVideoEncoder*>(encoder.get()))
    {
        (void)mfEncPtr->FlushAndDrain(250U);
    }
    EncodedFramePacket tailPkt{};
    while (encoder->TryPopEncodedFrame(tailPkt))
    {
        validator.SubmitPacket(tailPkt);
    }

    validator.Finish();
    const H264ValidationSummary decSummary = validator.GetSummary();
    const VideoEncoderMetricsSnapshot encSnap = encoder->GetMetricsSnapshot();

    validator.Shutdown();
    encoder->Shutdown();
    encoder->Shutdown();

    std::printf(
        "[GPU-MFHW-H264] adapter=\"%s\" vendor=0x%04X luidMatch=%u hwUrl=%u d3d11Aware=%u encoded=%llu/%u keys=%llu decoded=%llu idr=%llu "
        "fps=%.2f obsBps=%llu qPeak=%llu qDrops=%llu encAvgUs=%llu encP50Us=%llu encP95Us=%llu encP99Us=%llu hw=%u gpuOnly=%u zeroCopy=%u swFallback=%u\n",
        encSnap.Adapter.Description.c_str(),
        encSnap.Adapter.VendorId,
        encSnap.AdapterLuidMatched ? 1U : 0U,
        encSnap.HardwareUrlPresent ? 1U : 0U,
        encSnap.D3d11AwareVerified ? 1U : 0U,
        static_cast<unsigned long long>(encSnap.FramesEncoded),
        kFrames,
        static_cast<unsigned long long>(encSnap.KeyFramesEncoded),
        static_cast<unsigned long long>(decSummary.FramesDecoded),
        static_cast<unsigned long long>(decSummary.IdrCount),
        encSnap.EncoderOutputFps,
        static_cast<unsigned long long>(encSnap.ObservedBitrateBps),
        static_cast<unsigned long long>(encSnap.EncodedQueuePeakDepth),
        static_cast<unsigned long long>(encSnap.EncodedQueueDrops),
        static_cast<unsigned long long>(encSnap.EncodeLatencyUs.AvgUs),
        static_cast<unsigned long long>(encSnap.EncodeLatencyUs.P50Us),
        static_cast<unsigned long long>(encSnap.EncodeLatencyUs.P95Us),
        static_cast<unsigned long long>(encSnap.EncodeLatencyUs.P99Us),
        encSnap.HardwareEncoded ? 1U : 0U,
        encSnap.GpuOnlyTransfer ? 1U : 0U,
        encSnap.ZeroCopyInput ? 1U : 0U,
        encSnap.SoftwareFallbackUsed ? 1U : 0U);

    ASSERT_TRUE(encSnap.HardwareEncoded);
    ASSERT_TRUE(encSnap.HardwareUrlPresent || encSnap.D3d11AwareVerified);
    ASSERT_TRUE(encSnap.GpuOnlyTransfer);
    ASSERT_TRUE(!encSnap.ZeroCopyInput);
    ASSERT_TRUE(!encSnap.SoftwareFallbackUsed);
    ASSERT_TRUE(encSnap.FramesEncoded >= (kFrames - 2U));
    ASSERT_TRUE(encSnap.DynamicBitrateChangesSucceeded >= 2ULL);
    ASSERT_TRUE(decSummary.Passed);
    ASSERT_TRUE(decSummary.IdrCount >= 2ULL);
    ASSERT_TRUE(decSummary.DecodeFailures == 0ULL);
    ASSERT_TRUE(decSummary.NalParseFailures == 0ULL);

    // Optional HEVC HW MFT probe when exposed on the GPU.
    if (foundMfHevc)
    {
        VideoEncoderConfig hevcCfg = cfg;
        hevcCfg.Codec = VideoCodec::Hevc;
        hevcCfg.GopLength = 10U;
        std::unique_ptr<lumabridge::host::IVideoEncoder> hevcEnc =
            CreateAndInitializeVideoEncoder(device.Get(), context.Get(), hevcCfg, nullptr, &initHr);
        if (hevcEnc != nullptr)
        {
            uint64_t hevcKeyFrames = 0ULL;
            uint64_t hevcFrames = 0ULL;
            for (uint32_t i = 0U; i < 10U; ++i)
            {
                LARGE_INTEGER qpc{};
                (void)QueryPerformanceCounter(&qpc);
                if (SUCCEEDED(hevcEnc->EncodeGpuTexture(
                        gpuTex.Get(),
                        i + 1ULL,
                        i + 1U,
                        static_cast<uint64_t>(qpc.QuadPart),
                        static_cast<uint64_t>(qpc.QuadPart),
                        10000000ULL)))
                {
                    EncodedFramePacket hpkt{};
                    while (hevcEnc->TryPopEncodedFrame(hpkt))
                    {
                        ++hevcFrames;
                        if (IsH264OrHevcKeyFrameAnnexB(VideoCodec::Hevc, hpkt.Bitstream.data(), hpkt.Bitstream.size()))
                        {
                            ++hevcKeyFrames;
                        }
                    }
                }
            }
            Sleep(40);
            EncodedFramePacket hpkt{};
            while (hevcEnc->TryPopEncodedFrame(hpkt))
            {
                ++hevcFrames;
                if (IsH264OrHevcKeyFrameAnnexB(VideoCodec::Hevc, hpkt.Bitstream.data(), hpkt.Bitstream.size()))
                {
                    ++hevcKeyFrames;
                }
            }
            hevcEnc->Shutdown();
            std::printf("[GPU-MFHW-HEVC] encoded=%llu keyFrames=%llu\n",
                        static_cast<unsigned long long>(hevcFrames),
                        static_cast<unsigned long long>(hevcKeyFrames));
            ASSERT_TRUE(hevcFrames >= 8ULL);
            ASSERT_TRUE(hevcKeyFrames >= 1ULL);
        }
    }

    return true;
}

} // namespace

int
main(int argc, char* argv[])
{
    const HRESULT comHr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);

    bool runGpu = false;
    uint32_t soakFrames = 60U;
    for (int i = 1; i < argc; ++i)
    {
        if (std::strcmp(argv[i], "--run-gpu-tests") == 0)
        {
            runGpu = true;
        }
        else if (std::strcmp(argv[i], "--soak-frames") == 0 && (i + 1) < argc)
        {
            soakFrames = static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 10));
        }
    }

    struct TestCase
    {
        const char* Name;
        bool (*Fn)();
    };

    const TestCase cpuTests[] = {
        {"SelectsNvencFirstOnNvidiaH264AndFallsBackToSameLuidMfHwWhenNvencUnavailable",
         &TestSelectsNvencFirstOnNvidiaH264AndFallsBackToSameLuidMfHwWhenNvencUnavailable},
        {"SelectsMfHwOnAmdGpuWithoutRequiringNvenc",
         &TestSelectsMfHwOnAmdGpuWithoutRequiringNvenc},
        {"SelectsMfHwOnIntelGpuWithoutRequiringNvenc",
         &TestSelectsMfHwOnIntelGpuWithoutRequiringNvenc},
        {"ExplicitBackendRequestNeverSilentlyFallsBack",
         &TestExplicitBackendRequestNeverSilentlyFallsBack},
        {"HybridGpuLuidMismatchRejectedByStrictPolicyAndAllowedOnlyWithExplicitStaging",
         &TestHybridGpuLuidMismatchRejectedByStrictPolicyAndAllowedOnlyWithExplicitStaging},
        {"SoftwareFallbackDeniedUnderDefaultAndStagingPoliciesAllowedOnlyForDiagnostic",
         &TestSoftwareFallbackDeniedUnderDefaultAndStagingPoliciesAllowedOnlyForDiagnostic},
        {"HevcSelectedOnlyWhenExplicitlyRequestedAndAvailable",
         &TestHevcSelectedOnlyWhenExplicitlyRequestedAndAvailable},
        {"AnnexBKeyframeParserIdentifiesH264AndHevcIdrAndRejectsMalformedInputs",
         &TestAnnexBKeyframeParserIdentifiesH264AndHevcIdrAndRejectsMalformedInputs},
        {"MfHardwareEncoderLifecycleBitrateClampingAndHookedFaultTransitions",
         &TestMfHardwareEncoderLifecycleBitrateClampingAndHookedFaultTransitions},
        {"TelemetryHonestySeparatesHardwareGpuOnlyZeroCopyAndFallbackFlags",
         &TestTelemetryHonestySeparatesHardwareGpuOnlyZeroCopyAndFallbackFlags},
    };

    int passed = 0;
    const int total = static_cast<int>(sizeof(cpuTests) / sizeof(cpuTests[0]));
    for (const auto& tc : cpuTests)
    {
        if (tc.Fn())
        {
            ++passed;
            std::printf("[PASS] %s\n", tc.Name);
        }
    }

    if (runGpu)
    {
        if (RunRealGpuTests(soakFrames))
        {
            std::printf("[PASS] RealGpuMfHardwareEncoder\n");
        }
    }

    if (SUCCEEDED(comHr))
    {
        CoUninitialize();
    }

    std::printf("Summary: %d tests run, %d assertion failures.\n", total, g_failures);
    return (g_failures == 0 && passed == total) ? 0 : 1;
}
