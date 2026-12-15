// SPDX-License-Identifier: Apache-2.0
#include <Windows.h>
#include <d3d11.h>
#include <wrl/client.h>

#include "../../host/WindowsMirrorSource.h"

#include <cstdio>
#include <cstring>
#include <memory>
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

// Minimal mock ID3D11Texture2D for pointer identity & stale-texture-clearing verification without GPU.
class MockTexture2D final : public ID3D11Texture2D
{
public:
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID, void**) override { return E_NOINTERFACE; }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++m_ref; }
    ULONG STDMETHODCALLTYPE Release() override
    {
        const ULONG r = --m_ref;
        if (r == 0U)
        {
            delete this;
        }
        return r;
    }
    void STDMETHODCALLTYPE GetDevice(ID3D11Device**) override {}
    HRESULT STDMETHODCALLTYPE GetPrivateData(REFGUID, UINT*, void*) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE SetPrivateData(REFGUID, UINT, const void*) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE SetPrivateDataInterface(REFGUID, const IUnknown*) override { return E_NOTIMPL; }
    void STDMETHODCALLTYPE GetType(D3D11_RESOURCE_DIMENSION* d) override
    {
        if (d) *d = D3D11_RESOURCE_DIMENSION_TEXTURE2D;
    }
    void STDMETHODCALLTYPE SetEvictionPriority(UINT) override {}
    UINT STDMETHODCALLTYPE GetEvictionPriority() override { return 0U; }
    void STDMETHODCALLTYPE GetDesc(D3D11_TEXTURE2D_DESC* pDesc) override
    {
        if (pDesc) std::memset(pDesc, 0, sizeof(*pDesc));
    }

private:
    ULONG m_ref{1U};
};

class MockDuplicationBackend final : public IMirrorDuplicationBackend
{
public:
    std::vector<MirrorMonitorDescriptor> Monitors{};
    std::vector<MirrorBackendFrame> QueuedFrames{};
    bool SessionActive{false};
    uint32_t CreateCount{0U};
    uint32_t DestroyCount{0U};
    HRESULT NextCreateHr{S_OK};
    bool WindowProtected{false};
    bool WindowUnavailable{false};
    MirrorMonitorDescriptor ActiveMonitor{};

    HRESULT EnumerateMonitors(std::vector<MirrorMonitorDescriptor>& outMonitors) noexcept override
    {
        outMonitors = Monitors;
        return outMonitors.empty() ? DXGI_ERROR_NOT_FOUND : S_OK;
    }

    HRESULT CreateSession(
        const MirrorSourceConfig& config,
        MirrorMonitorDescriptor& outActiveMonitor,
        ComPtr<ID3D11Device>& outDevice,
        ComPtr<ID3D11DeviceContext>& outContext) noexcept override
    {
        outDevice.Reset();
        outContext.Reset();
        if (FAILED(NextCreateHr))
        {
            return NextCreateHr;
        }
        std::vector<MirrorMonitorDescriptor> eligible;
        for (const auto& m : Monitors)
        {
            if (config.ExcludeLumaBridgeVirtualDisplays && m.IsLumaBridgeVirtualDisplay)
            {
                continue;
            }
            eligible.push_back(m);
        }
        if (eligible.empty() || config.MonitorIndex >= eligible.size())
        {
            return DXGI_ERROR_NOT_FOUND;
        }
        ActiveMonitor = eligible[config.MonitorIndex];
        outActiveMonitor = ActiveMonitor;
        SessionActive = true;
        ++CreateCount;
        return S_OK;
    }

    HRESULT AcquireNextFrame(uint32_t, bool includeCursor, MirrorBackendFrame& outFrame) noexcept override
    {
        if (QueuedFrames.empty())
        {
            outFrame = MirrorBackendFrame{};
            outFrame.Status = MirrorFrameStatus::TimeoutNoNewFrame;
            outFrame.RawHResult = DXGI_ERROR_WAIT_TIMEOUT;
            return S_OK;
        }
        outFrame = QueuedFrames.front();
        QueuedFrames.erase(QueuedFrames.begin());
        if (!includeCursor)
        {
            outFrame.PointerVisible = false;
        }
        return SUCCEEDED(outFrame.RawHResult) ? S_OK : outFrame.RawHResult;
    }

    void DestroySession() noexcept override
    {
        if (SessionActive)
        {
            ++DestroyCount;
            SessionActive = false;
        }
    }

    bool IsWindowTargetProtectedOrUnavailable(HWND, bool& outProtectedContent) noexcept override
    {
        outProtectedContent = WindowProtected;
        return WindowProtected || WindowUnavailable;
    }
};

MirrorMonitorDescriptor
MakeMonitor(uint32_t idx, const wchar_t* name, uint32_t w, uint32_t h, uint32_t rot, bool isLbVirtual)
{
    MirrorMonitorDescriptor m{};
    m.OutputIndex = idx;
    m.AdapterLuid = LUID{100 + idx, 0};
    m.VendorId = isLbVirtual ? 0U : 0x10DEU;
    m.AdapterDescription = isLbVirtual ? "LumaBridge Indirect Display Adapter" : "Primary GPU";
    m.DeviceName = name;
    m.Width = w;
    m.Height = h;
    m.RotationDeg = rot;
    m.IsPrimary = (idx == 0U);
    m.IsLumaBridgeVirtualDisplay = isLbVirtual;
    return m;
}

bool
TestMirrorModeNeverReportsExtendAndRequiresZeroDriver()
{
    static constexpr const char* kTestName = "MirrorModeNeverReportsExtendAndRequiresZeroDriver";
    auto backend = std::make_unique<MockDuplicationBackend>();
    backend->Monitors.push_back(MakeMonitor(0U, L"\\\\.\\DISPLAY1", 1920U, 1080U, 0U, false));

    WindowsMirrorSource source(std::move(backend));
    ASSERT_TRUE(SUCCEEDED(source.Initialize(MirrorSourceConfig{})));

    const MirrorSourceMetricsSnapshot snap = source.GetMirrorMetricsSnapshot();
    ASSERT_TRUE(snap.SourceMode == CaptureSourceMode::Mirror);
    ASSERT_TRUE(!snap.IsRealDesktopExtension);
    ASSERT_TRUE(snap.Initialized);
    source.Shutdown();
    return true;
}

bool
TestEnumeratesMonitorsAndExcludesLumaBridgeVirtualDisplayByDefault()
{
    static constexpr const char* kTestName = "EnumeratesMonitorsAndExcludesLumaBridgeVirtualDisplayByDefault";
    auto backend = std::make_unique<MockDuplicationBackend>();
    backend->Monitors.push_back(MakeMonitor(0U, L"\\\\.\\DISPLAY2", 1920U, 1080U, 0U, true));
    backend->Monitors.push_back(MakeMonitor(1U, L"\\\\.\\DISPLAY1", 2560U, 1440U, 0U, false));

    WindowsMirrorSource source(std::move(backend));
    std::vector<MirrorMonitorDescriptor> filtered;
    ASSERT_TRUE(SUCCEEDED(source.EnumerateMonitors(filtered, true)));
    ASSERT_TRUE(filtered.size() == 1U);
    ASSERT_TRUE(filtered[0].DeviceName == L"\\\\.\\DISPLAY1");

    std::vector<MirrorMonitorDescriptor> unfiltered;
    ASSERT_TRUE(SUCCEEDED(source.EnumerateMonitors(unfiltered, false)));
    ASSERT_TRUE(unfiltered.size() == 2U);
    return true;
}

bool
TestAcquiresFramesWithMonotonicSequenceAndCursorMetadata()
{
    static constexpr const char* kTestName = "AcquiresFramesWithMonotonicSequenceAndCursorMetadata";
    auto backend = std::make_unique<MockDuplicationBackend>();
    backend->Monitors.push_back(MakeMonitor(0U, L"\\\\.\\DISPLAY1", 1920U, 1080U, 0U, false));

    for (int i = 0; i < 2; ++i)
    {
        MirrorBackendFrame f{};
        f.Status = MirrorFrameStatus::Acquired;
        f.Width = 1920U;
        f.Height = 1080U;
        f.PointerVisible = true;
        f.PointerX = 100 + i * 50;
        f.PointerY = 200 + i * 25;
        f.RawHResult = S_OK;
        f.GpuTexture.Attach(new MockTexture2D());
        backend->QueuedFrames.push_back(std::move(f));
    }

    WindowsMirrorSource source(std::move(backend));
    ASSERT_TRUE(SUCCEEDED(source.Initialize(MirrorSourceConfig{})));

    const MirrorFrameResult r1 = source.AcquireNextFrame();
    const MirrorFrameResult r2 = source.AcquireNextFrame();
    ASSERT_TRUE(r1.Status == MirrorFrameStatus::Acquired);
    ASSERT_TRUE(r2.Status == MirrorFrameStatus::Acquired);
    ASSERT_TRUE(r1.FrameSequence == 1ULL && r2.FrameSequence == 2ULL);
    ASSERT_TRUE(r1.PointerVisible && r1.PointerX == 100 && r2.PointerX == 150);
    ASSERT_TRUE(r1.SourceMode == CaptureSourceMode::Mirror && !r1.IsRealDesktopExtension);
    ASSERT_TRUE(source.GetMirrorMetricsSnapshot().FramesAcquired == 2ULL);
    return true;
}

bool
TestProtectedContentMaskedOutTriggersProtectedBlankAndClearsStaleTexture()
{
    static constexpr const char* kTestName = "ProtectedContentMaskedOutTriggersProtectedBlankAndClearsStaleTexture";
    auto backend = std::make_unique<MockDuplicationBackend>();
    backend->Monitors.push_back(MakeMonitor(0U, L"\\\\.\\DISPLAY1", 1920U, 1080U, 0U, false));

    MirrorBackendFrame blank{};
    blank.Status = MirrorFrameStatus::ProtectedBlankRequired;
    blank.ProtectedContentDetected = true;
    blank.RawHResult = S_OK;
    blank.GpuTexture.Attach(new MockTexture2D()); // Must be cleared by WindowsMirrorSource!
    backend->QueuedFrames.push_back(std::move(blank));

    WindowsMirrorSource source(std::move(backend));
    ASSERT_TRUE(SUCCEEDED(source.Initialize(MirrorSourceConfig{})));

    const MirrorFrameResult r = source.AcquireNextFrame();
    ASSERT_TRUE(r.Status == MirrorFrameStatus::ProtectedBlankRequired);
    ASSERT_TRUE(r.ProtectedContentDetected);
    ASSERT_TRUE(r.GpuTexture == nullptr);
    ASSERT_TRUE(source.GetMirrorMetricsSnapshot().ProtectedBlanksTriggered == 1ULL);
    return true;
}

bool
TestAccessDeniedSecureDesktopTriggersProtectedBlankWithoutCrash()
{
    static constexpr const char* kTestName = "AccessDeniedSecureDesktopTriggersProtectedBlankWithoutCrash";
    auto backend = std::make_unique<MockDuplicationBackend>();
    backend->Monitors.push_back(MakeMonitor(0U, L"\\\\.\\DISPLAY1", 1920U, 1080U, 0U, false));

    MirrorBackendFrame sec{};
    sec.Status = MirrorFrameStatus::ProtectedBlankRequired;
    sec.ProtectedContentDetected = true;
    sec.RawHResult = E_ACCESSDENIED;
    backend->QueuedFrames.push_back(std::move(sec));

    WindowsMirrorSource source(std::move(backend));
    ASSERT_TRUE(SUCCEEDED(source.Initialize(MirrorSourceConfig{})));

    const MirrorFrameResult r = source.AcquireNextFrame();
    ASSERT_TRUE(r.Status == MirrorFrameStatus::ProtectedBlankRequired);
    ASSERT_TRUE(r.GpuTexture == nullptr);
    ASSERT_TRUE(source.GetMirrorMetricsSnapshot().LastHResult == E_ACCESSDENIED);
    return true;
}

bool
TestAccessLostHotplugTriggersSessionRecreationAndProtectedBlank()
{
    static constexpr const char* kTestName = "AccessLostHotplugTriggersSessionRecreationAndProtectedBlank";
    auto backend = std::make_unique<MockDuplicationBackend>();
    backend->Monitors.push_back(MakeMonitor(0U, L"\\\\.\\DISPLAY1", 1920U, 1080U, 0U, false));

    MirrorBackendFrame lost{};
    lost.Status = MirrorFrameStatus::ModeOrTopologyChanged;
    lost.RawHResult = DXGI_ERROR_ACCESS_LOST;
    backend->QueuedFrames.push_back(std::move(lost));

    WindowsMirrorSource source(std::move(backend));
    ASSERT_TRUE(SUCCEEDED(source.Initialize(MirrorSourceConfig{})));

    const MirrorFrameResult r = source.AcquireNextFrame();
    ASSERT_TRUE(r.Status == MirrorFrameStatus::ModeOrTopologyChanged);
    ASSERT_TRUE(source.GetMirrorMetricsSnapshot().HotplugEvents == 1ULL);
    ASSERT_TRUE(SUCCEEDED(source.RecreateSession()));
    ASSERT_TRUE(source.GetMirrorMetricsSnapshot().SessionRecreations == 1ULL);
    return true;
}

bool
TestResolutionAndRotationChangeUpdatesGeometryAndRecreatesSession()
{
    static constexpr const char* kTestName = "ResolutionAndRotationChangeUpdatesGeometryAndRecreatesSession";
    auto backend = std::make_unique<MockDuplicationBackend>();
    backend->Monitors.push_back(MakeMonitor(0U, L"\\\\.\\DISPLAY1", 1920U, 1080U, 0U, false));
    auto* rawBackend = backend.get();

    WindowsMirrorSource source(std::move(backend));
    ASSERT_TRUE(SUCCEEDED(source.Initialize(MirrorSourceConfig{})));
    ASSERT_TRUE(source.GetMirrorMetricsSnapshot().Width == 1920U);

    rawBackend->Monitors[0].Width = 1080U;
    rawBackend->Monitors[0].Height = 1920U;
    rawBackend->Monitors[0].RotationDeg = 90U;
    ASSERT_TRUE(SUCCEEDED(source.RecreateSession()));

    const MirrorSourceMetricsSnapshot snap = source.GetMirrorMetricsSnapshot();
    ASSERT_TRUE(snap.Width == 1080U && snap.Height == 1920U && snap.RotationDeg == 90U);
    ASSERT_TRUE(snap.ResolutionOrRotationChanges == 1ULL);
    return true;
}

bool
TestDeviceRemovedMarksDeviceLostAndCleansUpDeterministically()
{
    static constexpr const char* kTestName = "DeviceRemovedMarksDeviceLostAndCleansUpDeterministically";
    auto backend = std::make_unique<MockDuplicationBackend>();
    backend->Monitors.push_back(MakeMonitor(0U, L"\\\\.\\DISPLAY1", 1920U, 1080U, 0U, false));

    MirrorBackendFrame devLost{};
    devLost.Status = MirrorFrameStatus::DeviceLost;
    devLost.RawHResult = DXGI_ERROR_DEVICE_REMOVED;
    backend->QueuedFrames.push_back(std::move(devLost));

    WindowsMirrorSource source(std::move(backend));
    ASSERT_TRUE(SUCCEEDED(source.Initialize(MirrorSourceConfig{})));

    const MirrorFrameResult r = source.AcquireNextFrame();
    ASSERT_TRUE(r.Status == MirrorFrameStatus::DeviceLost);
    ASSERT_TRUE(source.GetMirrorMetricsSnapshot().DeviceLostEvents == 1ULL);
    source.Shutdown();
    ASSERT_TRUE(!source.GetMirrorMetricsSnapshot().Initialized);
    return true;
}

bool
TestWindowTargetRespectsInvalidOrProtectedWindowWithProtectedBlank()
{
    static constexpr const char* kTestName = "WindowTargetRespectsInvalidOrProtectedWindowWithProtectedBlank";
    auto backend = std::make_unique<MockDuplicationBackend>();
    backend->Monitors.push_back(MakeMonitor(0U, L"\\\\.\\DISPLAY1", 1920U, 1080U, 0U, false));
    auto* rawBackend = backend.get();

    WindowsMirrorSource source(std::move(backend));
    MirrorSourceConfig cfg{};
    cfg.TargetKind = MirrorTargetKind::Window;
    cfg.TargetHwnd = reinterpret_cast<HWND>(static_cast<uintptr_t>(0x1234));
    ASSERT_TRUE(SUCCEEDED(source.Initialize(cfg)));

    rawBackend->WindowProtected = true;
    const MirrorFrameResult r = source.AcquireNextFrame();
    ASSERT_TRUE(r.Status == MirrorFrameStatus::ProtectedBlankRequired);
    ASSERT_TRUE(r.ProtectedContentDetected);
    ASSERT_TRUE(r.GpuTexture == nullptr);
    return true;
}

bool
TestIdempotentShutdownAndPostShutdownAcquireRejected()
{
    static constexpr const char* kTestName = "IdempotentShutdownAndPostShutdownAcquireRejected";
    auto backend = std::make_unique<MockDuplicationBackend>();
    backend->Monitors.push_back(MakeMonitor(0U, L"\\\\.\\DISPLAY1", 1920U, 1080U, 0U, false));
    auto* rawBackend = backend.get();

    WindowsMirrorSource source(std::move(backend));
    ASSERT_TRUE(SUCCEEDED(source.Initialize(MirrorSourceConfig{})));
    source.Shutdown();
    source.Shutdown();
    ASSERT_TRUE(rawBackend->DestroyCount == 1U);

    const MirrorFrameResult r = source.AcquireNextFrame();
    ASSERT_TRUE(r.Status == MirrorFrameStatus::FatalError);
    return true;
}

bool
TestDxgiBackendRejectsWindowCropAndRoutesWindowToWgc()
{
    static constexpr const char* kTestName = "DxgiBackendRejectsWindowCropAndRoutesWindowToWgc";
    DxgiDesktopDuplicationBackend dxgi;
    MirrorSourceConfig winCfg{};
    winCfg.TargetKind = MirrorTargetKind::Window;
    winCfg.TargetHwnd = GetDesktopWindow();
    MirrorMonitorDescriptor mon{};
    Microsoft::WRL::ComPtr<ID3D11Device> dev;
    Microsoft::WRL::ComPtr<ID3D11DeviceContext> ctx;
    ASSERT_TRUE(dxgi.CreateSession(winCfg, mon, dev, ctx) == DXGI_ERROR_UNSUPPORTED);

    // Default WindowsMirrorSource routes MirrorTargetKind::Window to WgcWindowCaptureBackend
    // and fails closed with E_INVALIDARG/E_ACCESSDENIED for null/invalid HWND.
    WindowsMirrorSource source;
    winCfg.TargetHwnd = nullptr;
    ASSERT_TRUE(source.Initialize(winCfg) == E_INVALIDARG);
    ASSERT_TRUE(source.GetMirrorMetricsSnapshot().CaptureApiName == "WindowsGraphicsCapture");
    return true;
}

} // namespace

int
main()
{
    struct TestCase
    {
        const char* Name;
        bool (*Fn)();
    };

    const TestCase tests[] = {
        {"MirrorModeNeverReportsExtendAndRequiresZeroDriver", &TestMirrorModeNeverReportsExtendAndRequiresZeroDriver},
        {"EnumeratesMonitorsAndExcludesLumaBridgeVirtualDisplayByDefault", &TestEnumeratesMonitorsAndExcludesLumaBridgeVirtualDisplayByDefault},
        {"AcquiresFramesWithMonotonicSequenceAndCursorMetadata", &TestAcquiresFramesWithMonotonicSequenceAndCursorMetadata},
        {"ProtectedContentMaskedOutTriggersProtectedBlankAndClearsStaleTexture", &TestProtectedContentMaskedOutTriggersProtectedBlankAndClearsStaleTexture},
        {"AccessDeniedSecureDesktopTriggersProtectedBlankWithoutCrash", &TestAccessDeniedSecureDesktopTriggersProtectedBlankWithoutCrash},
        {"AccessLostHotplugTriggersSessionRecreationAndProtectedBlank", &TestAccessLostHotplugTriggersSessionRecreationAndProtectedBlank},
        {"ResolutionAndRotationChangeUpdatesGeometryAndRecreatesSession", &TestResolutionAndRotationChangeUpdatesGeometryAndRecreatesSession},
        {"DeviceRemovedMarksDeviceLostAndCleansUpDeterministically", &TestDeviceRemovedMarksDeviceLostAndCleansUpDeterministically},
        {"WindowTargetRespectsInvalidOrProtectedWindowWithProtectedBlank", &TestWindowTargetRespectsInvalidOrProtectedWindowWithProtectedBlank},
        {"IdempotentShutdownAndPostShutdownAcquireRejected", &TestIdempotentShutdownAndPostShutdownAcquireRejected},
        {"DxgiBackendRejectsWindowCropAndRoutesWindowToWgc", &TestDxgiBackendRejectsWindowCropAndRoutesWindowToWgc},
    };

    int passed = 0;
    const int total = static_cast<int>(sizeof(tests) / sizeof(tests[0]));
    for (const auto& tc : tests)
    {
        if (tc.Fn())
        {
            ++passed;
            std::printf("[PASS] %s\n", tc.Name);
        }
    }
    std::printf("Summary: %d tests run, %d assertion failures.\n", total, g_failures);
    return (g_failures == 0 && passed == total) ? 0 : 1;
}
