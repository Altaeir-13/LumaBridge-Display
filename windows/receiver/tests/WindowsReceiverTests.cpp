// SPDX-License-Identifier: Apache-2.0
#include <Windows.h>
#include <d3d11.h>
#include <wrl/client.h>

#include "../src/Config.h"
#include "../src/D3d11MfVideoDecoder.h"
#include "../src/D3d11SwapChainPresenter.h"
#include "../src/ProtectedBlankRecovery.h"

#include <cstdio>
#include <cstring>
#include <vector>

using namespace lumabridge::win_rx;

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

bool
TestConfigParsesValidAndRejectsInvalidArgs()
{
    static constexpr const char* kTestName = "ConfigParsesValidAndRejectsInvalidArgs";
    wchar_t* argv[] = {
        const_cast<wchar_t*>(L"rx.exe"),
        const_cast<wchar_t*>(L"--transport"), const_cast<wchar_t*>(L"tcp-tls"),
        const_cast<wchar_t*>(L"--bind"), const_cast<wchar_t*>(L"127.0.0.1:0"),
        const_cast<wchar_t*>(L"--codec"), const_cast<wchar_t*>(L"hevc"),
        const_cast<wchar_t*>(L"--headless"),
        const_cast<wchar_t*>(L"--reconnect"),
        const_cast<wchar_t*>(L"--max-frames"), const_cast<wchar_t*>(L"120"),
    };
    ReceiverConfig cfg{};
    bool help = false;
    std::string err;
    ASSERT_TRUE(ParseReceiverArgs(static_cast<int>(sizeof(argv) / sizeof(argv[0])), argv, cfg, help, err));
    ASSERT_TRUE(!help);
    ASSERT_TRUE(cfg.Transport == "tcp-tls");
    ASSERT_TRUE(cfg.BindAddr == "127.0.0.1:0");
    ASSERT_TRUE(cfg.Codec == ReceiverCodec::Hevc);
    ASSERT_TRUE(cfg.Headless);
    ASSERT_TRUE(cfg.Reconnect);
    ASSERT_TRUE(cfg.MaxFrames == 120ULL);

    wchar_t* badArgv[] = {
        const_cast<wchar_t*>(L"rx.exe"),
        const_cast<wchar_t*>(L"--transport"), const_cast<wchar_t*>(L"udp-raw"),
    };
    ASSERT_TRUE(!ParseReceiverArgs(3, badArgv, cfg, help, err));
    return true;
}

bool
TestComputeLetterboxRectPreservesAspectRatio()
{
    static constexpr const char* kTestName = "ComputeLetterboxRectPreservesAspectRatio";
    const LetterboxRect exact = ComputeLetterboxRect(1920U, 1080U, 1920U, 1080U);
    ASSERT_TRUE(exact.Left == 0 && exact.Top == 0 && exact.Right == 1920 && exact.Bottom == 1080);

    // 16:9 source into 4:3 viewport -> letterbox top/bottom (1280x720 centered in 1280x960)
    const LetterboxRect lb = ComputeLetterboxRect(1920U, 1080U, 1280U, 960U);
    ASSERT_TRUE(lb.Left == 0 && lb.Right == 1280 && lb.Top == 120 && lb.Bottom == 840);

    // 4:3 source into 16:9 viewport -> pillarbox left/right (1440x1080 centered in 1920x1080)
    const LetterboxRect pb = ComputeLetterboxRect(1440U, 1080U, 1920U, 1080U);
    ASSERT_TRUE(pb.Top == 0 && pb.Bottom == 1080 && pb.Left == 240 && pb.Right == 1680);

    // Zero-dimension guard
    const LetterboxRect zero = ComputeLetterboxRect(0U, 0U, 1920U, 1080U);
    ASSERT_TRUE(zero.Right == 1920 && zero.Bottom == 1080);
    return true;
}

bool
TestProtectedBlankRecoveryControllerHandlesGopWraparoundAndGopZero()
{
    static constexpr const char* kTestName = "ProtectedBlankRecoveryControllerHandlesGopWraparoundAndGopZero";
    ProtectedBlankRecoveryController ctrl;
    ASSERT_TRUE(!ctrl.IsProtectedBlankActive());
    ASSERT_TRUE(ctrl.ShouldDrainOnSessionClose());

    ctrl.OnProtectedBlank();
    ASSERT_TRUE(ctrl.IsProtectedBlankActive());
    ASSERT_TRUE(!ctrl.ShouldDrainOnSessionClose());
    ASSERT_TRUE(ctrl.EvaluateIncomingPacket(false, 0U) == PacketGateAction::DropPostBlankNonIdr);
    ASSERT_TRUE(ctrl.EvaluateIncomingPacket(true, 0U) == PacketGateAction::SubmitToDecoder);

    // Keyframe accepted with 0 frames produced (decoders with 1-frame pipeline delay) -> gopId == 0 tracked!
    ASSERT_TRUE(!ctrl.OnPacketDecoded(true, 0U, true, 0U));
    ASSERT_TRUE(ctrl.State() == ProtectedBlankRecoveryState::BlankKeyframeAcceptedAwaitingImage);

    // Next P-frame in gop 0 must be submitted; P-frame in gop 1 must flush & drop.
    ASSERT_TRUE(ctrl.EvaluateIncomingPacket(false, 0U) == PacketGateAction::SubmitToDecoder);
    ASSERT_TRUE(ctrl.EvaluateIncomingPacket(false, 1U) == PacketGateAction::FlushAndDropGopMismatch);
    ASSERT_TRUE(ctrl.State() == ProtectedBlankRecoveryState::BlankAwaitingKeyframe);

    // Recover on gop 65535 -> 0 wraparound
    ASSERT_TRUE(ctrl.EvaluateIncomingPacket(true, 65535U) == PacketGateAction::SubmitToDecoder);
    ASSERT_TRUE(!ctrl.OnPacketDecoded(true, 65535U, true, 1U));
    ASSERT_TRUE(ctrl.State() == ProtectedBlankRecoveryState::Normal);
    ASSERT_TRUE(ctrl.ImagesRecovered() == 1ULL);
    return true;
}

bool
TestDecoderRejectsNullDeviceWithoutSwFallbackAndUninitCalls()
{
    static constexpr const char* kTestName = "DecoderRejectsNullDeviceWithoutSwFallbackAndUninitCalls";
    D3d11MfVideoDecoder dec;
    ASSERT_TRUE(dec.Initialize(nullptr, ReceiverCodec::H264, 1920U, 1080U, false) == E_INVALIDARG);
    ASSERT_TRUE(dec.Initialize(nullptr, ReceiverCodec::H264, 0U, 1080U, true) == E_INVALIDARG);

    std::vector<DecodedGpuFrame> frames;
    const uint8_t dummy = 0x00U;
    ASSERT_TRUE(dec.SubmitPacket(&dummy, 1U, true, frames) == E_NOT_VALID_STATE);
    ASSERT_TRUE(dec.Flush() == E_NOT_VALID_STATE);
    ASSERT_TRUE(dec.Drain(frames) == E_NOT_VALID_STATE);
    dec.Shutdown();
    dec.Shutdown();
    ASSERT_TRUE(!dec.GetMetricsSnapshot().HardwareDecodeActive);
    return true;
}

bool
TestPresenterRejectsOperationsBeforeInitializeAndIdempotentShutdown()
{
    static constexpr const char* kTestName = "PresenterRejectsOperationsBeforeInitializeAndIdempotentShutdown";
    D3d11SwapChainPresenter presenter;
    uint64_t pUs = 0ULL;
    DecodedGpuFrame f{};
    ASSERT_TRUE(presenter.PresentFrame(f, pUs) == E_NOT_VALID_STATE);
    ASSERT_TRUE(presenter.RenderProtectedBlank() == E_NOT_VALID_STATE);
    presenter.Shutdown();
    presenter.Shutdown();
    ASSERT_TRUE(!presenter.GetMetricsSnapshot().Initialized);
    return true;
}

bool
TestRealGpuD3d11VaDecoderInitialization()
{
    static constexpr const char* kTestName = "RealGpuD3d11VaDecoderInitialization";
    D3d11SwapChainPresenter presenter;
    if (FAILED(presenter.Initialize(1920U, 1080U, false, true)))
    {
        std::fprintf(stderr, "[BLOCKED_BY_ENVIRONMENT] Hardware D3D11 device unavailable.\n");
        return false;
    }
    D3d11MfVideoDecoder dec;
    ASSERT_TRUE(SUCCEEDED(dec.Initialize(presenter.GetD3d11Device(), ReceiverCodec::H264, 1920U, 1080U, false)));
    const DecoderMetricsSnapshot snap = dec.GetMetricsSnapshot();
    std::printf("[WIN-RX-GPU] decoder=\"%s\" init=%u swFallback=%u\n",
                snap.DecoderName.c_str(),
                snap.Initialized ? 1U : 0U,
                snap.SoftwareFallbackUsed ? 1U : 0U);
    ASSERT_TRUE(snap.Initialized);
    ASSERT_TRUE(!snap.SoftwareFallbackUsed);
    dec.Shutdown();
    presenter.Shutdown();
    return true;
}

} // namespace

int
main(int argc, char* argv[])
{
    const HRESULT comHr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    bool runGpu = false;
    for (int i = 1; i < argc; ++i)
    {
        if (std::strcmp(argv[i], "--run-gpu-tests") == 0)
        {
            runGpu = true;
        }
    }

    struct TestCase
    {
        const char* Name;
        bool (*Fn)();
    };
    const TestCase cpuTests[] = {
        {"ConfigParsesValidAndRejectsInvalidArgs", &TestConfigParsesValidAndRejectsInvalidArgs},
        {"ComputeLetterboxRectPreservesAspectRatio", &TestComputeLetterboxRectPreservesAspectRatio},
        {"ProtectedBlankRecoveryControllerHandlesGopWraparoundAndGopZero", &TestProtectedBlankRecoveryControllerHandlesGopWraparoundAndGopZero},
        {"DecoderRejectsNullDeviceWithoutSwFallbackAndUninitCalls", &TestDecoderRejectsNullDeviceWithoutSwFallbackAndUninitCalls},
        {"PresenterRejectsOperationsBeforeInitializeAndIdempotentShutdown", &TestPresenterRejectsOperationsBeforeInitializeAndIdempotentShutdown},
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
        if (TestRealGpuD3d11VaDecoderInitialization())
        {
            std::printf("[PASS] RealGpuD3d11VaDecoderInitialization\n");
        }
    }
    if (SUCCEEDED(comHr))
    {
        CoUninitialize();
    }
    std::printf("Summary: %d tests run, %d assertion failures.\n", total, g_failures);
    return (g_failures == 0 && passed == total) ? 0 : 1;
}
