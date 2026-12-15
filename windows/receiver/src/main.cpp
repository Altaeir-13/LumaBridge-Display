// SPDX-License-Identifier: Apache-2.0
#include "Config.h"
#include "D3d11MfVideoDecoder.h"
#include "D3d11SwapChainPresenter.h"
#include "ProtectedBlankRecovery.h"
#include "lumabridge_ffi.h"

#include <Windows.h>
#include <io.h>
#include <objbase.h>

#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

namespace {

std::atomic<bool> g_StopRequested{false};

BOOL WINAPI
ConsoleCtrlHandler(DWORD ctrlType) noexcept
{
    if (ctrlType == CTRL_C_EVENT || ctrlType == CTRL_BREAK_EVENT || ctrlType == CTRL_CLOSE_EVENT)
    {
        g_StopRequested.store(true, std::memory_order_release);
        return TRUE;
    }
    return FALSE;
}

template <typename T>
LbAbiHeader
MakeAbiHeader() noexcept
{
    LbAbiHeader hdr{};
    hdr.abi_major = LB_FFI_ABI_MAJOR;
    hdr.abi_minor = LB_FFI_ABI_MINOR;
    hdr.struct_size = static_cast<uint32_t>(sizeof(T));
    hdr.reserved = 0U;
    return hdr;
}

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

uint32_t
MapTransportKind(const std::string& t) noexcept
{
    if (t == "quic-stream")
    {
        return static_cast<uint32_t>(LB_NODE_TRANSPORT_KIND_QUIC_STREAM);
    }
    if (t == "tcp-tls")
    {
        return static_cast<uint32_t>(LB_NODE_TRANSPORT_KIND_TCP_TLS);
    }
    return static_cast<uint32_t>(LB_NODE_TRANSPORT_KIND_QUIC_DATAGRAM);
}

std::string
EscapeJson(const std::string& s)
{
    std::string out;
    out.reserve(s.size() + 8U);
    for (char ch : s)
    {
        switch (ch)
        {
        case '\\':
            out += "\\\\";
            break;
        case '"':
            out += "\\\"";
            break;
        case '\n':
            out += "\\n";
            break;
        case '\r':
            out += "\\r";
            break;
        default:
            out.push_back(ch);
            break;
        }
    }
    return out;
}

extern "C" LbStatus
PromptLocalReceiverPairingApproval(
    void* /*userCtx*/,
    const LbPairingApprovalPrompt* prompt,
    LbPairingApprovalDecision* outDecision) noexcept
{
    if (prompt == nullptr || outDecision == nullptr)
    {
        return LB_STATUS_INVALID_ARGUMENT;
    }
    *outDecision = LbPairingApprovalDecision{};
    outDecision->abi = MakeAbiHeader<LbPairingApprovalDecision>();
    outDecision->pairing_attempt_id = prompt->pairing_attempt_id;
    std::memcpy(
        outDecision->peer_device_id_hex,
        prompt->peer_device_id_hex,
        sizeof(outDecision->peer_device_id_hex));

    const char* modeLabel = (prompt->auth_mode == static_cast<uint32_t>(LB_PAIRING_AUTH_MODE_QR)) ? "QR" : "PIN";
    std::fprintf(
        stderr,
        "[LB-PAIRING] Local consent required: attempt=%llu peer_id=%s fingerprint=%s untrusted_name=%s mode=%s\n",
        static_cast<unsigned long long>(prompt->pairing_attempt_id),
        reinterpret_cast<const char*>(prompt->peer_device_id_hex),
        reinterpret_cast<const char*>(prompt->cert_fingerprint_hex),
        reinterpret_cast<const char*>(prompt->untrusted_friendly_name_utf8),
        modeLabel);
    if (_isatty(_fileno(stdin)) == 0)
    {
        std::fprintf(stderr, "[LB-PAIRING] Non-interactive stdin without --ci-auto-approve-pairing; rejecting pairing.\n");
        return LB_STATUS_OK;
    }
    std::fprintf(stderr, "[LB-PAIRING] Approve pairing for this peer? [y/N]: ");
    std::fflush(stderr);
    char line[64]{};
    if (std::fgets(line, sizeof(line), stdin) != nullptr)
    {
        std::string ans(line);
        while (!ans.empty() && (ans.back() == '\n' || ans.back() == '\r' || ans.back() == ' ' || ans.back() == '\t'))
        {
            ans.pop_back();
        }
        for (char& ch : ans)
        {
            ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
        }
        if (ans == "y" || ans == "yes")
        {
            outDecision->approved = 1U;
            outDecision->granted_base_perms = LB_PERM_EXTEND_DISPLAY;
        }
    }
    return LB_STATUS_OK;
}

extern "C" LbStatus
CiAutoApproveReceiverPairingCallback(
    void* /*userCtx*/,
    const LbPairingApprovalPrompt* prompt,
    LbPairingApprovalDecision* outDecision) noexcept
{
    if (prompt == nullptr || outDecision == nullptr)
    {
        return LB_STATUS_INVALID_ARGUMENT;
    }
    *outDecision = LbPairingApprovalDecision{};
    outDecision->abi = MakeAbiHeader<LbPairingApprovalDecision>();
    outDecision->pairing_attempt_id = prompt->pairing_attempt_id;
    std::memcpy(
        outDecision->peer_device_id_hex,
        prompt->peer_device_id_hex,
        sizeof(outDecision->peer_device_id_hex));
    outDecision->approved = 1U;
    outDecision->granted_base_perms = LB_PERM_EXTEND_DISPLAY;
    return LB_STATUS_OK;
}

bool
WriteEndpointFile(const std::string& path, const LbReceiverEndpoints& ep)
{
    if (path.empty())
    {
        return true;
    }
    const std::string tmp = path + ".tmp";
    std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
    if (!out.is_open())
    {
        return false;
    }
    out << reinterpret_cast<const char*>(ep.pair_addr_utf8) << "|"
        << reinterpret_cast<const char*>(ep.op_addr_utf8) << "|"
        << reinterpret_cast<const char*>(ep.device_id_hex) << "|"
        << reinterpret_cast<const char*>(ep.pin_ascii) << "\n";
    out.close();
    if (!out.good())
    {
        return false;
    }
    return MoveFileExA(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING) != FALSE;
}

bool
WriteJsonReport(
    const std::string& path,
    const lumabridge::win_rx::ReceiverConfig& cfg,
    const lumabridge::win_rx::DecoderMetricsSnapshot& dec,
    const lumabridge::win_rx::PresenterMetricsSnapshot& pres,
    const std::string& coreTelemetryJson,
    int64_t leakedFfiBuffers)
{
    if (path.empty())
    {
        return true;
    }
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out.is_open())
    {
        return false;
    }
    out << "{\n"
        << "  \"platform\": \"windows\",\n"
        << "  \"transport\": \"" << EscapeJson(cfg.Transport) << "\",\n"
        << "  \"headless\": " << (cfg.Headless ? "true" : "false") << ",\n"
        << "  \"hardware_decode_active\": " << (dec.HardwareDecodeActive ? "true" : "false") << ",\n"
        << "  \"software_fallback_used\": " << (dec.SoftwareFallbackUsed ? "true" : "false") << ",\n"
        << "  \"decoder_name\": \"" << EscapeJson(dec.DecoderName) << "\",\n"
        << "  \"packets_submitted_to_decoder\": " << dec.PacketsSubmitted << ",\n"
        << "  \"frames_decoded\": " << dec.FramesDecoded << ",\n"
        << "  \"frames_presented\": " << pres.FramesPresented << ",\n"
        << "  \"decode_errors\": " << dec.DecodeErrors << ",\n"
        << "  \"decoder_drain_failures\": " << dec.DrainFailures << ",\n"
        << "  \"decoder_unresolved_pending_packets\": " << (dec.PendingPacketsSinceFlush > dec.ResidualPacketsAfterDrain ? (dec.PendingPacketsSinceFlush - dec.ResidualPacketsAfterDrain) : 0ULL) << ",\n"
        << "  \"protected_blanks_rendered\": " << pres.ProtectedBlanksRendered << ",\n"
        << "  \"device_losses_recovered\": " << pres.DeviceLossesRecovered << ",\n"
        << "  \"leaked_ffi_buffers\": " << leakedFfiBuffers << ",\n"
        << "  \"core_telemetry\": " << (coreTelemetryJson.empty() ? "null" : coreTelemetryJson) << "\n"
        << "}\n";
    return out.good();
}

} // namespace

int
wmain(int argc, wchar_t* argv[])
{
    const HRESULT comHr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    (void)SetConsoleCtrlHandler(ConsoleCtrlHandler, TRUE);

    lumabridge::win_rx::ReceiverConfig cfg{};
    bool helpRequested = false;
    std::string parseError;
    if (!lumabridge::win_rx::ParseReceiverArgs(argc, argv, cfg, helpRequested, parseError))
    {
        std::fprintf(stderr, "[WIN-RX] %s\n", parseError.c_str());
        lumabridge::win_rx::PrintReceiverUsage();
        if (SUCCEEDED(comHr)) CoUninitialize();
        return EXIT_FAILURE;
    }
    if (helpRequested)
    {
        lumabridge::win_rx::PrintReceiverUsage();
        if (SUCCEEDED(comHr)) CoUninitialize();
        return EXIT_SUCCESS;
    }

    LbGlobalResourceCounters beforeCounters{};
    beforeCounters.abi = MakeAbiHeader<LbGlobalResourceCounters>();
    (void)lb_core_get_global_resource_counters(&beforeCounters);

    lumabridge::win_rx::D3d11SwapChainPresenter presenter;
    if (FAILED(presenter.Initialize(cfg.Width, cfg.Height, cfg.Fullscreen, cfg.Headless)))
    {
        std::fprintf(stderr, "[WIN-RX] Failed initializing D3D11 SwapChain presenter.\n");
        if (SUCCEEDED(comHr)) CoUninitialize();
        return EXIT_FAILURE;
    }

    lumabridge::win_rx::D3d11MfVideoDecoder decoder;
    if (FAILED(decoder.Initialize(presenter.GetD3d11Device(), cfg.Codec, cfg.Width, cfg.Height, cfg.AllowSwFallback)))
    {
        std::fprintf(stderr, "[WIN-RX] Failed initializing D3D11VA/MF video decoder (allowSw=%u).\n", cfg.AllowSwFallback ? 1U : 0U);
        presenter.Shutdown();
        if (SUCCEEDED(comHr)) CoUninitialize();
        return EXIT_FAILURE;
    }

    LbNodeConfig nodeCfg{};
    nodeCfg.abi = MakeAbiHeader<LbNodeConfig>();
    nodeCfg.role = static_cast<uint32_t>(LB_NODE_ROLE_CONTROLLER);
    nodeCfg.transport_kind = MapTransportKind(cfg.Transport);
    nodeCfg.max_virtual_displays = 1U;
    nodeCfg.heartbeat_timeout_ms = cfg.HeartbeatTimeoutMs;
    const char* name = "Win11-Receiver";
    std::memcpy(nodeCfg.friendly_name, name, std::strlen(name));
    nodeCfg.friendly_name_len = static_cast<uint32_t>(std::strlen(name));

    LbNodeHandle* rxNode = nullptr;
    if (lb_node_create(&nodeCfg, &rxNode) != LB_STATUS_OK || rxNode == nullptr)
    {
        decoder.Shutdown();
        presenter.Shutdown();
        if (SUCCEEDED(comHr)) CoUninitialize();
        return EXIT_FAILURE;
    }

    const uint64_t qpcFreq = QueryQpcFreqSafe();
    const auto startTime = std::chrono::steady_clock::now();
    std::string lastCoreTelemetryJson;
    bool fatalError = false;
    bool durationExpired = false;

    do
    {
        LbReceiverStartConfig startCfg{};
        startCfg.abi = MakeAbiHeader<LbReceiverStartConfig>();
        startCfg.transport_kind = nodeCfg.transport_kind;
        std::memcpy(startCfg.bind_addr_utf8, cfg.BindAddr.data(), cfg.BindAddr.size());
        startCfg.bind_addr_len = static_cast<uint32_t>(cfg.BindAddr.size());
        startCfg.width = cfg.Width;
        startCfg.height = cfg.Height;
        startCfg.fps_num = cfg.Fps;
        startCfg.fps_den = 1U;
        startCfg.enable_mdns = cfg.EnableMdns ? 1U : 0U;
        startCfg.approval_cb = cfg.CiAutoApprovePairing ? &CiAutoApproveReceiverPairingCallback : &PromptLocalReceiverPairingApproval;

        LbReceiverSessionHandle* rxSess = nullptr;
        if (lb_node_receiver_start(rxNode, &startCfg, &rxSess) != LB_STATUS_OK || rxSess == nullptr)
        {
            std::fprintf(stderr, "[WIN-RX] lb_node_receiver_start failed.\n");
            fatalError = true;
            break;
        }

        LbReceiverEndpoints ep{};
        ep.abi = MakeAbiHeader<LbReceiverEndpoints>();
        if (lb_node_receiver_get_endpoints(rxSess, &ep) == LB_STATUS_OK)
        {
            if (!cfg.Quiet)
            {
                std::fprintf(
                    stderr,
                    "[WIN-RX] Listening pair=%s op=%s device_id=%s\n",
                    reinterpret_cast<const char*>(ep.pair_addr_utf8),
                    reinterpret_cast<const char*>(ep.op_addr_utf8),
                    reinterpret_cast<const char*>(ep.device_id_hex));
            }
            const bool writeOk = WriteEndpointFile(cfg.EndpointOutPath, ep);
            SecureZeroMemory(ep.pin_ascii, sizeof(ep.pin_ascii));
            if (!writeOk)
            {
                std::fprintf(stderr, "[WIN-RX] Failed writing --endpoint-out file.\n");
                (void)lb_node_receiver_stop(rxSess);
                fatalError = true;
                break;
            }
        }
        else
        {
            SecureZeroMemory(ep.pin_ascii, sizeof(ep.pin_ascii));
        }

        lumabridge::win_rx::ProtectedBlankRecoveryController blankCtrl;
        bool sessionClosed = false;

        while (!g_StopRequested.load(std::memory_order_acquire) && !sessionClosed)
        {
            bool quitWindow = false;
            if (!presenter.PumpMessages(quitWindow) || quitWindow)
            {
                g_StopRequested.store(true, std::memory_order_release);
                break;
            }
            if (cfg.MaxFrames > 0ULL && decoder.GetMetricsSnapshot().FramesDecoded >= cfg.MaxFrames)
            {
                break;
            }
            if (cfg.DurationMs > 0U)
            {
                const auto elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - startTime).count();
                if (elapsedMs >= static_cast<long long>(cfg.DurationMs))
                {
                    durationExpired = true;
                    break;
                }
            }

            LbReceiverMediaEvent evt{};
            evt.abi = MakeAbiHeader<LbReceiverMediaEvent>();
            const LbStatus pollSt = lb_node_receiver_poll_event(rxSess, 16U, &evt);
            if (pollSt != LB_STATUS_OK)
            {
                break;
            }
            if (evt.kind == static_cast<uint32_t>(LB_RECEIVER_EVENT_KIND_NONE))
            {
                continue;
            }

            if (evt.kind == static_cast<uint32_t>(LB_RECEIVER_EVENT_KIND_VIDEO_FRAME))
            {
                const bool isKeyframe = (evt.video_flags & 0x01U) != 0U;
                const auto action = blankCtrl.EvaluateIncomingPacket(isKeyframe, evt.gop_id);
                if (action == lumabridge::win_rx::PacketGateAction::DropPostBlankNonIdr)
                {
                    (void)lb_core_release_buffer(&evt.payload);
                    continue;
                }
                if (action == lumabridge::win_rx::PacketGateAction::FlushAndDropGopMismatch)
                {
                    (void)decoder.Flush();
                    (void)lb_core_release_buffer(&evt.payload);
                    continue;
                }
                if (action == lumabridge::win_rx::PacketGateAction::FlushAndSubmitKeyframe)
                {
                    (void)decoder.Flush();
                }

                std::vector<lumabridge::win_rx::DecodedGpuFrame> frames;
                const uint64_t decT0 = QueryQpcNow();
                const HRESULT decHr = decoder.SubmitPacket(evt.payload.data, evt.payload.len, isKeyframe, frames);
                const uint64_t decT1 = QueryQpcNow();
                (void)lb_core_release_buffer(&evt.payload);

                const uint64_t decUs = (decT1 > decT0) ? (((decT1 - decT0) * 1000000ULL) / qpcFreq) : 0ULL;
                const bool needFlush = blankCtrl.OnPacketDecoded(isKeyframe, evt.gop_id, SUCCEEDED(decHr), frames.size());
                if (needFlush)
                {
                    (void)decoder.Flush();
                }

                uint64_t presentUs = 0ULL;
                for (const auto& f : frames)
                {
                    const HRESULT pHr = presenter.PresentFrame(f, presentUs);
                    if (pHr == DXGI_ERROR_DEVICE_REMOVED ||
                        pHr == DXGI_ERROR_DEVICE_RESET ||
                        pHr == DXGI_ERROR_DEVICE_HUNG ||
                        pHr == DXGI_ERROR_DRIVER_INTERNAL_ERROR)
                    {
                        if (SUCCEEDED(presenter.RecoverDevice()))
                        {
                            (void)decoder.Initialize(
                                presenter.GetD3d11Device(),
                                cfg.Codec,
                                cfg.Width,
                                cfg.Height,
                                cfg.AllowSwFallback);
                        }
                        break;
                    }
                }
                if (!frames.empty())
                {
                    const uint8_t presentMeasured = cfg.Headless ? 0U : 1U;
                    (void)lb_node_receiver_record_frame_timing(rxSess, decUs, presentUs, presentMeasured);
                }
            }
            else if (evt.kind == static_cast<uint32_t>(LB_RECEIVER_EVENT_KIND_PROTECTED_BLANK))
            {
                blankCtrl.OnProtectedBlank();
                (void)decoder.Flush();
                (void)presenter.RenderProtectedBlank();
            }
            else if (evt.kind == static_cast<uint32_t>(LB_RECEIVER_EVENT_KIND_SESSION_CLOSED))
            {
                sessionClosed = true;
            }
        }

        if (blankCtrl.ShouldDrainOnSessionClose())
        {
            std::vector<lumabridge::win_rx::DecodedGpuFrame> drainFrames;
            if (SUCCEEDED(decoder.Drain(drainFrames)))
            {
                uint64_t pUs = 0ULL;
                for (const auto& f : drainFrames)
                {
                    (void)presenter.PresentFrame(f, pUs);
                }
            }
        }

        char jsonBuf[8192]{};
        size_t jsonLen = 0U;
        if (lb_node_receiver_export_telemetry_json(
                rxSess,
                reinterpret_cast<uint8_t*>(jsonBuf),
                sizeof(jsonBuf) - 1U,
                &jsonLen) == LB_STATUS_OK &&
            jsonLen > 0U && jsonLen < sizeof(jsonBuf))
        {
            jsonBuf[jsonLen] = '\0';
            std::string candidateJson(jsonBuf, jsonLen);
            if (lastCoreTelemetryJson.empty() ||
                candidateJson.find("\"frames_delivered\": 0") == std::string::npos)
            {
                lastCoreTelemetryJson = std::move(candidateJson);
            }
        }

        (void)lb_node_receiver_stop(rxSess);
        if (cfg.Reconnect && !durationExpired && !g_StopRequested.load(std::memory_order_acquire))
        {
            (void)decoder.Flush();
            (void)presenter.RenderProtectedBlank();
            Sleep(cfg.ReconnectDelayMs);
        }
    } while (cfg.Reconnect && !durationExpired && !g_StopRequested.load(std::memory_order_acquire) &&
             (cfg.MaxFrames == 0ULL || decoder.GetMetricsSnapshot().FramesDecoded < cfg.MaxFrames));

    (void)lb_node_destroy(rxNode);
    const auto decSnap = decoder.GetMetricsSnapshot();
    const auto presSnap = presenter.GetMetricsSnapshot();
    decoder.Shutdown();
    presenter.Shutdown();

    LbGlobalResourceCounters afterCounters{};
    afterCounters.abi = MakeAbiHeader<LbGlobalResourceCounters>();
    (void)lb_core_get_global_resource_counters(&afterCounters);
    const int64_t leakedBuffers = static_cast<int64_t>(afterCounters.rust_buffers_allocated) -
                                  static_cast<int64_t>(afterCounters.rust_buffers_released);

    if (!WriteJsonReport(cfg.JsonReportPath, cfg, decSnap, presSnap, lastCoreTelemetryJson, leakedBuffers))
    {
        std::fprintf(stderr, "[WIN-RX] Failed writing --json-report.\n");
        fatalError = true;
    }

    (void)SetConsoleCtrlHandler(ConsoleCtrlHandler, FALSE);
    if (SUCCEEDED(comHr))
    {
        CoUninitialize();
    }
    return fatalError ? EXIT_FAILURE : EXIT_SUCCESS;
}
