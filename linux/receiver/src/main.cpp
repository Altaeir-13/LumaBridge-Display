// SPDX-License-Identifier: Apache-2.0
#include "Config.h"
#include "DisplayRenderer.h"
#include "ProtectedBlankRecovery.h"
#include "VaapiH264Decoder.h"
#include "lumabridge_ffi.h"

#include <atomic>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace {

std::atomic<bool> g_StopRequested{false};

extern "C" void HandlePosixSignal(int) {
    g_StopRequested.store(true, std::memory_order_release);
}

extern "C" LbStatus PromptLocalReceiverPairingApproval(
    void* /*userCtx*/,
    const LbPairingApprovalPrompt* prompt,
    LbPairingApprovalDecision* outDecision) noexcept {
    if (prompt == nullptr || outDecision == nullptr) {
        return LB_STATUS_INVALID_ARGUMENT;
    }
    *outDecision = LbPairingApprovalDecision{};
    outDecision->abi.abi_major = LB_FFI_ABI_MAJOR;
    outDecision->abi.abi_minor = LB_FFI_ABI_MINOR;
    outDecision->abi.struct_size = static_cast<uint32_t>(sizeof(LbPairingApprovalDecision));
    outDecision->abi.reserved = 0U;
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
    if (::isatty(STDIN_FILENO) == 0) {
        std::fprintf(
            stderr,
            "[LB-PAIRING] Non-interactive stdin without --ci-auto-approve-pairing; rejecting pairing.\n");
        return LB_STATUS_OK;
    }
    std::fprintf(stderr, "[LB-PAIRING] Approve pairing for this peer? [y/N]: ");
    std::fflush(stderr);
    char line[64]{};
    if (std::fgets(line, sizeof(line), stdin) != nullptr) {
        std::string ans(line);
        while (!ans.empty() && (ans.back() == '\n' || ans.back() == '\r' || ans.back() == ' ' || ans.back() == '\t')) {
            ans.pop_back();
        }
        for (char& ch : ans) {
            ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
        }
        if (ans == "y" || ans == "yes") {
            outDecision->approved = 1U;
            outDecision->granted_base_perms = LB_PERM_EXTEND_DISPLAY;
        }
    }
    return LB_STATUS_OK;
}

extern "C" LbStatus CiAutoApproveReceiverPairingCallback(
    void* /*userCtx*/,
    const LbPairingApprovalPrompt* prompt,
    LbPairingApprovalDecision* outDecision) noexcept {
    if (prompt == nullptr || outDecision == nullptr) {
        return LB_STATUS_INVALID_ARGUMENT;
    }
    *outDecision = LbPairingApprovalDecision{};
    outDecision->abi.abi_major = LB_FFI_ABI_MAJOR;
    outDecision->abi.abi_minor = LB_FFI_ABI_MINOR;
    outDecision->abi.struct_size = static_cast<uint32_t>(sizeof(LbPairingApprovalDecision));
    outDecision->abi.reserved = 0U;
    outDecision->pairing_attempt_id = prompt->pairing_attempt_id;
    std::memcpy(
        outDecision->peer_device_id_hex,
        prompt->peer_device_id_hex,
        sizeof(outDecision->peer_device_id_hex));
    outDecision->approved = 1U;
    outDecision->granted_base_perms = LB_PERM_EXTEND_DISPLAY;
    return LB_STATUS_OK;
}

template <typename T>
LbAbiHeader MakeAbiHeader() noexcept {
    LbAbiHeader hdr{};
    hdr.abi_major = LB_FFI_ABI_MAJOR;
    hdr.abi_minor = LB_FFI_ABI_MINOR;
    hdr.struct_size = static_cast<uint32_t>(sizeof(T));
    hdr.reserved = 0U;
    return hdr;
}

void SecureScrub(void* ptr, size_t len) noexcept {
    volatile unsigned char* p = static_cast<volatile unsigned char*>(ptr);
    for (size_t i = 0U; i < len; ++i) {
        p[i] = 0U;
    }
}

uint32_t MapTransportKind(const std::string& transport) noexcept {
    if (transport == "quic-stream") {
        return static_cast<uint32_t>(LB_NODE_TRANSPORT_KIND_QUIC_STREAM);
    }
    if (transport == "tcp-tls") {
        return static_cast<uint32_t>(LB_NODE_TRANSPORT_KIND_TCP_TLS);
    }
    return static_cast<uint32_t>(LB_NODE_TRANSPORT_KIND_QUIC_DATAGRAM);
}

bool WriteTextFileAtomically(const std::string& path, const std::string& content, bool restrictPerms) {
    const std::string tmpPath = path + ".tmp";
    const mode_t mode = restrictPerms ? static_cast<mode_t>(S_IRUSR | S_IWUSR)
                                      : static_cast<mode_t>(S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH);
    const int fd = ::open(tmpPath.c_str(), O_WRONLY | O_CREAT | O_TRUNC, mode);
    if (fd < 0) {
        return false;
    }
    size_t offset = 0U;
    bool writeOk = true;
    while (offset < content.size()) {
        const ssize_t n = ::write(fd, content.data() + offset, content.size() - offset);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            writeOk = false;
            break;
        }
        offset += static_cast<size_t>(n);
    }
    if (writeOk && restrictPerms) {
        (void)::fchmod(fd, S_IRUSR | S_IWUSR);
    }
    (void)::fsync(fd);
    if (::close(fd) != 0) {
        writeOk = false;
    }
    if (!writeOk) {
        (void)::unlink(tmpPath.c_str());
        return false;
    }
    return std::rename(tmpPath.c_str(), path.c_str()) == 0;
}

} // namespace

int main(int argc, char** argv) {
    using namespace lumabridge::linux_rx;

    std::signal(SIGINT, HandlePosixSignal);
    std::signal(SIGTERM, HandlePosixSignal);

    ReceiverConfig cfg{};
    bool showHelp = false;
    std::string err{};
    if (!ParseReceiverCliArgs(argc, argv, cfg, showHelp, err)) {
        std::fprintf(stderr, "[LB-LINUX-RX] Argument error: %s\n", err.c_str());
        return 2;
    }
    if (showHelp) {
        PrintReceiverUsage();
        return 0;
    }

    VaapiH264Decoder decoder;
    if (!decoder.Initialize(cfg.allowSwFallback, cfg.vaapiDevice, err)) {
        std::fprintf(stderr, "[LB-LINUX-RX] Decoder init error: %s\n", err.c_str());
        return 1;
    }

    DisplayRenderer renderer;
    if (!renderer.Initialize(
            cfg.width,
            cfg.height,
            cfg.fullscreen,
            cfg.vsync,
            cfg.overlay,
            cfg.headless,
            err)) {
        std::fprintf(stderr, "[LB-LINUX-RX] Display renderer init error: %s\n", err.c_str());
        decoder.Shutdown();
        return 1;
    }

    LbNodeConfig nodeCfg{};
    nodeCfg.abi = MakeAbiHeader<LbNodeConfig>();
    nodeCfg.role = static_cast<uint32_t>(LB_NODE_ROLE_CONTROLLER);
    nodeCfg.transport_kind = MapTransportKind(cfg.transport);
    nodeCfg.max_virtual_displays = 1U;
    nodeCfg.heartbeat_timeout_ms = 8000U;
    std::memcpy(nodeCfg.friendly_name, cfg.friendlyName.data(), cfg.friendlyName.size());
    nodeCfg.friendly_name_len = static_cast<uint32_t>(cfg.friendlyName.size());

    LbNodeHandle* node = nullptr;
    if (lb_node_create(&nodeCfg, &node) != LB_STATUS_OK || node == nullptr) {
        std::fprintf(stderr, "[LB-LINUX-RX] lb_node_create failed.\n");
        renderer.Shutdown();
        decoder.Shutdown();
        return 1;
    }

    LbReceiverStartConfig startCfg{};
    startCfg.abi = MakeAbiHeader<LbReceiverStartConfig>();
    startCfg.transport_kind = nodeCfg.transport_kind;
    std::memcpy(startCfg.bind_addr_utf8, cfg.bindAddr.data(), cfg.bindAddr.size());
    startCfg.bind_addr_len = static_cast<uint32_t>(cfg.bindAddr.size());
    startCfg.width = cfg.width;
    startCfg.height = cfg.height;
    startCfg.fps_num = cfg.fps;
    startCfg.fps_den = 1U;
    startCfg.enable_mdns = cfg.enableMdns ? 1U : 0U;
    startCfg.approval_cb = cfg.ciAutoApprovePairing
                               ? &CiAutoApproveReceiverPairingCallback
                               : &PromptLocalReceiverPairingApproval;
    startCfg.approval_user_ctx = nullptr;

    LbReceiverSessionHandle* rxSess = nullptr;
    if (lb_node_receiver_start(node, &startCfg, &rxSess) != LB_STATUS_OK || rxSess == nullptr) {
        std::fprintf(stderr, "[LB-LINUX-RX] lb_node_receiver_start failed on %s.\n", cfg.bindAddr.c_str());
        (void)lb_node_destroy(node);
        renderer.Shutdown();
        decoder.Shutdown();
        return 1;
    }

    LbReceiverEndpoints ep{};
    ep.abi = MakeAbiHeader<LbReceiverEndpoints>();
    if (lb_node_receiver_get_endpoints(rxSess, &ep) != LB_STATUS_OK) {
        (void)lb_node_receiver_stop(rxSess);
        (void)lb_node_destroy(node);
        renderer.Shutdown();
        decoder.Shutdown();
        return 1;
    }

    std::string readyLine =
        std::string(reinterpret_cast<const char*>(ep.pair_addr_utf8)) + "|" +
        std::string(reinterpret_cast<const char*>(ep.op_addr_utf8)) + "|" +
        std::string(reinterpret_cast<const char*>(ep.device_id_hex)) + "|" +
        std::string(reinterpret_cast<const char*>(ep.pin_ascii));

    if (!cfg.endpointOut.empty()) {
        const bool wroteRdv = WriteTextFileAtomically(cfg.endpointOut, readyLine, true);
        SecureScrub(readyLine.data(), readyLine.size());
        SecureScrub(ep.pin_ascii, sizeof(ep.pin_ascii));
        if (!wroteRdv) {
            std::fprintf(stderr, "[LB-LINUX-RX] Failed writing --endpoint-out.\n");
            (void)lb_node_receiver_stop(rxSess);
            (void)lb_node_destroy(node);
            renderer.Shutdown();
            decoder.Shutdown();
            return 1;
        }
    } else {
        std::printf("[LB-LINUX-RX] Ready transport=%s pair=%s op=%s pin=%s device_id=%s display=%s decode=%s\n",
                    cfg.transport.c_str(),
                    reinterpret_cast<const char*>(ep.pair_addr_utf8),
                    reinterpret_cast<const char*>(ep.op_addr_utf8),
                    reinterpret_cast<const char*>(ep.pin_ascii),
                    reinterpret_cast<const char*>(ep.device_id_hex),
                    DisplayBackendName(renderer.Backend()),
                    decoder.GetStats().backendName.c_str());
        std::fflush(stdout);
        SecureScrub(readyLine.data(), readyLine.size());
        SecureScrub(ep.pin_ascii, sizeof(ep.pin_ascii));
    }

    bool quitRequested = false;
    ProtectedBlankRecoveryController blankRecovery{};
    uint64_t processedVideoFrames = 0ULL;
    uint64_t packetsReceivedFromFfi = 0ULL;
    uint64_t emptyPayloadDrops = 0ULL;
    uint64_t framesDiscardedTailAfterMaxFrames = 0ULL;
    uint64_t pendingDecodeUs = 0ULL;

    auto refreshHud = [&](HudTelemetryOverlay& hud) {
        LbNodeTelemetry tel{};
        tel.abi = MakeAbiHeader<LbNodeTelemetry>();
        (void)lb_node_receiver_get_telemetry(rxSess, &tel);

        LbReceiverQueueMetrics qm{};
        qm.abi = MakeAbiHeader<LbReceiverQueueMetrics>();
        (void)lb_node_receiver_get_queue_metrics(rxSess, &qm);

        const DecoderStats decStats = decoder.GetStats();
        hud = HudTelemetryOverlay{};
        hud.transport = cfg.transport;
        hud.displayBackend = DisplayBackendName(renderer.Backend());
        hud.decodeBackend = decStats.backendName;
        hud.width = cfg.width;
        hud.height = cfg.height;
        hud.framesDelivered = tel.frames_delivered;
        hud.framesDecoded = decStats.framesDecoded;
        hud.droppedFrames = tel.dropped_frames;
        hud.protectedBlanks = tel.protected_blanks;
        hud.clockSyncRttUs = tel.clock_sync_rtt_us;
        hud.e2eP95Us = tel.e2e_p95_us;
        hud.clockSyncAvailable = (qm.clock_sync_available != 0U);
        hud.e2eAvailable = (qm.e2e_available != 0U);
    };

    auto presentDecodedFrames = [&](std::vector<DecodedRgbaFrame>& frames,
                                    uint64_t accumulatedDecUs,
                                    HudTelemetryOverlay& hud) {
        if (frames.empty()) {
            return;
        }
        const uint8_t presMeasured =
            (renderer.Backend() == DisplayBackend::Headless) ? 0U : 1U;
        const uint64_t perFrameDecUs = accumulatedDecUs / static_cast<uint64_t>(frames.size());
        for (size_t idx = 0U; idx < frames.size(); ++idx) {
            auto& df = frames[idx];
            hud.framesDecoded = decoder.GetStats().framesDecoded;
            hud.width = df.width;
            hud.height = df.height;
            uint64_t presUs = 0ULL;
            std::string presErr{};
            if (!renderer.PresentFrame(df, hud, quitRequested, presUs, presErr)) {
                std::fprintf(stderr, "[LB-LINUX-RX] Present error: %s\n", presErr.c_str());
                quitRequested = true;
                break;
            }
            const uint64_t reportedPresUs = (presMeasured != 0U) ? presUs : 0ULL;
            const uint64_t frameDecUs = (idx == 0U)
                                            ? (perFrameDecUs + (accumulatedDecUs % static_cast<uint64_t>(frames.size())))
                                            : perFrameDecUs;
            (void)lb_node_receiver_record_frame_timing(rxSess, frameDecUs, reportedPresUs, presMeasured);
        }
    };

    while (!g_StopRequested.load(std::memory_order_acquire) && !quitRequested) {
        LbReceiverMediaEvent evt{};
        evt.abi = MakeAbiHeader<LbReceiverMediaEvent>();
        if (lb_node_receiver_poll_event(rxSess, 25U, &evt) != LB_STATUS_OK) {
            break;
        }

        if (evt.kind == static_cast<uint32_t>(LB_RECEIVER_EVENT_KIND_NONE)) {
            (void)renderer.PumpEvents(quitRequested);
            continue;
        }

        HudTelemetryOverlay hud{};
        refreshHud(hud);

        if (evt.kind == static_cast<uint32_t>(LB_RECEIVER_EVENT_KIND_SESSION_CLOSED)) {
            if (blankRecovery.ShouldDrainOnSessionClose() && !quitRequested) {
                const auto d0 = std::chrono::steady_clock::now();
                std::vector<DecodedRgbaFrame> drainedFrames{};
                std::string drainErr{};
                if (!decoder.DrainEndOfStream(drainedFrames, drainErr)) {
                    std::fprintf(stderr, "[LB-LINUX-RX] End-of-stream drain warning: %s\n", drainErr.c_str());
                }
                const auto d1 = std::chrono::steady_clock::now();
                const uint64_t drainUs = static_cast<uint64_t>(
                    std::chrono::duration_cast<std::chrono::microseconds>(d1 - d0).count());
                presentDecodedFrames(drainedFrames, pendingDecodeUs + drainUs, hud);
                pendingDecodeUs = 0ULL;
            }
            std::fprintf(stderr, "[LB-LINUX-RX] Receiver session closed; shutting down.\n");
            break;
        }
        if (evt.kind == static_cast<uint32_t>(LB_RECEIVER_EVENT_KIND_PROTECTED_BLANK)) {
            decoder.FlushForProtectedBlank();
            blankRecovery.OnProtectedBlank();
            pendingDecodeUs = 0ULL;
            std::string presErr{};
            if (!renderer.PresentProtectedBlank(hud, quitRequested, presErr)) {
                std::fprintf(stderr, "[LB-LINUX-RX] PresentProtectedBlank error: %s\n", presErr.c_str());
                break;
            }
            if (cfg.maxFrames > 0ULL && processedVideoFrames >= cfg.maxFrames) {
                break;
            }
            continue;
        }
        if (evt.kind == static_cast<uint32_t>(LB_RECEIVER_EVENT_KIND_VIDEO_FRAME)) {
            ++packetsReceivedFromFfi;
            ++processedVideoFrames;
            std::vector<uint8_t> annexb{};
            if (evt.payload.data != nullptr && evt.payload.len > 0U) {
                annexb.assign(evt.payload.data, evt.payload.data + evt.payload.len);
            }
            (void)lb_core_release_buffer(&evt.payload);

            const bool isKeyframe = (evt.video_flags & 0x01U) != 0U;
            if (annexb.empty()) {
                ++emptyPayloadDrops;
            } else {
                const PacketGateAction gateAction =
                    blankRecovery.EvaluateIncomingPacket(isKeyframe, evt.gop_id);
                if (gateAction == PacketGateAction::FlushAndDropGopMismatch) {
                    decoder.FlushForProtectedBlank();
                    pendingDecodeUs = 0ULL;
                } else if (gateAction == PacketGateAction::SubmitToDecoder ||
                           gateAction == PacketGateAction::FlushAndSubmitKeyframe) {
                    if (gateAction == PacketGateAction::FlushAndSubmitKeyframe) {
                        decoder.FlushForProtectedBlank();
                        pendingDecodeUs = 0ULL;
                    }
                    const auto d0 = std::chrono::steady_clock::now();
                    std::vector<DecodedRgbaFrame> decodedFrames{};
                    std::string decErr{};
                    const bool decodeOk =
                        decoder.DecodePacket(annexb.data(), annexb.size(), decodedFrames, decErr);
                    if (!decodeOk) {
                        std::fprintf(stderr, "[LB-LINUX-RX] Decode warning on frame %u: %s\n", evt.frame_id, decErr.c_str());
                    }
                    if (blankRecovery.OnPacketDecoded(isKeyframe, evt.gop_id, decodeOk, decodedFrames.size())) {
                        decoder.FlushForProtectedBlank();
                        pendingDecodeUs = 0ULL;
                    }
                    const auto d1 = std::chrono::steady_clock::now();
                    const uint64_t decUs = static_cast<uint64_t>(
                        std::chrono::duration_cast<std::chrono::microseconds>(d1 - d0).count());
                    pendingDecodeUs += decUs;

                    if (!decodedFrames.empty() && !blankRecovery.IsProtectedBlankActive()) {
                        presentDecodedFrames(decodedFrames, pendingDecodeUs, hud);
                        pendingDecodeUs = 0ULL;
                    }
                }
            }

            if (cfg.maxFrames > 0ULL &&
                processedVideoFrames >= cfg.maxFrames &&
                decoder.GetStats().framesDecoded > 0ULL) {
                // Bounded tail wait so trailing ProtectedBlank / SessionClose is not lost on exit.
                const auto tailDeadline =
                    std::chrono::steady_clock::now() + std::chrono::milliseconds(1000);
                while (!g_StopRequested.load(std::memory_order_acquire) &&
                       !quitRequested &&
                       std::chrono::steady_clock::now() < tailDeadline) {
                    LbReceiverMediaEvent tailEvt{};
                    tailEvt.abi = MakeAbiHeader<LbReceiverMediaEvent>();
                    if (lb_node_receiver_poll_event(rxSess, 25U, &tailEvt) != LB_STATUS_OK) {
                        break;
                    }
                    if (tailEvt.kind == static_cast<uint32_t>(LB_RECEIVER_EVENT_KIND_PROTECTED_BLANK)) {
                        decoder.FlushForProtectedBlank();
                        blankRecovery.OnProtectedBlank();
                        pendingDecodeUs = 0ULL;
                        refreshHud(hud);
                        std::string presErr{};
                        (void)renderer.PresentProtectedBlank(hud, quitRequested, presErr);
                        break;
                    }
                    if (tailEvt.kind == static_cast<uint32_t>(LB_RECEIVER_EVENT_KIND_SESSION_CLOSED)) {
                        if (blankRecovery.ShouldDrainOnSessionClose() && !quitRequested) {
                            std::vector<DecodedRgbaFrame> drainedFrames{};
                            std::string drainErr{};
                            if (decoder.DrainEndOfStream(drainedFrames, drainErr) && !drainedFrames.empty()) {
                                refreshHud(hud);
                                presentDecodedFrames(drainedFrames, pendingDecodeUs, hud);
                                pendingDecodeUs = 0ULL;
                            }
                        }
                        break;
                    }
                    if (tailEvt.kind == static_cast<uint32_t>(LB_RECEIVER_EVENT_KIND_VIDEO_FRAME)) {
                        ++framesDiscardedTailAfterMaxFrames;
                    }
                    if (tailEvt.payload.release != nullptr) {
                        (void)lb_core_release_buffer(&tailEvt.payload);
                    }
                    (void)renderer.PumpEvents(quitRequested);
                }
                break;
            }
        }
    }

    LbReceiverQueueMetrics finalQueueMetrics{};
    finalQueueMetrics.abi = MakeAbiHeader<LbReceiverQueueMetrics>();
    const LbStatus qmSt = lb_node_receiver_get_queue_metrics(rxSess, &finalQueueMetrics);

    std::vector<char> coreJsonBuf(16384U, '\0');
    size_t coreJsonLen = 0U;
    const LbStatus exportSt = lb_node_receiver_export_telemetry_json(
        rxSess,
        reinterpret_cast<uint8_t*>(coreJsonBuf.data()),
        coreJsonBuf.size() - 1U,
        &coreJsonLen);

    const DecoderStats finalDec = decoder.GetStats();
    const DisplayBackend finalDisp = renderer.Backend();
    const uint64_t finalFramesPresented = renderer.FramesPresented();
    const uint64_t finalBlanks = renderer.ProtectedBlanksPresented();

    (void)lb_node_receiver_stop(rxSess);
    (void)lb_node_destroy(node);
    renderer.Shutdown();
    decoder.Shutdown();

    const std::string coreJson =
        (exportSt == LB_STATUS_OK && coreJsonLen > 0U && coreJsonLen < coreJsonBuf.size())
            ? std::string(coreJsonBuf.data(), coreJsonLen)
            : "{}";
    const uint64_t ffiPendingShutdown = (qmSt == LB_STATUS_OK) ? finalQueueMetrics.video_frames_pending_current : 0ULL;
    const uint64_t ffiDroppedTotal =
        (qmSt == LB_STATUS_OK)
            ? (finalQueueMetrics.events_dropped_overflow + finalQueueMetrics.events_dropped_gop_recovery)
            : 0ULL;
    const uint64_t ffiHighWater = (qmSt == LB_STATUS_OK) ? finalQueueMetrics.queue_high_water_mark : 0ULL;

    const uint64_t unresolvedDecoderPending = finalDec.UnresolvedPendingPackets();

    std::string combinedReport = "{\n";
    combinedReport += "  \"display_backend\": \"" + std::string(DisplayBackendName(finalDisp)) + "\",\n";
    combinedReport += "  \"decode_backend\": \"" + finalDec.backendName + "\",\n";
    combinedReport += "  \"vaapi_active\": " + std::string(finalDec.vaapiActive ? "true" : "false") + ",\n";
    combinedReport += "  \"packets_received_from_ffi\": " + std::to_string(packetsReceivedFromFfi) + ",\n";
    combinedReport += "  \"packets_submitted_to_decoder\": " + std::to_string(finalDec.packetsSubmitted) + ",\n";
    combinedReport += "  \"frames_decoded\": " + std::to_string(finalDec.framesDecoded) + ",\n";
    combinedReport += "  \"frames_decoded_during_drain\": " + std::to_string(finalDec.framesDecodedDuringDrain) + ",\n";
    combinedReport += "  \"frames_presented\": " + std::to_string(finalFramesPresented) + ",\n";
    combinedReport += "  \"decoder_eagain_retries\": " + std::to_string(finalDec.eagainRetries) + ",\n";
    combinedReport += "  \"decoder_send_drops\": " + std::to_string(finalDec.sendDrops) + ",\n";
    combinedReport += "  \"decoder_drain_state\": \"" + std::string(DrainStateName(finalDec.drainState)) + "\",\n";
    combinedReport += "  \"decoder_drain_completions\": " + std::to_string(finalDec.drainCompletions) + ",\n";
    combinedReport += "  \"decoder_drain_failures\": " + std::to_string(finalDec.drainFailures) + ",\n";
    combinedReport += "  \"decoder_residual_packets_after_drain\": " + std::to_string(finalDec.residualPacketsAfterDrain) + ",\n";
    combinedReport += "  \"decoder_extra_frames_beyond_submitted\": " + std::to_string(finalDec.extraFramesBeyondSubmitted) + ",\n";
    combinedReport += "  \"decoder_unresolved_pending_packets\": " + std::to_string(unresolvedDecoderPending) + ",\n";
    combinedReport += "  \"protected_blank_state\": \"" + std::string(ProtectedBlankRecoveryStateName(blankRecovery.State())) + "\",\n";
    combinedReport += "  \"post_blank_keyframes_accepted\": " + std::to_string(blankRecovery.KeyframesAccepted()) + ",\n";
    combinedReport += "  \"post_blank_images_recovered\": " + std::to_string(blankRecovery.ImagesRecovered()) + ",\n";
    combinedReport += "  \"post_blank_gop_mismatch_resets\": " + std::to_string(blankRecovery.GopMismatchResets()) + ",\n";
    combinedReport += "  \"post_blank_superseded_recovery_resets\": " + std::to_string(blankRecovery.SupersededRecoveryResets()) + ",\n";
    combinedReport += "  \"frames_dropped_post_blank_non_idr\": " + std::to_string(blankRecovery.DroppedNonIdr()) + ",\n";
    combinedReport += "  \"frames_discarded_tail_after_max_frames\": " + std::to_string(framesDiscardedTailAfterMaxFrames) + ",\n";
    combinedReport += "  \"empty_payload_drops\": " + std::to_string(emptyPayloadDrops) + ",\n";
    combinedReport += "  \"decoder_flushes_for_protected_blank\": " + std::to_string(finalDec.flushesForProtectedBlank) + ",\n";
    combinedReport += "  \"decoder_pending_discarded_on_blank\": " + std::to_string(finalDec.pendingDiscardedOnBlank) + ",\n";
    combinedReport += "  \"frames_pending_in_decoder_at_shutdown\": " + std::to_string(unresolvedDecoderPending) + ",\n";
    combinedReport += "  \"frames_pending_in_ffi_at_shutdown\": " + std::to_string(ffiPendingShutdown) + ",\n";
    combinedReport += "  \"frames_dropped_in_ffi_queue\": " + std::to_string(ffiDroppedTotal) + ",\n";
    combinedReport += "  \"ffi_queue_high_water_mark\": " + std::to_string(ffiHighWater) + ",\n";
    combinedReport += "  \"decode_errors\": " + std::to_string(finalDec.decodeErrors) + ",\n";
    combinedReport += "  \"protected_blanks_rendered\": " + std::to_string(finalBlanks) + ",\n";
    combinedReport += "  \"frame_accounting\": {\n";
    combinedReport += "    \"packets_received_from_ffi\": " + std::to_string(packetsReceivedFromFfi) + ",\n";
    combinedReport += "    \"packets_submitted_to_decoder\": " + std::to_string(finalDec.packetsSubmitted) + ",\n";
    combinedReport += "    \"frames_decoded\": " + std::to_string(finalDec.framesDecoded) + ",\n";
    combinedReport += "    \"frames_presented\": " + std::to_string(finalFramesPresented) + ",\n";
    combinedReport += "    \"dropped_post_blank_non_idr\": " + std::to_string(blankRecovery.DroppedNonIdr()) + ",\n";
    combinedReport += "    \"discarded_tail_after_max_frames\": " + std::to_string(framesDiscardedTailAfterMaxFrames) + ",\n";
    combinedReport += "    \"decoder_pending_discarded_on_blank\": " + std::to_string(finalDec.pendingDiscardedOnBlank) + ",\n";
    combinedReport += "    \"decoder_residual_packets_after_drain\": " + std::to_string(finalDec.residualPacketsAfterDrain) + ",\n";
    combinedReport += "    \"decoder_pending_at_shutdown\": " + std::to_string(unresolvedDecoderPending) + ",\n";
    combinedReport += "    \"ffi_pending_at_shutdown\": " + std::to_string(ffiPendingShutdown) + "\n";
    combinedReport += "  },\n";
    combinedReport += "  \"core_telemetry\": " + coreJson + "\n";
    combinedReport += "}\n";

    if (!cfg.jsonReport.empty()) {
        if (!WriteTextFileAtomically(cfg.jsonReport, combinedReport, false)) {
            std::fprintf(stderr, "[LB-LINUX-RX] Failed writing --json-report.\n");
            return 1;
        }
    } else {
        std::printf("%s", combinedReport.c_str());
    }
    return 0;
}
