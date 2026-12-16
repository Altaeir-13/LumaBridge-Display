// SPDX-License-Identifier: Apache-2.0
#include "M2LanStreamer.h"

#ifdef LUMABRIDGE_ENABLE_FFI_POC

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <Windows.h>
#include <d3d11.h>
#include <dxgi.h>
#include <io.h>
#include <wrl/client.h>

#include "H264BitstreamValidator.h"
#include "HostVideoPipeline.h"
#include "VideoEncoderFactory.h"
#include "WindowsMirrorSource.h"
#include "lumabridge_ffi.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <thread>
#include <vector>

namespace lumabridge::host {
namespace {

template <typename T>
LbAbiHeader MakeAbiHeader() noexcept {
    LbAbiHeader hdr{};
    hdr.abi_major = LB_FFI_ABI_MAJOR;
    hdr.abi_minor = LB_FFI_ABI_MINOR;
    hdr.struct_size = static_cast<uint32_t>(sizeof(T));
    hdr.reserved = 0U;
    return hdr;
}

uint32_t MapTransportString(const std::string& transport) noexcept {
    if (transport == "quic-stream") {
        return static_cast<uint32_t>(LB_NODE_TRANSPORT_KIND_QUIC_STREAM);
    }
    if (transport == "tcp-tls") {
        return static_cast<uint32_t>(LB_NODE_TRANSPORT_KIND_TCP_TLS);
    }
    return static_cast<uint32_t>(LB_NODE_TRANSPORT_KIND_QUIC_DATAGRAM);
}

uint64_t QueryQpcNow() noexcept {
    LARGE_INTEGER li{};
    (void)QueryPerformanceCounter(&li);
    return (li.QuadPart > 0) ? static_cast<uint64_t>(li.QuadPart) : 0ULL;
}

uint64_t QueryQpcFreqSafe() noexcept {
    LARGE_INTEGER li{};
    (void)QueryPerformanceFrequency(&li);
    return (li.QuadPart > 0) ? static_cast<uint64_t>(li.QuadPart) : 10000000ULL;
}

extern "C" LbStatus PromptLocalHostPairingApproval(
    void* /*userCtx*/,
    const LbPairingApprovalPrompt* prompt,
    LbPairingApprovalDecision* outDecision) noexcept {
    if (prompt == nullptr || outDecision == nullptr) {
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
    if (_isatty(_fileno(stdin)) == 0) {
        std::fprintf(
            stderr,
            "[LB-PAIRING] Non-interactive stdin; rejecting LAN pairing.\n");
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

extern "C" LbStatus SelftestOnlyLoopbackApprovalCallback(
    void* userCtx,
    const LbPairingApprovalPrompt* prompt,
    LbPairingApprovalDecision* outDecision) noexcept {
    if (prompt == nullptr || outDecision == nullptr) {
        return LB_STATUS_INVALID_ARGUMENT;
    }
    *outDecision = LbPairingApprovalDecision{};
    outDecision->abi = MakeAbiHeader<LbPairingApprovalDecision>();
    outDecision->pairing_attempt_id = prompt->pairing_attempt_id;
    std::memcpy(
        outDecision->peer_device_id_hex,
        prompt->peer_device_id_hex,
        sizeof(outDecision->peer_device_id_hex));
    if (prompt->pairing_attempt_id == 0ULL || prompt->peer_device_id_hex[0] == 0U) {
        return LB_STATUS_OK;
    }
    if (userCtx != nullptr) {
        const char* expectedPeerHex = reinterpret_cast<const char*>(userCtx);
        if (std::strncmp(
                expectedPeerHex,
                reinterpret_cast<const char*>(prompt->peer_device_id_hex),
                sizeof(prompt->peer_device_id_hex)) != 0) {
            return LB_STATUS_OK;
        }
    }
    outDecision->approved = 1U;
    outDecision->granted_base_perms = LB_PERM_EXTEND_DISPLAY;
    return LB_STATUS_OK;
}

} // namespace

struct M2LanStreamer::Impl {
    LbNodeHandle* node{nullptr};
    LbHostSessionHandle* session{nullptr};
    uint32_t nextFrameId{1U};
    uint16_t gopId{1U};
    uint32_t lastAppliedBitrateBps{15000000U};
    std::chrono::steady_clock::time_point lastReconfAt{};
    M2LanStreamMetricsSnapshot metrics{};
};

M2LanStreamer::~M2LanStreamer() noexcept {
    Stop();
}

bool M2LanStreamer::Start(const M2LanStreamConfig& cfg) noexcept {
    Stop();
    if (cfg.pairAddr.empty() || cfg.opAddr.empty() || cfg.pin.empty() ||
        cfg.pairAddr.size() > 64 || cfg.opAddr.size() > 64 || cfg.pin.size() > 16 ||
        cfg.friendlyName.empty() || cfg.friendlyName.size() > 48 ||
        (!cfg.peerDeviceIdHex.empty() && cfg.peerDeviceIdHex.size() != 64)) {
        std::fprintf(stderr, "[M2-LAN] Invalid host LAN configuration.\n");
        return false;
    }

    auto* impl = new (std::nothrow) Impl();
    if (impl == nullptr) {
        return false;
    }

    LbNodeConfig nodeCfg{};
    nodeCfg.abi = MakeAbiHeader<LbNodeConfig>();
    nodeCfg.role = static_cast<uint32_t>(LB_NODE_ROLE_HOST);
    nodeCfg.transport_kind = MapTransportString(cfg.transport);
    nodeCfg.max_virtual_displays = 1U;
    nodeCfg.heartbeat_timeout_ms = 8000U;
    std::memcpy(nodeCfg.friendly_name, cfg.friendlyName.data(), cfg.friendlyName.size());
    nodeCfg.friendly_name_len = static_cast<uint32_t>(cfg.friendlyName.size());

    if (lb_node_create(&nodeCfg, &impl->node) != LB_STATUS_OK || impl->node == nullptr) {
        delete impl;
        std::fprintf(stderr, "[M2-LAN] lb_node_create failed.\n");
        return false;
    }

    LbHostConnectConfig connCfg{};
    connCfg.abi = MakeAbiHeader<LbHostConnectConfig>();
    connCfg.transport_kind = nodeCfg.transport_kind;
    std::memcpy(connCfg.pair_addr_utf8, cfg.pairAddr.data(), cfg.pairAddr.size());
    connCfg.pair_addr_len = static_cast<uint32_t>(cfg.pairAddr.size());
    std::memcpy(connCfg.op_addr_utf8, cfg.opAddr.data(), cfg.opAddr.size());
    connCfg.op_addr_len = static_cast<uint32_t>(cfg.opAddr.size());
    std::memcpy(connCfg.pin_ascii, cfg.pin.data(), cfg.pin.size());
    connCfg.pin_len = static_cast<uint32_t>(cfg.pin.size());
    if (!cfg.peerDeviceIdHex.empty()) {
        std::memcpy(connCfg.peer_device_id_hex, cfg.peerDeviceIdHex.data(), cfg.peerDeviceIdHex.size());
        connCfg.peer_device_id_len = static_cast<uint32_t>(cfg.peerDeviceIdHex.size());
    }
    connCfg.width = cfg.width;
    connCfg.height = cfg.height;
    connCfg.fps_num = cfg.fps;
    connCfg.fps_den = 1U;
    connCfg.initial_bitrate_bps = cfg.initialBitrateBps;
    connCfg.timeout_ms = cfg.useSelftestLoopbackApproval ? 10000U : 60000U;
    connCfg.approval_cb = cfg.useSelftestLoopbackApproval
                              ? &SelftestOnlyLoopbackApprovalCallback
                              : &PromptLocalHostPairingApproval;
    connCfg.approval_user_ctx = cfg.useSelftestLoopbackApproval && !cfg.peerDeviceIdHex.empty()
                                    ? const_cast<char*>(cfg.peerDeviceIdHex.c_str())
                                    : nullptr;

    const LbStatus connectSt = lb_node_host_connect(impl->node, &connCfg, &impl->session);
    SecureZeroMemory(connCfg.pin_ascii, sizeof(connCfg.pin_ascii));
    connCfg.pin_len = 0U;
    if (connectSt != LB_STATUS_OK || impl->session == nullptr) {
        (void)lb_node_destroy(impl->node);
        delete impl;
        std::fprintf(stderr, "[M2-LAN] lb_node_host_connect failed (pairing/mTLS handshake error).\n");
        return false;
    }

    impl->lastAppliedBitrateBps = cfg.initialBitrateBps;
    impl->lastReconfAt = std::chrono::steady_clock::now();
    m_impl = impl;
    return true;
}

bool M2LanStreamer::SubmitEncodedPacket(
    const EncodedFramePacket& pkt,
    uint64_t qpcFreq,
    uint64_t startQpc,
    bool* outForceIdr,
    uint32_t* outNewBitrateBps,
    bool* outSessionClosed) noexcept
{
    if (outForceIdr != nullptr) *outForceIdr = false;
    if (outNewBitrateBps != nullptr) *outNewBitrateBps = 0U;
    if (outSessionClosed != nullptr) *outSessionClosed = false;

    if (m_impl == nullptr || m_impl->session == nullptr || pkt.Bitstream.empty()) {
        return false;
    }

    if (pkt.IsKeyFrame && m_impl->nextFrameId > 1U) {
        m_impl->gopId = static_cast<uint16_t>(
            (m_impl->gopId >= 0xFFFFU) ? 1U : (static_cast<uint32_t>(m_impl->gopId) + 1U));
    }

    const uint64_t safeFreq = (qpcFreq > 0ULL) ? qpcFreq : 10000000ULL;
    const uint64_t relTicks = (pkt.BitstreamReadyQpcTime >= startQpc) ? (pkt.BitstreamReadyQpcTime - startQpc) : 0ULL;
    const uint64_t doneUs = (relTicks * 1000000ULL) / safeFreq;
    const uint64_t encUs = pkt.EncodeLatencyUs;
    const uint64_t capUs = (doneUs >= encUs) ? (doneUs - encUs) : 0ULL;

    LbEncodedFrameMeta meta{};
    meta.abi = MakeAbiHeader<LbEncodedFrameMeta>();
    meta.session_id = 1ULL;
    meta.capture_ts_us = capUs;
    meta.encode_done_ts_us = (doneUs >= capUs) ? doneUs : capUs;
    meta.submit_qpc_ticks = pkt.BitstreamReadyQpcTime;
    meta.codec = static_cast<uint32_t>(LB_ENCODED_CODEC_H264_ANNEX_B);
    meta.flags = pkt.IsKeyFrame ? 1U : 0U;
    meta.frame_id = m_impl->nextFrameId++;
    meta.display_id = 0U;
    meta.gop_id = m_impl->gopId;

    ++m_impl->metrics.PacketsSubmittedToTransport;
    const LbStatus st = lb_node_host_submit_h264(
        m_impl->session,
        &meta,
        pkt.Bitstream.data(),
        pkt.Bitstream.size());
    if (st == LB_STATUS_OK) {
        ++m_impl->metrics.FramesAcceptedByTransport;
    } else if (st == LB_STATUS_BACKPRESSURE) {
        ++m_impl->metrics.TransportBackpressureDrops;
    } else {
        ++m_impl->metrics.TransportSubmitErrors;
    }
    const bool terminalSubmitError =
        (st == LB_STATUS_INVALID_STATE || st == LB_STATUS_FAULTED);
    if (st != LB_STATUS_OK && (st != LB_STATUS_BACKPRESSURE || terminalSubmitError)) {
        if (outSessionClosed != nullptr && terminalSubmitError) {
            *outSessionClosed = true;
        }
        return false;
    }

    LbNodeTelemetry tel{};
    tel.abi = MakeAbiHeader<LbNodeTelemetry>();
    LbHostFeedback fb{};
    fb.abi = MakeAbiHeader<LbHostFeedback>();
    if (lb_node_host_get_telemetry(m_impl->session, &tel, &fb) == LB_STATUS_OK) {
        m_impl->metrics.CoreFramesSent = tel.frames_sent;
        m_impl->metrics.CoreFramesDelivered = tel.frames_delivered;
        m_impl->metrics.CoreDroppedFrames = tel.dropped_frames;
        m_impl->metrics.CoreIdrRequests = tel.idr_requests;
        if (outForceIdr != nullptr && fb.force_idr_requested != 0U) {
            *outForceIdr = true;
            ++m_impl->metrics.RemoteForceIdrRequests;
        }
        if (outSessionClosed != nullptr && fb.session_closed != 0U) {
            *outSessionClosed = true;
        }
        if (outNewBitrateBps != nullptr && fb.recommended_bitrate_bps > 0U) {
            const uint32_t clampedRec = (std::max)(1000000U, fb.recommended_bitrate_bps);
            const uint32_t cur = m_impl->lastAppliedBitrateBps;
            const uint64_t diff = (clampedRec > cur)
                ? static_cast<uint64_t>(clampedRec - cur)
                : static_cast<uint64_t>(cur - clampedRec);
            const auto elapsed = std::chrono::steady_clock::now() - m_impl->lastReconfAt;
            if ((diff * 10ULL) >= static_cast<uint64_t>(cur) &&
                elapsed >= std::chrono::milliseconds(500)) {
                m_impl->lastAppliedBitrateBps = clampedRec;
                m_impl->lastReconfAt = std::chrono::steady_clock::now();
                *outNewBitrateBps = clampedRec;
                ++m_impl->metrics.DynamicBitrateReconfigurations;
            }
        }
    }
    return (st == LB_STATUS_OK);
}

bool M2LanStreamer::PollSessionClosed() noexcept {
    if (m_impl == nullptr || m_impl->session == nullptr) {
        return false;
    }
    LbNodeTelemetry tel{};
    tel.abi = MakeAbiHeader<LbNodeTelemetry>();
    LbHostFeedback fb{};
    fb.abi = MakeAbiHeader<LbHostFeedback>();
    if (lb_node_host_get_telemetry(m_impl->session, &tel, &fb) != LB_STATUS_OK) {
        return true;
    }
    return fb.session_closed != 0U;
}

bool M2LanStreamer::SendProtectedBlank(uint64_t tsUs) noexcept {
    if (m_impl == nullptr || m_impl->session == nullptr) {
        return false;
    }
    const bool ok = lb_node_host_send_protected_blank(
                        m_impl->session,
                        0U,
                        m_impl->nextFrameId++,
                        m_impl->gopId,
                        tsUs) == LB_STATUS_OK;
    if (ok) {
        ++m_impl->metrics.ProtectedBlanksSent;
    }
    return ok;
}

void M2LanStreamer::Stop() noexcept {
    if (m_impl == nullptr) {
        return;
    }
    if (m_impl->session != nullptr) {
        LbNodeTelemetry tel{};
        tel.abi = MakeAbiHeader<LbNodeTelemetry>();
        LbHostFeedback fb{};
        fb.abi = MakeAbiHeader<LbHostFeedback>();
        if (lb_node_host_get_telemetry(m_impl->session, &tel, &fb) == LB_STATUS_OK) {
            m_impl->metrics.CoreFramesSent = tel.frames_sent;
            m_impl->metrics.CoreFramesDelivered = tel.frames_delivered;
            m_impl->metrics.CoreDroppedFrames = tel.dropped_frames;
            m_impl->metrics.CoreIdrRequests = tel.idr_requests;
        }
        (void)lb_node_host_close(m_impl->session);
        m_impl->session = nullptr;
    }
    m_lastMetrics = m_impl->metrics;
    m_lastMetrics.Active = true;
    if (m_impl->node != nullptr) {
        (void)lb_node_destroy(m_impl->node);
        m_impl->node = nullptr;
    }
    delete m_impl;
    m_impl = nullptr;
}

bool M2LanStreamer::IsRunning() const noexcept {
    return m_impl != nullptr && m_impl->session != nullptr;
}

M2LanStreamMetricsSnapshot M2LanStreamer::GetMetricsSnapshot() const noexcept {
    if (m_impl != nullptr) {
        M2LanStreamMetricsSnapshot snap = m_impl->metrics;
        snap.Active = (m_impl->session != nullptr);
        return snap;
    }
    return m_lastMetrics;
}

namespace {

int RunEncoderLoopbackSelfTest(EncoderBackendKind requestedBackend, const char* tag) noexcept {
    LbGlobalResourceCounters before{};
    before.abi = MakeAbiHeader<LbGlobalResourceCounters>();
    if (lb_core_get_global_resource_counters(&before) != LB_STATUS_OK) {
        std::fprintf(stderr, "[%s] Failed reading initial FFI counters.\n", tag);
        return EXIT_FAILURE;
    }

    Microsoft::WRL::ComPtr<ID3D11Device> d3dDevice;
    Microsoft::WRL::ComPtr<ID3D11DeviceContext> d3dContext;
    const D3D_FEATURE_LEVEL levels[] = {D3D_FEATURE_LEVEL_11_1, D3D_FEATURE_LEVEL_11_0};
    D3D_FEATURE_LEVEL actualLevel{};
    HRESULT hr = D3D11CreateDevice(
        nullptr,
        D3D_DRIVER_TYPE_HARDWARE,
        nullptr,
        D3D11_CREATE_DEVICE_BGRA_SUPPORT | D3D11_CREATE_DEVICE_VIDEO_SUPPORT,
        levels,
        ARRAYSIZE(levels),
        D3D11_SDK_VERSION,
        &d3dDevice,
        &actualLevel,
        &d3dContext);
    if (FAILED(hr) || d3dDevice == nullptr || d3dContext == nullptr) {
        std::fprintf(stderr, "[%s] BLOCKED_BY_ENVIRONMENT: D3D11 hardware device unavailable (hr=0x%08lX).\n",
                     tag,
                     static_cast<unsigned long>(hr));
        return 2;
    }

    constexpr uint32_t kWidth = 1920U;
    constexpr uint32_t kHeight = 1080U;
    constexpr uint32_t kFps = 60U;
    constexpr uint32_t kTotalFrames = 60U;

    VideoEncoderConfig encCfg{};
    encCfg.Width = kWidth;
    encCfg.Height = kHeight;
    encCfg.TargetFps = kFps;
    encCfg.BitrateBps = 12000000U;
    encCfg.MaxBitrateBps = 16000000U;
    encCfg.GopLength = 60U;
    encCfg.Codec = VideoCodec::H264;
    encCfg.RequestedBackend = requestedBackend;
    encCfg.FallbackPolicy = EncoderFallbackPolicy::StrictHardwareSameAdapter;
    encCfg.LowLatencyTuning = true;
    encCfg.RepeatSpsPpsEveryIdr = true;

    EncoderSelectionResult sel{};
    HRESULT initHr = S_OK;
    std::unique_ptr<IVideoEncoder> encoder =
        CreateAndInitializeVideoEncoder(d3dDevice.Get(), d3dContext.Get(), encCfg, &sel, &initHr);
    if (encoder == nullptr) {
        std::fprintf(stderr, "[%s] BLOCKED_BY_ENVIRONMENT: %s Initialize failed (hr=0x%08lX, reason=%s).\n",
                     tag,
                     EncoderBackendKindToString(requestedBackend),
                     static_cast<unsigned long>(initHr),
                     sel.Reason.c_str());
        return 2;
    }

    D3D11_TEXTURE2D_DESC texDesc{};
    texDesc.Width = kWidth;
    texDesc.Height = kHeight;
    texDesc.MipLevels = 1U;
    texDesc.ArraySize = 1U;
    texDesc.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
    texDesc.SampleDesc.Count = 1U;
    texDesc.Usage = D3D11_USAGE_DEFAULT;
    texDesc.BindFlags = D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE;

    Microsoft::WRL::ComPtr<ID3D11Texture2D> gpuTex;
    hr = d3dDevice->CreateTexture2D(&texDesc, nullptr, &gpuTex);
    Microsoft::WRL::ComPtr<ID3D11RenderTargetView> rtv;
    if (SUCCEEDED(hr) && gpuTex != nullptr) {
        hr = d3dDevice->CreateRenderTargetView(gpuTex.Get(), nullptr, &rtv);
    }
    if (FAILED(hr) || gpuTex == nullptr || rtv == nullptr) {
        encoder->Shutdown();
        std::fprintf(stderr, "[%s] Failed creating D3D11 GPU render target texture.\n", tag);
        return EXIT_FAILURE;
    }

    LbNodeConfig rxNodeCfg{};
    rxNodeCfg.abi = MakeAbiHeader<LbNodeConfig>();
    rxNodeCfg.role = static_cast<uint32_t>(LB_NODE_ROLE_CONTROLLER);
    rxNodeCfg.transport_kind = static_cast<uint32_t>(LB_NODE_TRANSPORT_KIND_QUIC_DATAGRAM);
    rxNodeCfg.max_virtual_displays = 1U;
    rxNodeCfg.heartbeat_timeout_ms = 8000U;
    const char* rxName = "M3SelftestRx";
    std::memcpy(rxNodeCfg.friendly_name, rxName, std::strlen(rxName));
    rxNodeCfg.friendly_name_len = static_cast<uint32_t>(std::strlen(rxName));

    LbNodeHandle* rxNode = nullptr;
    if (lb_node_create(&rxNodeCfg, &rxNode) != LB_STATUS_OK || rxNode == nullptr) {
        encoder->Shutdown();
        return EXIT_FAILURE;
    }

    LbReceiverStartConfig rxStart{};
    rxStart.abi = MakeAbiHeader<LbReceiverStartConfig>();
    rxStart.transport_kind = rxNodeCfg.transport_kind;
    const char* bindIp = "127.0.0.1:0";
    std::memcpy(rxStart.bind_addr_utf8, bindIp, std::strlen(bindIp));
    rxStart.bind_addr_len = static_cast<uint32_t>(std::strlen(bindIp));
    rxStart.width = static_cast<uint16_t>(kWidth);
    rxStart.height = static_cast<uint16_t>(kHeight);
    rxStart.fps_num = static_cast<uint16_t>(kFps);
    rxStart.fps_den = 1U;
    rxStart.enable_mdns = 0U;
    rxStart.approval_cb = &SelftestOnlyLoopbackApprovalCallback;
    rxStart.approval_user_ctx = nullptr;

    LbReceiverSessionHandle* rxSess = nullptr;
    if (lb_node_receiver_start(rxNode, &rxStart, &rxSess) != LB_STATUS_OK || rxSess == nullptr) {
        (void)lb_node_destroy(rxNode);
        encoder->Shutdown();
        return EXIT_FAILURE;
    }

    LbReceiverEndpoints ep{};
    ep.abi = MakeAbiHeader<LbReceiverEndpoints>();
    if (lb_node_receiver_get_endpoints(rxSess, &ep) != LB_STATUS_OK) {
        (void)lb_node_receiver_stop(rxSess);
        (void)lb_node_destroy(rxNode);
        encoder->Shutdown();
        return EXIT_FAILURE;
    }

    M2LanStreamConfig streamCfg{};
    streamCfg.friendlyName = tag;
    streamCfg.transport = "quic-datagram";
    streamCfg.pairAddr = reinterpret_cast<const char*>(ep.pair_addr_utf8);
    streamCfg.opAddr = reinterpret_cast<const char*>(ep.op_addr_utf8);
    streamCfg.pin = reinterpret_cast<const char*>(ep.pin_ascii);
    streamCfg.peerDeviceIdHex = reinterpret_cast<const char*>(ep.device_id_hex);
    streamCfg.width = static_cast<uint16_t>(kWidth);
    streamCfg.height = static_cast<uint16_t>(kHeight);
    streamCfg.fps = static_cast<uint16_t>(kFps);
    streamCfg.initialBitrateBps = encCfg.BitrateBps;
    streamCfg.useSelftestLoopbackApproval = true;

    M2LanStreamer streamer;
    if (!streamer.Start(streamCfg)) {
        (void)lb_node_receiver_stop(rxSess);
        (void)lb_node_destroy(rxNode);
        encoder->Shutdown();
        return EXIT_FAILURE;
    }

    H264StreamValidationSession decoderValidator;
    decoderValidator.Configure(true, kFps, false, 25.0);
    (void)decoderValidator.PrewarmDecoder(kWidth, kHeight, kFps);

    const uint64_t qpcFreq = QueryQpcFreqSafe();
    const uint64_t startQpc = QueryQpcNow();
    bool bitrateReconfOk = false;
    bool gotBlank = false;
    uint32_t rxFrames = 0U;

    std::thread rxThread([&]() {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(8);
        while (std::chrono::steady_clock::now() < deadline && !gotBlank) {
            LbReceiverMediaEvent evt{};
            evt.abi = MakeAbiHeader<LbReceiverMediaEvent>();
            if (lb_node_receiver_poll_event(rxSess, 50U, &evt) != LB_STATUS_OK) {
                break;
            }
            if (evt.kind == static_cast<uint32_t>(LB_RECEIVER_EVENT_KIND_VIDEO_FRAME)) {
                EncodedFramePacket decPkt{};
                decPkt.FrameSequence = evt.frame_id;
                decPkt.PresentationFrameNumber = evt.frame_id;
                decPkt.Width = kWidth;
                decPkt.Height = kHeight;
                decPkt.IsKeyFrame = (evt.video_flags & 0x01U) != 0U;
                decPkt.Bitstream.assign(evt.payload.data, evt.payload.data + evt.payload.len);
                (void)lb_core_release_buffer(&evt.payload);

                const uint64_t t0 = QueryQpcNow();
                decoderValidator.SubmitPacket(decPkt);
                const uint64_t t1 = QueryQpcNow();
                const uint64_t decUs = (t1 >= t0) ? ((t1 - t0) * 1000000ULL) / qpcFreq : 0ULL;
                (void)lb_node_receiver_record_timing(rxSess, decUs, 0ULL);
                ++rxFrames;
            } else if (evt.kind == static_cast<uint32_t>(LB_RECEIVER_EVENT_KIND_PROTECTED_BLANK)) {
                gotBlank = true;
            } else if (evt.kind == static_cast<uint32_t>(LB_RECEIVER_EVENT_KIND_SESSION_CLOSED)) {
                break;
            }
        }
    });

    for (uint32_t idx = 0U; idx < kTotalFrames; ++idx) {
        const float t = static_cast<float>(idx) / static_cast<float>(kTotalFrames);
        const FLOAT clearColor[4] = {0.1f + 0.7f * t, 0.25f, 0.9f - 0.6f * t, 1.0f};
        d3dContext->ClearRenderTargetView(rtv.Get(), clearColor);

        if (idx == 20U) {
            bitrateReconfOk = SUCCEEDED(encoder->SetTargetBitrateBps(8000000U));
        }
        if (idx == 40U) {
            encoder->RequestForceIdr();
        }

        const uint64_t qNow = QueryQpcNow();
        if (FAILED(encoder->EncodeGpuTexture(gpuTex.Get(), idx + 1ULL, idx + 1U, qNow, qNow, qpcFreq))) {
            std::fprintf(stderr, "[%s] Encode failed at frame %u.\n", tag, idx + 1U);
            break;
        }
        EncodedFramePacket pkt{};
        while (encoder->TryPopEncodedFrame(pkt)) {
            (void)streamer.SubmitEncodedPacket(pkt, qpcFreq, startQpc, nullptr, nullptr, nullptr);
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(4));
    }

    std::this_thread::sleep_for(std::chrono::milliseconds(80));
    {
        EncodedFramePacket tailPkt{};
        while (encoder->TryPopEncodedFrame(tailPkt)) {
            (void)streamer.SubmitEncodedPacket(tailPkt, qpcFreq, startQpc, nullptr, nullptr, nullptr);
        }
    }
    const uint64_t blankUs = ((QueryQpcNow() - startQpc) * 1000000ULL) / qpcFreq;
    const bool sentBlank = streamer.SendProtectedBlank(blankUs);
    rxThread.join();

    decoderValidator.Finish();
    const H264ValidationSummary decSummary = decoderValidator.GetSummary();
    const VideoEncoderMetricsSnapshot encSnap = encoder->GetMetricsSnapshot();

    char rxJson[4096]{};
    size_t rxJsonLen = 0U;
    const LbStatus exportSt = lb_node_receiver_export_telemetry_json(
        rxSess,
        reinterpret_cast<uint8_t*>(rxJson),
        sizeof(rxJson) - 1U,
        &rxJsonLen);

    streamer.Stop();
    (void)lb_node_receiver_stop(rxSess);
    (void)lb_node_destroy(rxNode);
    decoderValidator.Shutdown();
    encoder->Shutdown();

    LbGlobalResourceCounters after{};
    after.abi = MakeAbiHeader<LbGlobalResourceCounters>();
    (void)lb_core_get_global_resource_counters(&after);

    const bool ok = bitrateReconfOk &&
                    sentBlank &&
                    gotBlank &&
                    encSnap.HardwareEncoded &&
                    encSnap.GpuOnlyTransfer &&
                    !encSnap.SoftwareFallbackUsed &&
                    encSnap.FramesEncoded >= 56ULL &&
                    rxFrames >= 50U &&
                    decSummary.Passed &&
                    decSummary.IdrCount >= 2ULL &&
                    decSummary.NalParseFailures == 0ULL &&
                    decSummary.DecodeFailures == 0ULL &&
                    after.active_instances == before.active_instances &&
                    after.in_flight_buffers == before.in_flight_buffers &&
                    after.rust_buffers_allocated == after.rust_buffers_released;

    std::printf(
        "[%s] %s backend=%s hw=%u gpuOnly=%u zeroCopy=%u swFallback=%u encoded=%llu rx_delivered=%u decoded=%llu idr=%llu reconf_bps=%u blank=%u enc_avg_us=%llu enc_p95_us=%llu dec_avg_us=%llu leaked_bufs=%lld\n",
        tag,
        ok ? "PASS" : "FAIL",
        EncoderBackendKindToString(encSnap.ActiveBackend),
        encSnap.HardwareEncoded ? 1U : 0U,
        encSnap.GpuOnlyTransfer ? 1U : 0U,
        encSnap.ZeroCopyInput ? 1U : 0U,
        encSnap.SoftwareFallbackUsed ? 1U : 0U,
        static_cast<unsigned long long>(encSnap.FramesEncoded),
        rxFrames,
        static_cast<unsigned long long>(decSummary.FramesDecoded),
        static_cast<unsigned long long>(decSummary.IdrCount),
        encSnap.ConfiguredBitrateBps,
        gotBlank ? 1U : 0U,
        static_cast<unsigned long long>(encSnap.EncodeLatencyUs.AvgUs),
        static_cast<unsigned long long>(encSnap.EncodeLatencyUs.P95Us),
        static_cast<unsigned long long>(decSummary.MftDecodeLatencyUs.AvgUs),
        static_cast<long long>(after.rust_buffers_allocated - after.rust_buffers_released));
    if (exportSt == LB_STATUS_OK && rxJsonLen > 0U && rxJsonLen < sizeof(rxJson)) {
        rxJson[rxJsonLen] = '\0';
        std::printf("[%s] RX_JSON=%s\n", tag, rxJson);
    }
    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}

} // namespace

int RunM2NvencLoopbackSelfTest() noexcept {
    return RunEncoderLoopbackSelfTest(EncoderBackendKind::Nvenc, "M2-NVENC-SELFTEST");
}

int RunM3MfHardwareLoopbackSelfTest() noexcept {
    return RunEncoderLoopbackSelfTest(EncoderBackendKind::MediaFoundationHardware, "M3-MFHW-SELFTEST");
}

int RunM3MirrorProtectedBlankSelfTest() noexcept {
    const char* tag = "M3-MIRROR-BLANK-SELFTEST";
    LbGlobalResourceCounters before{};
    before.abi = MakeAbiHeader<LbGlobalResourceCounters>();
    (void)lb_core_get_global_resource_counters(&before);

    // 1. Create a small visible, moving-color stimulus window on the interactive desktop.
    WNDCLASSW wc{};
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.hbrBackground = CreateSolidBrush(RGB(16, 80, 192));
    wc.lpszClassName = L"LumaBridgeMirrorBlankSelftestWnd";
    (void)RegisterClassW(&wc);
    HWND testWnd = CreateWindowExW(
        WS_EX_TOPMOST,
        wc.lpszClassName,
        L"LumaBridge Mirror Blank Selftest",
        WS_OVERLAPPEDWINDOW | WS_VISIBLE,
        40,
        40,
        400,
        240,
        nullptr,
        nullptr,
        wc.hInstance,
        nullptr);
    if (testWnd == nullptr) {
        if (wc.hbrBackground != nullptr) {
            DeleteObject(wc.hbrBackground);
        }
        (void)UnregisterClassW(wc.lpszClassName, wc.hInstance);
        std::fprintf(stderr, "[%s] Failed creating stimulus window.\n", tag);
        return EXIT_FAILURE;
    }
    ShowWindow(testWnd, SW_SHOW);
    UpdateWindow(testWnd);

    auto pumpAndPaint = [&](uint32_t step) {
        MSG msg{};
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        if (HDC hdc = GetDC(testWnd)) {
            RECT rc{};
            GetClientRect(testWnd, &rc);
            HBRUSH br = CreateSolidBrush(RGB(
                static_cast<BYTE>((step * 23U) & 0xFFU),
                static_cast<BYTE>((step * 41U) & 0xFFU),
                static_cast<BYTE>((step * 67U) & 0xFFU)));
            FillRect(hdc, &rc, br);
            DeleteObject(br);
            ReleaseDC(testWnd, hdc);
        }
    };

    auto destroyTestWindow = [&]() {
        if (testWnd != nullptr) {
            DestroyWindow(testWnd);
            testWnd = nullptr;
        }
        if (wc.hbrBackground != nullptr) {
            DeleteObject(wc.hbrBackground);
            wc.hbrBackground = nullptr;
        }
        (void)UnregisterClassW(wc.lpszClassName, wc.hInstance);
    };

    // 2. Initialize real WindowsMirrorSource (monitor 0, NOT real desktop extension).
    WindowsMirrorSource mirrorSource;
    MirrorSourceConfig mirrorCfg{};
    mirrorCfg.TargetKind = MirrorTargetKind::Monitor;
    mirrorCfg.MonitorIndex = 0U;
    mirrorCfg.AcquireTimeoutMs = 16U;
    const HRESULT mirHr = mirrorSource.Initialize(mirrorCfg);
    if (FAILED(mirHr)) {
        destroyTestWindow();
        std::fprintf(stderr, "[%s] WindowsMirrorSource::Initialize failed (hr=0x%08lX).\n",
                     tag, static_cast<unsigned long>(mirHr));
        return EXIT_FAILURE;
    }

    const MirrorSourceMetricsSnapshot initMirSnap = mirrorSource.GetMirrorMetricsSnapshot();
    const uint32_t kWidth = (initMirSnap.Width > 0U) ? initMirSnap.Width : 1920U;
    const uint32_t kHeight = (initMirSnap.Height > 0U) ? initMirSnap.Height : 1080U;
    const uint32_t kFps = 60U;

    VideoEncoderConfig encCfg{};
    encCfg.Width = kWidth;
    encCfg.Height = kHeight;
    encCfg.TargetFps = kFps;
    encCfg.BitrateBps = 12000000U;
    encCfg.MaxBitrateBps = 16000000U;
    encCfg.GopLength = 60U;
    encCfg.Codec = VideoCodec::H264;
    encCfg.RequestedBackend = EncoderBackendKind::MediaFoundationHardware;
    encCfg.FallbackPolicy = EncoderFallbackPolicy::StrictHardwareSameAdapter;
    encCfg.LowLatencyTuning = true;
    encCfg.RepeatSpsPpsEveryIdr = true;

    EncoderSelectionResult sel{};
    HRESULT encInitHr = S_OK;
    std::unique_ptr<IVideoEncoder> encoder = CreateAndInitializeVideoEncoder(
        mirrorSource.GetD3d11Device(), mirrorSource.GetD3d11Context(), encCfg, &sel, &encInitHr);
    if (encoder == nullptr) {
        mirrorSource.Shutdown();
        destroyTestWindow();
        std::fprintf(stderr, "[%s] CreateAndInitializeVideoEncoder failed (hr=0x%08lX, reason=%s).\n",
                     tag, static_cast<unsigned long>(encInitHr), sel.Reason.c_str());
        return EXIT_FAILURE;
    }

    // 3. Start in-process pinned-peer loopback receiver + M2LanStreamer.
    LbNodeConfig rxNodeCfg{};
    rxNodeCfg.abi = MakeAbiHeader<LbNodeConfig>();
    rxNodeCfg.role = static_cast<uint32_t>(LB_NODE_ROLE_CONTROLLER);
    rxNodeCfg.transport_kind = static_cast<uint32_t>(LB_NODE_TRANSPORT_KIND_QUIC_DATAGRAM);
    rxNodeCfg.max_virtual_displays = 1U;
    rxNodeCfg.heartbeat_timeout_ms = 8000U;
    const char* rxName = "M3MirrorBlankRx";
    std::memcpy(rxNodeCfg.friendly_name, rxName, std::strlen(rxName));
    rxNodeCfg.friendly_name_len = static_cast<uint32_t>(std::strlen(rxName));

    LbNodeHandle* rxNode = nullptr;
    if (lb_node_create(&rxNodeCfg, &rxNode) != LB_STATUS_OK || rxNode == nullptr) {
        encoder->Shutdown();
        mirrorSource.Shutdown();
        destroyTestWindow();
        return EXIT_FAILURE;
    }

    LbReceiverStartConfig rxStart{};
    rxStart.abi = MakeAbiHeader<LbReceiverStartConfig>();
    rxStart.transport_kind = rxNodeCfg.transport_kind;
    const char* bindIp = "127.0.0.1:0";
    std::memcpy(rxStart.bind_addr_utf8, bindIp, std::strlen(bindIp));
    rxStart.bind_addr_len = static_cast<uint32_t>(std::strlen(bindIp));
    rxStart.width = static_cast<uint16_t>(kWidth);
    rxStart.height = static_cast<uint16_t>(kHeight);
    rxStart.fps_num = static_cast<uint16_t>(kFps);
    rxStart.fps_den = 1U;
    rxStart.enable_mdns = 0U;
    rxStart.approval_cb = &SelftestOnlyLoopbackApprovalCallback;
    rxStart.approval_user_ctx = nullptr;

    LbReceiverSessionHandle* rxSess = nullptr;
    if (lb_node_receiver_start(rxNode, &rxStart, &rxSess) != LB_STATUS_OK || rxSess == nullptr) {
        (void)lb_node_destroy(rxNode);
        encoder->Shutdown();
        mirrorSource.Shutdown();
        destroyTestWindow();
        return EXIT_FAILURE;
    }

    LbReceiverEndpoints ep{};
    ep.abi = MakeAbiHeader<LbReceiverEndpoints>();
    if (lb_node_receiver_get_endpoints(rxSess, &ep) != LB_STATUS_OK) {
        (void)lb_node_receiver_stop(rxSess);
        (void)lb_node_destroy(rxNode);
        encoder->Shutdown();
        mirrorSource.Shutdown();
        destroyTestWindow();
        return EXIT_FAILURE;
    }

    M2LanStreamConfig streamCfg{};
    streamCfg.friendlyName = tag;
    streamCfg.transport = "quic-datagram";
    streamCfg.pairAddr = reinterpret_cast<const char*>(ep.pair_addr_utf8);
    streamCfg.opAddr = reinterpret_cast<const char*>(ep.op_addr_utf8);
    streamCfg.pin = reinterpret_cast<const char*>(ep.pin_ascii);
    streamCfg.peerDeviceIdHex = reinterpret_cast<const char*>(ep.device_id_hex);
    streamCfg.width = static_cast<uint16_t>(kWidth);
    streamCfg.height = static_cast<uint16_t>(kHeight);
    streamCfg.fps = static_cast<uint16_t>(kFps);
    streamCfg.initialBitrateBps = encCfg.BitrateBps;
    streamCfg.useSelftestLoopbackApproval = true;

    M2LanStreamer streamer;
    if (!streamer.Start(streamCfg)) {
        (void)lb_node_receiver_stop(rxSess);
        (void)lb_node_destroy(rxNode);
        encoder->Shutdown();
        mirrorSource.Shutdown();
        destroyTestWindow();
        return EXIT_FAILURE;
    }

    H264StreamValidationSession decoderValidator;
    decoderValidator.Configure(true, kFps, false, 25.0);
    (void)decoderValidator.PrewarmDecoder(kWidth, kHeight, kFps);

    const uint64_t qpcFreq = QueryQpcFreqSafe();
    const uint64_t startQpc = QueryQpcNow();

    std::atomic<uint32_t> preBlankRx{0U};
    std::atomic<uint32_t> midBlanksRx{0U};
    std::atomic<uint32_t> staleNonIdrAfterBlank{0U};
    std::atomic<uint32_t> postBlankIdrRecovered{0U};
    std::atomic<uint32_t> postBlankRx{0U};
    std::atomic<uint32_t> endBlanksRx{0U};
    std::atomic<bool> stopRxThread{false};

    std::thread rxThread([&]() {
        bool awaitingPostBlankIdr = false;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
        while (!stopRxThread.load() && std::chrono::steady_clock::now() < deadline) {
            LbReceiverMediaEvent evt{};
            evt.abi = MakeAbiHeader<LbReceiverMediaEvent>();
            if (lb_node_receiver_poll_event(rxSess, 50U, &evt) != LB_STATUS_OK) {
                break;
            }
            if (evt.kind == static_cast<uint32_t>(LB_RECEIVER_EVENT_KIND_VIDEO_FRAME)) {
                const bool isIdr = (evt.video_flags & 0x01U) != 0U;
                EncodedFramePacket decPkt{};
                decPkt.FrameSequence = evt.frame_id;
                decPkt.PresentationFrameNumber = evt.frame_id;
                decPkt.Width = kWidth;
                decPkt.Height = kHeight;
                decPkt.IsKeyFrame = isIdr;
                decPkt.Bitstream.assign(evt.payload.data, evt.payload.data + evt.payload.len);
                (void)lb_core_release_buffer(&evt.payload);

                if (awaitingPostBlankIdr) {
                    if (isIdr) {
                        awaitingPostBlankIdr = false;
                        postBlankIdrRecovered.fetch_add(1U);
                    } else {
                        staleNonIdrAfterBlank.fetch_add(1U);
                    }
                }

                decoderValidator.SubmitPacket(decPkt);
                if (midBlanksRx.load() == 0U) {
                    preBlankRx.fetch_add(1U);
                } else if (!awaitingPostBlankIdr) {
                    postBlankRx.fetch_add(1U);
                }
            } else if (evt.kind == static_cast<uint32_t>(LB_RECEIVER_EVENT_KIND_PROTECTED_BLANK)) {
                if (endBlanksRx.load() == 0U && postBlankRx.load() >= 3U) {
                    endBlanksRx.fetch_add(1U);
                    break;
                }
                midBlanksRx.fetch_add(1U);
                awaitingPostBlankIdr = true;
            } else if (evt.kind == static_cast<uint32_t>(LB_RECEIVER_EVENT_KIND_SESSION_CLOSED)) {
                break;
            }
        }
    });

    // Phase 1: pre-blank mirrored streaming (>=3 frames decoded on receiver).
    uint32_t step = 0U;
    const auto phase1Deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (preBlankRx.load() < 4U && std::chrono::steady_clock::now() < phase1Deadline) {
        pumpAndPaint(++step);
        const MirrorFrameResult fr = mirrorSource.AcquireNextFrame();
        if (fr.Status == MirrorFrameStatus::Acquired && fr.GpuTexture != nullptr) {
            if (SUCCEEDED(encoder->EncodeGpuTexture(
                    fr.GpuTexture.Get(), fr.FrameSequence, static_cast<uint32_t>(fr.FrameSequence),
                    fr.CaptureQpcTime, fr.CaptureQpcTime, fr.QpcFrequency))) {
                EncodedFramePacket pkt{};
                while (encoder->TryPopEncodedFrame(pkt)) {
                    (void)streamer.SubmitEncodedPacket(pkt, qpcFreq, startQpc, nullptr, nullptr, nullptr);
                }
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(16));
    }

    // Phase 2: trigger mid-session ProtectedBlank, drain stale pre-blank packets, hold 600ms, force IDR.
    const uint64_t midBlankUs = ((QueryQpcNow() - startQpc) * 1000000ULL) / qpcFreq;
    const bool sentMidBlank = streamer.SendProtectedBlank(midBlankUs);
    {
        EncodedFramePacket discardPkt{};
        while (encoder->TryPopEncodedFrame(discardPkt)) {}
    }

    const auto holdEnd = std::chrono::steady_clock::now() + std::chrono::milliseconds(600);
    while (std::chrono::steady_clock::now() < holdEnd) {
        pumpAndPaint(++step);
        (void)mirrorSource.AcquireNextFrame();
        std::this_thread::sleep_for(std::chrono::milliseconds(16));
    }

    // Phase 3: force IDR, drop any stale non-IDR packets, resume until >=3 post-blank frames received.
    encoder->RequestForceIdr();
    bool waitingForIdr = true;
    const auto phase3Deadline = std::chrono::steady_clock::now() + std::chrono::seconds(6);
    while (postBlankRx.load() < 4U && std::chrono::steady_clock::now() < phase3Deadline) {
        pumpAndPaint(++step);
        const MirrorFrameResult fr = mirrorSource.AcquireNextFrame();
        if (fr.Status == MirrorFrameStatus::Acquired && fr.GpuTexture != nullptr) {
            if (SUCCEEDED(encoder->EncodeGpuTexture(
                    fr.GpuTexture.Get(), fr.FrameSequence, static_cast<uint32_t>(fr.FrameSequence),
                    fr.CaptureQpcTime, fr.CaptureQpcTime, fr.QpcFrequency))) {
                EncodedFramePacket pkt{};
                while (encoder->TryPopEncodedFrame(pkt)) {
                    if (waitingForIdr) {
                        if (!pkt.IsKeyFrame) {
                            continue;
                        }
                        waitingForIdr = false;
                    }
                    (void)streamer.SubmitEncodedPacket(pkt, qpcFreq, startQpc, nullptr, nullptr, nullptr);
                }
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(16));
    }

    const uint64_t endBlankUs = ((QueryQpcNow() - startQpc) * 1000000ULL) / qpcFreq;
    const bool sentEndBlank = streamer.SendProtectedBlank(endBlankUs);
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    stopRxThread.store(true);
    rxThread.join();

    decoderValidator.Finish();
    const H264ValidationSummary decSummary = decoderValidator.GetSummary();
    const VideoEncoderMetricsSnapshot encSnap = encoder->GetMetricsSnapshot();
    const MirrorSourceMetricsSnapshot endMirSnap = mirrorSource.GetMirrorMetricsSnapshot();

    streamer.Stop();
    (void)lb_node_receiver_stop(rxSess);
    (void)lb_node_destroy(rxNode);
    decoderValidator.Shutdown();
    encoder->Shutdown();
    mirrorSource.Shutdown();
    destroyTestWindow();

    LbGlobalResourceCounters after{};
    after.abi = MakeAbiHeader<LbGlobalResourceCounters>();
    (void)lb_core_get_global_resource_counters(&after);

    const bool ok =
        !endMirSnap.IsRealDesktopExtension &&
        encSnap.HardwareEncoded &&
        encSnap.HardwareUrlPresent &&
        encSnap.D3d11AwareVerified &&
        !encSnap.SoftwareFallbackUsed &&
        sentMidBlank &&
        sentEndBlank &&
        (preBlankRx.load() >= 3U) &&
        (midBlanksRx.load() >= 1U) &&
        (staleNonIdrAfterBlank.load() == 0U) &&
        (postBlankIdrRecovered.load() >= 1U) &&
        (postBlankRx.load() >= 3U) &&
        (endBlanksRx.load() >= 1U) &&
        (decSummary.DecodeFailures == 0ULL) &&
        (decSummary.NalParseFailures == 0ULL) &&
        (after.active_instances == before.active_instances) &&
        (after.in_flight_buffers == before.in_flight_buffers) &&
        (after.rust_buffers_allocated == after.rust_buffers_released);

    std::printf(
        "[%s] %s isExtend=%u preBlankRx=%u midBlanks=%u staleNonIdr=%u idrRecovered=%u postBlankRx=%u endBlanks=%u decoded=%llu decErrors=%llu leaked_bufs=%lld\n",
        tag,
        ok ? "PASS" : "FAIL",
        endMirSnap.IsRealDesktopExtension ? 1U : 0U,
        preBlankRx.load(),
        midBlanksRx.load(),
        staleNonIdrAfterBlank.load(),
        postBlankIdrRecovered.load(),
        postBlankRx.load(),
        endBlanksRx.load(),
        static_cast<unsigned long long>(decSummary.FramesDecoded),
        static_cast<unsigned long long>(decSummary.DecodeFailures),
        static_cast<long long>(after.rust_buffers_allocated - after.rust_buffers_released));
    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}

} // namespace lumabridge::host

#endif
