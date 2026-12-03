// SPDX-License-Identifier: Apache-2.0
#include "../src/Config.h"
#include "../src/DisplayRenderer.h"
#include "../src/ProtectedBlankRecovery.h"
#include "../src/VaapiH264Decoder.h"

extern "C" {
#include <libavcodec/avcodec.h>
#include <libavutil/frame.h>
#include <libavutil/opt.h>
#include <libavutil/pixfmt.h>
}

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>
#include <unistd.h>
#include <vector>

using namespace lumabridge::linux_rx;

namespace {

enum class TestOutcome : uint8_t {
    Pass = 0,
    Fail = 1,
    Skip = 2,
};

struct TestResult {
    std::string name{};
    TestOutcome outcome{TestOutcome::Fail};
    std::string detail{};
};

#define LB_CHECK(expr)                                                                     \
    do {                                                                                   \
        if (!(expr)) {                                                                     \
            return TestOutcomeDetail(                                                      \
                TestOutcome::Fail,                                                         \
                std::string(__FILE__) + ":" + std::to_string(__LINE__) + ": " + #expr);    \
        }                                                                                  \
    } while (false)

struct TestOutcomeDetail {
    TestOutcome outcome{TestOutcome::Pass};
    std::string detail{};
};

struct AnnexBAccessUnit {
    bool isKeyframe{false};
    std::vector<uint8_t> bytes{};
};

bool FindStartCode(const std::vector<uint8_t>& data, size_t from, size_t& outOffset, size_t& outLen) {
    for (size_t i = from; i + 3U <= data.size(); ++i) {
        if (data[i] == 0x00U && data[i + 1U] == 0x00U) {
            if (data[i + 2U] == 0x01U) {
                outOffset = i;
                outLen = 3U;
                return true;
            }
            if (i + 4U <= data.size() && data[i + 2U] == 0x00U && data[i + 3U] == 0x01U) {
                outOffset = i;
                outLen = 4U;
                return true;
            }
        }
    }
    return false;
}

std::vector<AnnexBAccessUnit> SplitAnnexBAccessUnits(const std::vector<uint8_t>& raw) {
    std::vector<size_t> starts{};
    std::vector<size_t> codeLens{};
    size_t pos = 0U;
    size_t off = 0U;
    size_t len = 0U;
    while (FindStartCode(raw, pos, off, len)) {
        starts.push_back(off);
        codeLens.push_back(len);
        pos = off + len;
    }
    std::vector<AnnexBAccessUnit> units{};
    if (starts.empty()) {
        return units;
    }
    AnnexBAccessUnit current{};
    bool seenVcl = false;
    for (size_t i = 0U; i < starts.size(); ++i) {
        const size_t naluStart = starts[i];
        const size_t naluBody = naluStart + codeLens[i];
        const size_t naluEnd = (i + 1U < starts.size()) ? starts[i + 1U] : raw.size();
        if (naluBody >= naluEnd) {
            continue;
        }
        const uint8_t nalType = raw[naluBody] & 0x1FU;
        const bool isVcl = (nalType >= 1U && nalType <= 5U);
        const bool startsNewAu = seenVcl && (isVcl || nalType == 7U || nalType == 8U || nalType == 9U);
        if (startsNewAu && !current.bytes.empty()) {
            units.push_back(std::move(current));
            current = AnnexBAccessUnit{};
            seenVcl = false;
        }
        current.bytes.insert(
            current.bytes.end(),
            raw.begin() + static_cast<std::ptrdiff_t>(naluStart),
            raw.begin() + static_cast<std::ptrdiff_t>(naluEnd));
        if (nalType == 5U) {
            current.isKeyframe = true;
        }
        if (isVcl) {
            seenVcl = true;
        }
    }
    if (!current.bytes.empty()) {
        units.push_back(std::move(current));
    }
    return units;
}

bool LoadFileBytes(const std::string& path, std::vector<uint8_t>& outBytes) {
    std::ifstream ifs(path, std::ios::binary | std::ios::ate);
    if (!ifs.is_open()) {
        return false;
    }
    const std::streamsize sz = ifs.tellg();
    if (sz <= 0) {
        return false;
    }
    ifs.seekg(0, std::ios::beg);
    outBytes.resize(static_cast<size_t>(sz));
    return static_cast<bool>(ifs.read(reinterpret_cast<char*>(outBytes.data()), sz));
}

bool EncodeTwoColorFixtureInProcess(
    int maxBFrames,
    int framesPerColor,
    std::vector<AnnexBAccessUnit>& outUnits) {
    outUnits.clear();
    const AVCodec* encCodec = avcodec_find_encoder(AV_CODEC_ID_H264);
    if (encCodec == nullptr) {
        return false;
    }
    AVCodecContext* encCtx = avcodec_alloc_context3(encCodec);
    if (encCtx == nullptr) {
        return false;
    }
    encCtx->width = 64;
    encCtx->height = 64;
    encCtx->time_base = AVRational{1, 60};
    encCtx->framerate = AVRational{60, 1};
    encCtx->gop_size = framesPerColor;
    encCtx->keyint_min = framesPerColor;
    encCtx->max_b_frames = maxBFrames;
    encCtx->pix_fmt = AV_PIX_FMT_YUV420P;
    if (maxBFrames == 0) {
        (void)av_opt_set(encCtx->priv_data, "tune", "zerolatency", 0);
    }
    if (avcodec_open2(encCtx, encCodec, nullptr) < 0) {
        avcodec_free_context(&encCtx);
        return false;
    }
    AVFrame* frame = av_frame_alloc();
    AVPacket* pkt = av_packet_alloc();
    if (frame == nullptr || pkt == nullptr) {
        if (pkt != nullptr) {
            av_packet_free(&pkt);
        }
        if (frame != nullptr) {
            av_frame_free(&frame);
        }
        avcodec_free_context(&encCtx);
        return false;
    }
    frame->format = encCtx->pix_fmt;
    frame->width = encCtx->width;
    frame->height = encCtx->height;
    if (av_frame_get_buffer(frame, 0) != 0) {
        av_packet_free(&pkt);
        av_frame_free(&frame);
        avcodec_free_context(&encCtx);
        return false;
    }

    std::vector<uint8_t> rawStream{};
    const int totalFrames = framesPerColor * 2;
    for (int i = 0; i < totalFrames; ++i) {
        if (av_frame_make_writable(frame) != 0) {
            av_packet_free(&pkt);
            av_frame_free(&frame);
            avcodec_free_context(&encCtx);
            return false;
        }
        const bool isRed = (i < framesPerColor);
        // BT.601 limited range: Red ~(81, 90, 240), Blue ~(41, 240, 110)
        const uint8_t yVal = isRed ? 81U : 41U;
        const uint8_t uVal = isRed ? 90U : 240U;
        const uint8_t vVal = isRed ? 240U : 110U;
        for (int y = 0; y < frame->height; ++y) {
            std::memset(frame->data[0] + y * frame->linesize[0], yVal, static_cast<size_t>(frame->width));
        }
        for (int y = 0; y < frame->height / 2; ++y) {
            std::memset(frame->data[1] + y * frame->linesize[1], uVal, static_cast<size_t>(frame->width / 2));
            std::memset(frame->data[2] + y * frame->linesize[2], vVal, static_cast<size_t>(frame->width / 2));
        }
        frame->pts = i;
        frame->pict_type = (i == 0 || i == framesPerColor) ? AV_PICTURE_TYPE_I : AV_PICTURE_TYPE_NONE;
        if (avcodec_send_frame(encCtx, frame) != 0) {
            av_packet_free(&pkt);
            av_frame_free(&frame);
            avcodec_free_context(&encCtx);
            return false;
        }
        while (avcodec_receive_packet(encCtx, pkt) == 0) {
            rawStream.insert(rawStream.end(), pkt->data, pkt->data + pkt->size);
            av_packet_unref(pkt);
        }
    }
    if (avcodec_send_frame(encCtx, nullptr) == 0) {
        while (avcodec_receive_packet(encCtx, pkt) == 0) {
            rawStream.insert(rawStream.end(), pkt->data, pkt->data + pkt->size);
            av_packet_unref(pkt);
        }
    }
    av_packet_free(&pkt);
    av_frame_free(&frame);
    avcodec_free_context(&encCtx);

    outUnits = SplitAnnexBAccessUnits(rawStream);
    return !outUnits.empty();
}

void SampleCenterBgra(const DecodedRgbaFrame& frame, uint8_t& outB, uint8_t& outG, uint8_t& outR) {
    const uint32_t cx = frame.width / 2U;
    const uint32_t cy = frame.height / 2U;
    const size_t idx = static_cast<size_t>(cy) * frame.pitchBytes + static_cast<size_t>(cx) * 4U;
    outB = frame.bgraPixels[idx + 0U];
    outG = frame.bgraPixels[idx + 1U];
    outR = frame.bgraPixels[idx + 2U];
}

bool IsRedFrame(const DecodedRgbaFrame& frame) {
    if (frame.width < 4U || frame.height < 4U || frame.bgraPixels.size() < static_cast<size_t>(frame.pitchBytes) * frame.height) {
        return false;
    }
    uint8_t b = 0U, g = 0U, r = 0U;
    SampleCenterBgra(frame, b, g, r);
    return r > 180U && b < 80U && g < 80U;
}

bool IsBlueFrame(const DecodedRgbaFrame& frame) {
    if (frame.width < 4U || frame.height < 4U || frame.bgraPixels.size() < static_cast<size_t>(frame.pitchBytes) * frame.height) {
        return false;
    }
    uint8_t b = 0U, g = 0U, r = 0U;
    SampleCenterBgra(frame, b, g, r);
    return b > 180U && r < 80U && g < 80U;
}

bool LoadOrEncodeFixture(
    const std::string& path,
    int maxBFrames,
    int framesPerColor,
    std::vector<AnnexBAccessUnit>& outUnits,
    std::string& outReason) {
    outUnits.clear();
    if (!path.empty()) {
        std::vector<uint8_t> raw{};
        if (!LoadFileBytes(path, raw)) {
            outReason = "failed reading H.264 fixture: " + path;
            return false;
        }
        outUnits = SplitAnnexBAccessUnits(raw);
        if (outUnits.size() < 6U) {
            outReason = "H.264 fixture had fewer than 6 access units: " + path;
            return false;
        }
        return true;
    }
    if (EncodeTwoColorFixtureInProcess(maxBFrames, framesPerColor, outUnits) && outUnits.size() >= 6U) {
        return true;
    }
    outReason = "no --fixture-h264 provided and FFmpeg H.264 encoder unavailable";
    return false;
}

TestOutcomeDetail TestConfigPersistenceAndValidation() {
    ReceiverConfig cfg{};
    cfg.friendlyName = "ArchHyprlandLaptop";
    cfg.transport = "quic-datagram";
    cfg.bindAddr = "0.0.0.0:4242";
    cfg.width = 1920U;
    cfg.height = 1080U;
    cfg.fps = 60U;
    cfg.overlay = true;
    cfg.allowSwFallback = false;

    std::string err{};
    const std::string path =
        "/tmp/lumabridge_rx_unit_test_" + std::to_string(static_cast<long long>(::getpid())) + ".conf";
    LB_CHECK(SaveReceiverConfigFile(path, cfg, err));

    ReceiverConfig loaded{};
    LB_CHECK(LoadReceiverConfigFile(path, loaded, err));
    LB_CHECK(loaded.friendlyName == cfg.friendlyName);
    LB_CHECK(loaded.transport == cfg.transport);
    LB_CHECK(loaded.bindAddr == cfg.bindAddr);
    LB_CHECK(loaded.width == 1920U && loaded.height == 1080U && loaded.fps == 60U);
    LB_CHECK(loaded.overlay);
    LB_CHECK(!loaded.allowSwFallback);
    LB_CHECK(!loaded.ciAutoApprovePairing);
    std::remove(path.c_str());

    const std::string badApprovalPath =
        "/tmp/lumabridge_rx_bad_approval_" + std::to_string(static_cast<long long>(::getpid())) + ".conf";
    {
        std::FILE* fp = std::fopen(badApprovalPath.c_str(), "w");
        LB_CHECK(fp != nullptr);
        std::fprintf(fp, "ci_auto_approve_pairing=true\n");
        std::fclose(fp);
    }
    ReceiverConfig rejected{};
    LB_CHECK(!LoadReceiverConfigFile(badApprovalPath, rejected, err));
    std::remove(badApprovalPath.c_str());

    ReceiverConfig bad{};
    bad.width = 100U;
    LB_CHECK(!ValidateReceiverConfig(bad, err));
    return {TestOutcome::Pass, {}};
}

TestOutcomeDetail TestDisplayBackendAutoDetection() {
    LB_CHECK(DetectDisplayBackend("wayland-1", ":0", false) == DisplayBackend::Wayland);
    LB_CHECK(DetectDisplayBackend("", ":0", false) == DisplayBackend::X11);
    LB_CHECK(DetectDisplayBackend(nullptr, nullptr, false) == DisplayBackend::Headless);
    LB_CHECK(DetectDisplayBackend("wayland-1", ":0", true) == DisplayBackend::Headless);
    return {TestOutcome::Pass, {}};
}

TestOutcomeDetail TestHudRasterizerAndProtectedBlankClear() {
    constexpr uint32_t w = 640U;
    constexpr uint32_t h = 240U;
    std::vector<uint8_t> fb(w * h * 4U, 0x10U);
    HudTelemetryOverlay hud{};
    hud.transport = "quic-datagram";
    hud.displayBackend = "wayland";
    hud.decodeBackend = "vaapi";
    hud.width = 1920U;
    hud.height = 1080U;
    hud.framesDelivered = 120U;
    hud.framesDecoded = 120U;
    RenderBridgeTerminalHud(fb.data(), w, h, w * 4U, hud);

    bool foundHudPixel = false;
    for (size_t i = 0; i < fb.size(); i += 4) {
        if (fb[i + 1] == 0xFFU && fb[i] == 0x90U) {
            foundHudPixel = true;
            break;
        }
    }
    LB_CHECK(foundHudPixel);

    DisplayRenderer headless{};
    std::string err{};
    LB_CHECK(headless.Initialize(w, h, false, false, true, true, err));
    bool quit = false;
    LB_CHECK(headless.PresentProtectedBlank(hud, quit, err));
    LB_CHECK(headless.ProtectedBlanksPresented() == 1ULL);
    headless.Shutdown();
    return {TestOutcome::Pass, {}};
}

TestOutcomeDetail TestDecoderDiagnosticSafetyAndSwFallback() {
    VaapiH264Decoder dec{};
    std::string err{};
    if (!dec.Initialize(false, "", err)) {
        LB_CHECK(err.find("VA-API") != std::string::npos);
    } else {
        LB_CHECK(dec.GetStats().vaapiActive);
        dec.Shutdown();
    }
    LB_CHECK(dec.Initialize(true, "", err));
    LB_CHECK(!dec.GetStats().backendName.empty());
    dec.Shutdown();
    return {TestOutcome::Pass, {}};
}

TestOutcomeDetail TestRealH264DecodeAndCleanEofDrain(
    const std::vector<AnnexBAccessUnit>& zerolatencyUnits,
    const std::string& skipReason) {
    if (zerolatencyUnits.size() < 6U) {
        return {TestOutcome::Skip, skipReason};
    }

    VaapiH264Decoder dec{};
    std::string err{};
    LB_CHECK(dec.Initialize(true, "", err));
    uint64_t totalDecoded = 0ULL;
    for (size_t i = 0U; i < 6U; ++i) {
        std::vector<DecodedRgbaFrame> out{};
        LB_CHECK(dec.DecodePacket(zerolatencyUnits[i].bytes.data(), zerolatencyUnits[i].bytes.size(), out, err));
        totalDecoded += out.size();
    }
    std::vector<DecodedRgbaFrame> drained{};
    LB_CHECK(dec.DrainEndOfStream(drained, err));
    totalDecoded += drained.size();

    const DecoderStats st = dec.GetStats();
    LB_CHECK(st.packetsSubmitted == 6ULL);
    LB_CHECK(st.framesDecoded == 6ULL);
    LB_CHECK(totalDecoded == 6ULL);
    LB_CHECK(st.decodeErrors == 0ULL);
    LB_CHECK(st.sendDrops == 0ULL);
    LB_CHECK(st.drainState == DrainState::CompletedClean);
    LB_CHECK(st.drainCompletions == 1ULL);
    LB_CHECK(st.drainFailures == 0ULL);
    LB_CHECK(st.residualPacketsAfterDrain == 0ULL);
    LB_CHECK(st.inFlightPackets == 0ULL);
    LB_CHECK(st.UnresolvedPendingPackets() == 0ULL);
    dec.Shutdown();
    return {TestOutcome::Pass, {}};
}

TestOutcomeDetail TestF17DrainAccountingEagainResidualsAndFailures(
    const std::vector<AnnexBAccessUnit>& bufferedUnits,
    const std::string& skipReason) {
    // (a) EAGAIN on EOF send -> drains buffered frames -> retries EOF -> CompletedClean
    {
        DecoderStats stats{};
        stats.packetsSubmitted = 4ULL;
        stats.framesDecoded = 2ULL;
        stats.inFlightPackets = 2ULL;
        uint64_t pending = 2ULL;
        int sendCalls = 0;
        int recvCalls = 0;
        bool flushed = false;
        std::string err{};

        const bool ok = ExecuteEndOfStreamDrain(
            stats,
            pending,
            [&]() -> DrainStepStatus {
                ++sendCalls;
                if (sendCalls <= 2) {
                    return DrainStepStatus::Eagain;
                }
                return DrainStepStatus::Eof;
            },
            [&]() -> DrainStepStatus {
                ++recvCalls;
                if (recvCalls == 1 || recvCalls == 3) {
                    return DrainStepStatus::FrameProduced;
                }
                if (recvCalls <= 4) {
                    return DrainStepStatus::Eagain;
                }
                return DrainStepStatus::Eof;
            },
            [&]() { flushed = true; },
            err);

        LB_CHECK(ok);
        LB_CHECK(flushed);
        LB_CHECK(stats.eagainRetries == 2ULL);
        LB_CHECK(stats.framesDecoded == 4ULL);
        LB_CHECK(stats.framesDecodedDuringDrain == 2ULL);
        LB_CHECK(stats.drainState == DrainState::CompletedClean);
        LB_CHECK(stats.drainCompletions == 1ULL);
        LB_CHECK(stats.drainFailures == 0ULL);
        LB_CHECK(stats.residualPacketsAfterDrain == 0ULL);
        LB_CHECK(stats.UnresolvedPendingPackets() == 0ULL);
    }

    // (b) EAGAIN retry exhaustion on EOF send preserves inFlightPackets and marks Failed
    {
        DecoderStats stats{};
        stats.packetsSubmitted = 5ULL;
        stats.framesDecoded = 2ULL;
        stats.inFlightPackets = 3ULL;
        uint64_t pending = 3ULL;
        bool flushed = false;
        std::string err{};

        const bool ok = ExecuteEndOfStreamDrain(
            stats,
            pending,
            [&]() -> DrainStepStatus { return DrainStepStatus::Eagain; },
            [&]() -> DrainStepStatus { return DrainStepStatus::Eagain; },
            [&]() { flushed = true; },
            err);

        LB_CHECK(!ok);
        LB_CHECK(!flushed);
        LB_CHECK(stats.drainState == DrainState::Failed);
        LB_CHECK(stats.drainFailures == 1ULL);
        LB_CHECK(stats.inFlightPackets == 3ULL);
        LB_CHECK(stats.UnresolvedPendingPackets() == 3ULL);
    }

    // (c) Send EOF error preserves inFlightPackets and marks Failed
    {
        DecoderStats stats{};
        stats.packetsSubmitted = 4ULL;
        stats.framesDecoded = 1ULL;
        stats.inFlightPackets = 3ULL;
        uint64_t pending = 3ULL;
        bool flushed = false;
        std::string err{};

        const bool ok = ExecuteEndOfStreamDrain(
            stats,
            pending,
            [&]() -> DrainStepStatus { return DrainStepStatus::Error; },
            [&]() -> DrainStepStatus { return DrainStepStatus::Eof; },
            [&]() { flushed = true; },
            err);

        LB_CHECK(!ok);
        LB_CHECK(!flushed);
        LB_CHECK(stats.drainState == DrainState::Failed);
        LB_CHECK(stats.drainFailures == 1ULL);
        LB_CHECK(stats.inFlightPackets == 3ULL);
        LB_CHECK(stats.UnresolvedPendingPackets() == 3ULL);
    }

    // (d) Receive error mid-drain preserves remaining inFlightPackets
    {
        DecoderStats stats{};
        stats.packetsSubmitted = 4ULL;
        stats.framesDecoded = 1ULL;
        stats.inFlightPackets = 3ULL;
        uint64_t pending = 3ULL;
        int rxCalls = 0;
        bool flushed = false;
        std::string err{};

        const bool ok = ExecuteEndOfStreamDrain(
            stats,
            pending,
            [&]() -> DrainStepStatus { return DrainStepStatus::Eof; },
            [&]() -> DrainStepStatus {
                ++rxCalls;
                return (rxCalls == 1) ? DrainStepStatus::FrameProduced : DrainStepStatus::Error;
            },
            [&]() { flushed = true; },
            err);

        LB_CHECK(!ok);
        LB_CHECK(!flushed);
        LB_CHECK(stats.drainState == DrainState::Failed);
        LB_CHECK(stats.drainFailures == 1ULL);
        LB_CHECK(stats.inFlightPackets == 2ULL);
        LB_CHECK(stats.UnresolvedPendingPackets() == 2ULL);
    }

    // (e) Real FFmpeg uninitialized DrainEndOfStream reports failure
    {
        VaapiH264Decoder uninit{};
        std::vector<DecodedRgbaFrame> out{};
        std::string err{};
        LB_CHECK(!uninit.DrainEndOfStream(out, err));
        LB_CHECK(uninit.GetStats().drainState == DrainState::Failed);
        LB_CHECK(uninit.GetStats().drainFailures == 1ULL);
    }

    // (f) Residual packets after EOF drain are preserved before reset (CompletedWithResiduals)
    {
        DecoderStats stats{};
        stats.packetsSubmitted = 3ULL;
        stats.framesDecoded = 1ULL;
        stats.inFlightPackets = 2ULL;
        uint64_t pending = 2ULL;
        int rxCalls = 0;
        bool flushed = false;
        std::string err{};

        const bool ok = ExecuteEndOfStreamDrain(
            stats,
            pending,
            [&]() -> DrainStepStatus { return DrainStepStatus::Eof; },
            [&]() -> DrainStepStatus {
                ++rxCalls;
                return (rxCalls == 1) ? DrainStepStatus::FrameProduced : DrainStepStatus::Eof;
            },
            [&]() { flushed = true; },
            err);

        LB_CHECK(ok);
        LB_CHECK(flushed);
        LB_CHECK(stats.drainState == DrainState::CompletedWithResiduals);
        LB_CHECK(stats.drainCompletions == 1ULL);
        LB_CHECK(stats.framesDecoded == 2ULL);
        LB_CHECK(stats.framesDecodedDuringDrain == 1ULL);
        LB_CHECK(stats.residualPacketsAfterDrain == 1ULL);
        LB_CHECK(stats.inFlightPackets == 0ULL);
        LB_CHECK(stats.UnresolvedPendingPackets() == 1ULL);
    }

    // (g) Multi-frame packet cannot mask a later residual pending packet
    {
        DecoderStats stats{};
        // Packet 1 produced 2 frames (clamped pending=0, extraFramesBeyondSubmitted=1);
        // Packet 2 is still in flight (pending=1) and produces 0 frames on EOF.
        stats.packetsSubmitted = 2ULL;
        stats.framesDecoded = 2ULL;
        stats.extraFramesBeyondSubmitted = 1ULL;
        stats.inFlightPackets = 1ULL;
        uint64_t pending = 1ULL;
        bool flushed = false;
        std::string err{};

        const bool ok = ExecuteEndOfStreamDrain(
            stats,
            pending,
            [&]() -> DrainStepStatus { return DrainStepStatus::Eof; },
            [&]() -> DrainStepStatus { return DrainStepStatus::Eof; },
            [&]() { flushed = true; },
            err);

        LB_CHECK(ok);
        LB_CHECK(flushed);
        LB_CHECK(stats.drainState == DrainState::CompletedWithResiduals);
        LB_CHECK(stats.extraFramesBeyondSubmitted == 1ULL);
        LB_CHECK(stats.residualPacketsAfterDrain == 1ULL);
        LB_CHECK(stats.UnresolvedPendingPackets() == 1ULL);
    }

    // (h) Real FFmpeg buffered packet (inFlightPackets == 1) drained cleanly on EOF
    if (bufferedUnits.empty()) {
        return {TestOutcome::Skip, skipReason};
    }
    VaapiH264Decoder dec{};
    std::string err{};
    LB_CHECK(dec.Initialize(true, "", err));
    std::vector<DecodedRgbaFrame> out{};
    LB_CHECK(dec.DecodePacket(bufferedUnits[0].bytes.data(), bufferedUnits[0].bytes.size(), out, err));
    LB_CHECK(out.empty());
    LB_CHECK(dec.GetStats().inFlightPackets == 1ULL);

    std::vector<DecodedRgbaFrame> drained{};
    LB_CHECK(dec.DrainEndOfStream(drained, err));
    LB_CHECK(drained.size() == 1U);
    const DecoderStats st = dec.GetStats();
    LB_CHECK(st.drainState == DrainState::CompletedClean);
    LB_CHECK(st.drainCompletions == 1ULL);
    LB_CHECK(st.framesDecodedDuringDrain == 1ULL);
    LB_CHECK(st.residualPacketsAfterDrain == 0ULL);
    LB_CHECK(st.inFlightPackets == 0ULL);
    LB_CHECK(st.UnresolvedPendingPackets() == 0ULL);
    dec.Shutdown();
    return {TestOutcome::Pass, {}};
}

TestOutcomeDetail TestF19ProtectedBlankFlushAndPixelRecoveryZerolatency(
    const std::vector<AnnexBAccessUnit>& zerolatencyUnits,
    const std::string& skipReason) {
    if (zerolatencyUnits.size() < 12U) {
        return {TestOutcome::Skip, skipReason};
    }

    VaapiH264Decoder dec{};
    std::string err{};
    LB_CHECK(dec.Initialize(true, "", err));
    ProtectedBlankRecoveryController recovery{};

    // Decode pre-blank RED GOP1 (indices 0..3)
    for (size_t i = 0U; i < 4U; ++i) {
        std::vector<DecodedRgbaFrame> out{};
        LB_CHECK(dec.DecodePacket(zerolatencyUnits[i].bytes.data(), zerolatencyUnits[i].bytes.size(), out, err));
        LB_CHECK(!out.empty());
        LB_CHECK(IsRedFrame(out[0]));
    }

    // Trigger ProtectedBlank: flush decoder and gate recovery
    dec.FlushForProtectedBlank();
    recovery.OnProtectedBlank();
    LB_CHECK(dec.GetStats().drainState == DrainState::DiscardedForProtectedBlank);
    LB_CHECK(recovery.IsProtectedBlankActive());
    LB_CHECK(!recovery.ShouldDrainOnSessionClose());

    // Remaining pre-blank P-frames (indices 4..5) must be dropped, never decoded
    for (size_t i = 4U; i < 6U; ++i) {
        LB_CHECK(!zerolatencyUnits[i].isKeyframe);
        LB_CHECK(recovery.EvaluateIncomingPacket(false, 1U) == PacketGateAction::DropPostBlankNonIdr);
    }
    LB_CHECK(recovery.DroppedNonIdr() == 2ULL);

    // Post-blank BLUE GOP2 IDR (index 6) recovers first valid non-RED frame
    LB_CHECK(zerolatencyUnits[6].isKeyframe);
    LB_CHECK(recovery.EvaluateIncomingPacket(true, 2U) == PacketGateAction::SubmitToDecoder);
    std::vector<DecodedRgbaFrame> postOut{};
    LB_CHECK(dec.DecodePacket(zerolatencyUnits[6].bytes.data(), zerolatencyUnits[6].bytes.size(), postOut, err));
    LB_CHECK(!postOut.empty());
    LB_CHECK(!IsRedFrame(postOut[0]));
    LB_CHECK(IsBlueFrame(postOut[0]));
    LB_CHECK(!recovery.OnPacketDecoded(true, 2U, true, postOut.size()));
    LB_CHECK(!recovery.IsProtectedBlankActive());
    LB_CHECK(recovery.KeyframesAccepted() == 1ULL);
    LB_CHECK(recovery.ImagesRecovered() == 1ULL);
    LB_CHECK(recovery.ShouldDrainOnSessionClose());

    dec.Shutdown();
    return {TestOutcome::Pass, {}};
}

TestOutcomeDetail TestF19ProtectedBlankKeyframeWithoutImmediateFrame(
    const std::vector<AnnexBAccessUnit>& bufferedUnits,
    const std::string& skipReason) {
    if (bufferedUnits.size() < 18U) {
        return {TestOutcome::Skip, skipReason};
    }

    // Buffered B-frame stream (-bf 2): keyframe accepted buffers before outputting image.
    VaapiH264Decoder dec{};
    std::string err{};
    LB_CHECK(dec.Initialize(true, "", err));
    ProtectedBlankRecoveryController recovery{};

    // Decode RED GOP1 (indices 0..5)
    for (size_t i = 0U; i < 6U; ++i) {
        std::vector<DecodedRgbaFrame> out{};
        LB_CHECK(dec.DecodePacket(bufferedUnits[i].bytes.data(), bufferedUnits[i].bytes.size(), out, err));
    }

    dec.FlushForProtectedBlank();
    recovery.OnProtectedBlank();
    LB_CHECK(recovery.IsProtectedBlankActive());
    LB_CHECK(!recovery.ShouldDrainOnSessionClose());

    // Find BLUE GOP2 IDR (index >= 9)
    size_t blueIdrIdx = 0U;
    for (size_t i = 9U; i < bufferedUnits.size(); ++i) {
        if (bufferedUnits[i].isKeyframe) {
            blueIdrIdx = i;
            break;
        }
    }
    LB_CHECK(blueIdrIdx >= 9U);

    // Submit BLUE IDR: accepted by decoder with 0 immediate frames due to B-frame reordering.
    LB_CHECK(recovery.EvaluateIncomingPacket(true, 2U) == PacketGateAction::SubmitToDecoder);
    std::vector<DecodedRgbaFrame> idrOut{};
    LB_CHECK(dec.DecodePacket(bufferedUnits[blueIdrIdx].bytes.data(), bufferedUnits[blueIdrIdx].bytes.size(), idrOut, err));
    LB_CHECK(idrOut.empty());
    LB_CHECK(!recovery.OnPacketDecoded(true, 2U, true, idrOut.size()));
    LB_CHECK(recovery.State() == ProtectedBlankRecoveryState::BlankKeyframeAcceptedAwaitingImage);
    LB_CHECK(recovery.IsProtectedBlankActive());
    LB_CHECK(recovery.KeyframesAccepted() == 1ULL);
    LB_CHECK(recovery.ImagesRecovered() == 0ULL);
    LB_CHECK(!recovery.ShouldDrainOnSessionClose());

    // Subsequent same-GOP packets must be admitted without deadlock until first BLUE image emerges.
    bool sawRecoveredImage = false;
    for (size_t i = blueIdrIdx + 1U; i < bufferedUnits.size(); ++i) {
        const bool isKey = bufferedUnits[i].isKeyframe;
        LB_CHECK(recovery.EvaluateIncomingPacket(isKey, 2U) == PacketGateAction::SubmitToDecoder);
        std::vector<DecodedRgbaFrame> out{};
        LB_CHECK(dec.DecodePacket(bufferedUnits[i].bytes.data(), bufferedUnits[i].bytes.size(), out, err));
        LB_CHECK(!recovery.OnPacketDecoded(isKey, 2U, true, out.size()));
        for (const auto& f : out) {
            LB_CHECK(!IsRedFrame(f));
            LB_CHECK(IsBlueFrame(f));
            sawRecoveredImage = true;
        }
    }
    LB_CHECK(sawRecoveredImage);
    LB_CHECK(recovery.State() == ProtectedBlankRecoveryState::Normal);
    LB_CHECK(!recovery.IsProtectedBlankActive());
    LB_CHECK(recovery.ImagesRecovered() >= 1ULL);
    LB_CHECK(recovery.ShouldDrainOnSessionClose());
    dec.Shutdown();

    return {TestOutcome::Pass, {}};
}

TestOutcomeDetail TestF19RecoveryGopLossSecondBlankAndShutdownGating() {
    ProtectedBlankRecoveryController recovery{};
    recovery.OnProtectedBlank();

    // Keyframe accepted without image in GOP 10
    LB_CHECK(recovery.EvaluateIncomingPacket(true, 10U) == PacketGateAction::SubmitToDecoder);
    LB_CHECK(!recovery.OnPacketDecoded(true, 10U, true, 0U));
    LB_CHECK(recovery.State() == ProtectedBlankRecoveryState::BlankKeyframeAcceptedAwaitingImage);
    LB_CHECK(!recovery.ShouldDrainOnSessionClose());

    // GOP loss: P-frame arrives from GOP 11 -> must flush & drop, reset to BlankAwaitingKeyframe
    LB_CHECK(recovery.EvaluateIncomingPacket(false, 11U) == PacketGateAction::FlushAndDropGopMismatch);
    LB_CHECK(recovery.State() == ProtectedBlankRecoveryState::BlankAwaitingKeyframe);
    LB_CHECK(recovery.GopMismatchResets() == 1ULL);
    LB_CHECK(recovery.DroppedNonIdr() == 1ULL);

    // Another IDR accepted without immediate image in GOP 12, then a second ProtectedBlank arrives
    LB_CHECK(recovery.EvaluateIncomingPacket(true, 12U) == PacketGateAction::SubmitToDecoder);
    LB_CHECK(!recovery.OnPacketDecoded(true, 12U, true, 0U));
    LB_CHECK(recovery.State() == ProtectedBlankRecoveryState::BlankKeyframeAcceptedAwaitingImage);
    recovery.OnProtectedBlank();
    LB_CHECK(recovery.State() == ProtectedBlankRecoveryState::BlankAwaitingKeyframe);
    LB_CHECK(!recovery.ShouldDrainOnSessionClose());

    // Fresh IDR in GOP 13 produces image -> Normal, drain allowed on clean shutdown
    LB_CHECK(recovery.EvaluateIncomingPacket(true, 13U) == PacketGateAction::SubmitToDecoder);
    LB_CHECK(!recovery.OnPacketDecoded(true, 13U, true, 1U));
    LB_CHECK(recovery.State() == ProtectedBlankRecoveryState::Normal);
    LB_CHECK(recovery.ShouldDrainOnSessionClose());

    // Normative gopId == 0 initialization: IDR(0) accepted without image -> P(1) rejected
    recovery.OnProtectedBlank();
    LB_CHECK(recovery.EvaluateIncomingPacket(true, 0U) == PacketGateAction::SubmitToDecoder);
    LB_CHECK(!recovery.OnPacketDecoded(true, 0U, true, 0U));
    LB_CHECK(recovery.State() == ProtectedBlankRecoveryState::BlankKeyframeAcceptedAwaitingImage);
    LB_CHECK(recovery.EvaluateIncomingPacket(false, 1U) == PacketGateAction::FlushAndDropGopMismatch);
    LB_CHECK(recovery.State() == ProtectedBlankRecoveryState::BlankAwaitingKeyframe);

    // Normative u16 wraparound 65535 -> 0: IDR(65535) accepted without image -> P(0) rejected
    LB_CHECK(recovery.EvaluateIncomingPacket(true, 65535U) == PacketGateAction::SubmitToDecoder);
    LB_CHECK(!recovery.OnPacketDecoded(true, 65535U, true, 0U));
    LB_CHECK(recovery.EvaluateIncomingPacket(false, 0U) == PacketGateAction::FlushAndDropGopMismatch);
    LB_CHECK(recovery.State() == ProtectedBlankRecoveryState::BlankAwaitingKeyframe);

    // Superseding IDR with different GOP during BlankKeyframeAcceptedAwaitingImage must flush first
    LB_CHECK(recovery.EvaluateIncomingPacket(true, 65535U) == PacketGateAction::SubmitToDecoder);
    LB_CHECK(!recovery.OnPacketDecoded(true, 65535U, true, 0U));
    LB_CHECK(recovery.EvaluateIncomingPacket(true, 0U) == PacketGateAction::FlushAndSubmitKeyframe);
    LB_CHECK(recovery.SupersededRecoveryResets() == 1ULL);
    LB_CHECK(recovery.State() == ProtectedBlankRecoveryState::BlankAwaitingKeyframe);
    // Failed decode on post-blank keyframe keeps blank active and requests flush
    LB_CHECK(recovery.OnPacketDecoded(true, 0U, false, 1U));
    LB_CHECK(recovery.IsProtectedBlankActive());
    // Successful recovery on GOP 0
    LB_CHECK(!recovery.OnPacketDecoded(true, 0U, true, 1U));
    LB_CHECK(recovery.State() == ProtectedBlankRecoveryState::Normal);
    return {TestOutcome::Pass, {}};
}

TestOutcomeDetail TestDisplayRendererSeparatesFramesAndBlanks() {
    constexpr uint32_t w = 640U;
    constexpr uint32_t h = 240U;
    DisplayRenderer headless{};
    std::string err{};
    LB_CHECK(headless.Initialize(w, h, false, false, true, true, err));
    HudTelemetryOverlay hud{};
    hud.clockSyncAvailable = false;
    hud.e2eAvailable = false;
    DecodedRgbaFrame videoFrame{};
    videoFrame.width = w;
    videoFrame.height = h;
    videoFrame.pitchBytes = w * 4U;
    videoFrame.bgraPixels.assign(static_cast<size_t>(w) * h * 4U, 0x22U);
    bool quit = false;
    uint64_t presUs = 0ULL;
    LB_CHECK(headless.PresentFrame(videoFrame, hud, quit, presUs, err));
    LB_CHECK(headless.FramesPresented() == 1ULL);
    LB_CHECK(headless.ProtectedBlanksPresented() == 0ULL);
    LB_CHECK(headless.PresentProtectedBlank(hud, quit, err));
    LB_CHECK(headless.FramesPresented() == 1ULL);
    LB_CHECK(headless.ProtectedBlanksPresented() == 1ULL);
    headless.Shutdown();
    return {TestOutcome::Pass, {}};
}

} // namespace

int main(int argc, char** argv) {
    bool requireAllTests = false;
    std::string fixturePath{};
    std::string bufferedFixturePath{};

    if (const char* envPath = std::getenv("LUMABRIDGE_TEST_H264_FIXTURE")) {
        fixturePath = envPath;
    }
    if (const char* envBufPath = std::getenv("LUMABRIDGE_TEST_BUFFERED_H264_FIXTURE")) {
        bufferedFixturePath = envBufPath;
    }

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--require-all-tests") {
            requireAllTests = true;
        } else if (arg == "--fixture-h264" && i + 1 < argc) {
            fixturePath = argv[++i];
        } else if (arg == "--fixture-buffered-h264" && i + 1 < argc) {
            bufferedFixturePath = argv[++i];
        }
    }

    std::vector<AnnexBAccessUnit> zerolatencyUnits{};
    std::string zlSkipReason{};
    (void)LoadOrEncodeFixture(fixturePath, 0, 6, zerolatencyUnits, zlSkipReason);

    std::vector<AnnexBAccessUnit> bufferedUnits{};
    std::string bufSkipReason{};
    (void)LoadOrEncodeFixture(bufferedFixturePath, 2, 9, bufferedUnits, bufSkipReason);

    std::vector<TestResult> results{};
    auto record = [&](const char* name, const TestOutcomeDetail& res) {
        results.push_back(TestResult{name, res.outcome, res.detail});
        if (res.outcome == TestOutcome::Pass) {
            std::printf("[PASS] %s\n", name);
        } else if (res.outcome == TestOutcome::Skip) {
            std::printf("[SKIP] %s (%s)\n", name, res.detail.c_str());
        } else {
            std::fprintf(stderr, "[FAIL] %s (%s)\n", name, res.detail.c_str());
        }
    };

    record("config_persistence_and_validation", TestConfigPersistenceAndValidation());
    record("display_backend_auto_detection", TestDisplayBackendAutoDetection());
    record("hud_rasterizer_and_protected_blank_clear", TestHudRasterizerAndProtectedBlankClear());
    record("decoder_diagnostic_safety_and_sw_fallback", TestDecoderDiagnosticSafetyAndSwFallback());
    record("real_h264_decode_and_clean_eof_drain", TestRealH264DecodeAndCleanEofDrain(zerolatencyUnits, zlSkipReason));
    record("f17_drain_accounting_eagain_residuals_and_failures", TestF17DrainAccountingEagainResidualsAndFailures(bufferedUnits, bufSkipReason));
    record("f19_protected_blank_flush_and_pixel_recovery_zerolatency", TestF19ProtectedBlankFlushAndPixelRecoveryZerolatency(zerolatencyUnits, zlSkipReason));
    record("f19_protected_blank_keyframe_accepted_without_immediate_frame", TestF19ProtectedBlankKeyframeWithoutImmediateFrame(bufferedUnits, bufSkipReason));
    record("f19_recovery_gop_loss_second_blank_and_shutdown_gating", TestF19RecoveryGopLossSecondBlankAndShutdownGating());
    record("display_renderer_separates_frames_and_blanks", TestDisplayRendererSeparatesFramesAndBlanks());

    size_t passed = 0U;
    size_t failed = 0U;
    size_t skipped = 0U;
    for (const auto& r : results) {
        if (r.outcome == TestOutcome::Pass) {
            ++passed;
        } else if (r.outcome == TestOutcome::Fail) {
            ++failed;
        } else {
            ++skipped;
        }
    }

    const size_t total = results.size();
    if (failed == 0U && skipped == 0U && passed == total) {
        std::printf(
            "[PASS] lumabridge-linux-receiver-tests (passed=%zu/%zu, failed=0, skipped=0)\n",
            passed,
            total);
        return 0;
    }
    if (failed == 0U && skipped > 0U && !requireAllTests) {
        std::printf(
            "[PARTIAL] lumabridge-linux-receiver-tests (passed=%zu/%zu, failed=0, skipped=%zu)\n",
            passed,
            total,
            skipped);
        return 0;
    }
    std::fprintf(
        stderr,
        "[FAIL] lumabridge-linux-receiver-tests (passed=%zu/%zu, failed=%zu, skipped=%zu, require_all=%s)\n",
        passed,
        total,
        failed,
        skipped,
        requireAllTests ? "true" : "false");
    return 1;
}
