// SPDX-License-Identifier: Apache-2.0
#include "../src/Config.h"
#include "../src/DisplayRenderer.h"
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
#include <string>
#include <unistd.h>
#include <vector>

using namespace lumabridge::linux_rx;

#define LB_TEST_CHECK(expr)                                                               \
    do {                                                                                  \
        if (!(expr)) {                                                                    \
            std::fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, #expr);        \
            return 1;                                                                     \
        }                                                                                 \
    } while (false)

int main() {
    // 1. Config persistence & validation tests
    {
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
        LB_TEST_CHECK(SaveReceiverConfigFile(path, cfg, err));

        ReceiverConfig loaded{};
        LB_TEST_CHECK(LoadReceiverConfigFile(path, loaded, err));
        LB_TEST_CHECK(loaded.friendlyName == cfg.friendlyName);
        LB_TEST_CHECK(loaded.transport == cfg.transport);
        LB_TEST_CHECK(loaded.bindAddr == cfg.bindAddr);
        LB_TEST_CHECK(loaded.width == 1920U && loaded.height == 1080U && loaded.fps == 60U);
        LB_TEST_CHECK(loaded.overlay);
        LB_TEST_CHECK(!loaded.allowSwFallback);
        LB_TEST_CHECK(!loaded.ciAutoApprovePairing);
        std::remove(path.c_str());

        const std::string badApprovalPath =
            "/tmp/lumabridge_rx_bad_approval_" + std::to_string(static_cast<long long>(::getpid())) + ".conf";
        {
            std::FILE* fp = std::fopen(badApprovalPath.c_str(), "w");
            LB_TEST_CHECK(fp != nullptr);
            std::fprintf(fp, "ci_auto_approve_pairing=true\n");
            std::fclose(fp);
        }
        ReceiverConfig rejected{};
        LB_TEST_CHECK(!LoadReceiverConfigFile(badApprovalPath, rejected, err));
        std::remove(badApprovalPath.c_str());

        ReceiverConfig bad{};
        bad.width = 100U;
        LB_TEST_CHECK(!ValidateReceiverConfig(bad, err));
    }

    // 2. Display backend auto-detection (Wayland vs X11 vs Headless)
    LB_TEST_CHECK(DetectDisplayBackend("wayland-1", ":0", false) == DisplayBackend::Wayland);
    LB_TEST_CHECK(DetectDisplayBackend("", ":0", false) == DisplayBackend::X11);
    LB_TEST_CHECK(DetectDisplayBackend(nullptr, nullptr, false) == DisplayBackend::Headless);
    LB_TEST_CHECK(DetectDisplayBackend("wayland-1", ":0", true) == DisplayBackend::Headless);

    // 3. BRIDGE_TERMINAL HUD rasterizer & ProtectedBlank black clear
    {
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
        LB_TEST_CHECK(foundHudPixel);

        DisplayRenderer headless{};
        std::string err{};
        LB_TEST_CHECK(headless.Initialize(w, h, false, false, true, true, err));
        bool quit = false;
        LB_TEST_CHECK(headless.PresentProtectedBlank(hud, quit, err));
        LB_TEST_CHECK(headless.ProtectedBlanksPresented() == 1ULL);
        headless.Shutdown();
    }

    // 4. Decoder diagnostic safety & real SW fallback initialization check
    {
        VaapiH264Decoder dec{};
        std::string err{};
        if (!dec.Initialize(false, "", err)) {
            LB_TEST_CHECK(err.find("VA-API") != std::string::npos);
        } else {
            LB_TEST_CHECK(dec.GetStats().vaapiActive);
            dec.Shutdown();
        }
        LB_TEST_CHECK(dec.Initialize(true, "", err));
        LB_TEST_CHECK(!dec.GetStats().backendName.empty());
        dec.Shutdown();
    }

    // 5. Real FFmpeg H.264 decode + DrainEndOfStream accounting (when H.264 encoder is present)
    {
        const AVCodec* encCodec = avcodec_find_encoder(AV_CODEC_ID_H264);
        std::vector<std::vector<uint8_t>> packets{};
        if (encCodec != nullptr) {
            AVCodecContext* encCtx = avcodec_alloc_context3(encCodec);
            LB_TEST_CHECK(encCtx != nullptr);
            encCtx->width = 64;
            encCtx->height = 64;
            encCtx->time_base = AVRational{1, 60};
            encCtx->framerate = AVRational{60, 1};
            encCtx->gop_size = 10;
            encCtx->max_b_frames = 0;
            encCtx->pix_fmt = AV_PIX_FMT_YUV420P;
            (void)av_opt_set(encCtx->priv_data, "tune", "zerolatency", 0);
            if (avcodec_open2(encCtx, encCodec, nullptr) == 0) {
                AVFrame* frame = av_frame_alloc();
                AVPacket* pkt = av_packet_alloc();
                LB_TEST_CHECK(frame != nullptr && pkt != nullptr);
                frame->format = encCtx->pix_fmt;
                frame->width = encCtx->width;
                frame->height = encCtx->height;
                LB_TEST_CHECK(av_frame_get_buffer(frame, 0) == 0);
                for (int i = 0; i < 3; ++i) {
                    LB_TEST_CHECK(av_frame_make_writable(frame) == 0);
                    for (int y = 0; y < frame->height; ++y) {
                        std::memset(frame->data[0] + y * frame->linesize[0], 16 + i * 40, static_cast<size_t>(frame->width));
                    }
                    for (int y = 0; y < frame->height / 2; ++y) {
                        std::memset(frame->data[1] + y * frame->linesize[1], 128, static_cast<size_t>(frame->width / 2));
                        std::memset(frame->data[2] + y * frame->linesize[2], 128, static_cast<size_t>(frame->width / 2));
                    }
                    frame->pts = i;
                    LB_TEST_CHECK(avcodec_send_frame(encCtx, frame) == 0);
                    while (avcodec_receive_packet(encCtx, pkt) == 0) {
                        packets.emplace_back(pkt->data, pkt->data + pkt->size);
                        av_packet_unref(pkt);
                    }
                }
                LB_TEST_CHECK(avcodec_send_frame(encCtx, nullptr) == 0);
                while (avcodec_receive_packet(encCtx, pkt) == 0) {
                    packets.emplace_back(pkt->data, pkt->data + pkt->size);
                    av_packet_unref(pkt);
                }
                av_packet_free(&pkt);
                av_frame_free(&frame);
            }
            avcodec_free_context(&encCtx);
        }

        if (packets.size() >= 3U) {
            VaapiH264Decoder dec{};
            std::string err{};
            LB_TEST_CHECK(dec.Initialize(true, "", err));
            uint64_t totalDecoded = 0ULL;
            for (size_t i = 0U; i < 3U; ++i) {
                std::vector<DecodedRgbaFrame> out{};
                LB_TEST_CHECK(dec.DecodePacket(packets[i].data(), packets[i].size(), out, err));
                totalDecoded += out.size();
            }
            std::vector<DecodedRgbaFrame> drained{};
            LB_TEST_CHECK(dec.DrainEndOfStream(drained, err));
            totalDecoded += drained.size();
            const DecoderStats st = dec.GetStats();
            LB_TEST_CHECK(st.packetsSubmitted == 3ULL);
            LB_TEST_CHECK(st.framesDecoded == 3ULL);
            LB_TEST_CHECK(totalDecoded == 3ULL);
            LB_TEST_CHECK(st.decodeErrors == 0ULL);
            LB_TEST_CHECK(st.sendDrops == 0ULL);
            LB_TEST_CHECK(st.inFlightPackets == 0ULL);
            dec.Shutdown();

            // 6. FlushForProtectedBlank security invariant: no stale frames drained after blank
            LB_TEST_CHECK(dec.Initialize(true, "", err));
            for (size_t i = 0U; i < 2U; ++i) {
                std::vector<DecodedRgbaFrame> out{};
                LB_TEST_CHECK(dec.DecodePacket(packets[i].data(), packets[i].size(), out, err));
            }
            dec.FlushForProtectedBlank();
            std::vector<DecodedRgbaFrame> postBlankDrain{};
            LB_TEST_CHECK(dec.DrainEndOfStream(postBlankDrain, err));
            LB_TEST_CHECK(postBlankDrain.empty());
            const DecoderStats blankSt = dec.GetStats();
            LB_TEST_CHECK(blankSt.flushesForProtectedBlank == 1ULL);
            LB_TEST_CHECK(blankSt.inFlightPackets == 0ULL);
            dec.Shutdown();
        }
    }

    // 7. DisplayRenderer separates FramesPresented vs ProtectedBlanksPresented & HUD N/A formatting
    {
        constexpr uint32_t w = 640U;
        constexpr uint32_t h = 240U;
        DisplayRenderer headless{};
        std::string err{};
        LB_TEST_CHECK(headless.Initialize(w, h, false, false, true, true, err));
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
        LB_TEST_CHECK(headless.PresentFrame(videoFrame, hud, quit, presUs, err));
        LB_TEST_CHECK(headless.FramesPresented() == 1ULL);
        LB_TEST_CHECK(headless.ProtectedBlanksPresented() == 0ULL);
        LB_TEST_CHECK(headless.PresentProtectedBlank(hud, quit, err));
        LB_TEST_CHECK(headless.FramesPresented() == 1ULL);
        LB_TEST_CHECK(headless.ProtectedBlanksPresented() == 1ULL);
        headless.Shutdown();
    }

    std::printf("[PASS] lumabridge-linux-receiver-tests (7/7)\n");
    return 0;
}
