// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace lumabridge::linux_rx {

enum class DrainState : uint8_t {
    NotAttempted = 0,
    CompletedClean = 1,
    CompletedWithResiduals = 2,
    DiscardedForProtectedBlank = 3,
    Failed = 4,
};

const char* DrainStateName(DrainState state) noexcept;

enum class DrainStepStatus : uint8_t {
    FrameProduced = 0,
    Eagain = 1,
    Eof = 2,
    Error = 3,
};

struct DecodedRgbaFrame {
    uint32_t width{0U};
    uint32_t height{0U};
    uint32_t pitchBytes{0U};
    std::vector<uint8_t> bgraPixels{};
};

/// H.264/libavcodec does not enforce 1:1 packet-to-frame bijection: `inFlightPackets` and
/// `residualPacketsAfterDrain` track the non-negative 1-AU-per-packet balance, while
/// `extraFramesBeyondSubmitted` records frames produced beyond pending submitted packets so
/// multi-frame packets never mask subsequent in-flight packets.
struct DecoderStats {
    bool vaapiActive{false};
    std::string backendName{"uninitialized"};
    uint64_t packetsSubmitted{0ULL};
    uint64_t framesDecoded{0ULL};
    uint64_t framesDecodedDuringDrain{0ULL};
    uint64_t extraFramesBeyondSubmitted{0ULL};
    uint64_t eagainRetries{0ULL};
    uint64_t sendDrops{0ULL};
    uint64_t decodeErrors{0ULL};
    uint64_t flushesForProtectedBlank{0ULL};
    uint64_t pendingDiscardedOnBlank{0ULL};
    uint64_t inFlightPackets{0ULL};
    DrainState drainState{DrainState::NotAttempted};
    uint64_t drainCompletions{0ULL};
    uint64_t drainFailures{0ULL};
    uint64_t residualPacketsAfterDrain{0ULL};

    uint64_t UnresolvedPendingPackets() const noexcept {
        return inFlightPackets + residualPacketsAfterDrain;
    }
};

/// Executes end-of-stream drain accounting without discarding residual or failed packets.
bool ExecuteEndOfStreamDrain(
    DecoderStats& stats,
    uint64_t& pendingPacketsSinceFlush,
    const std::function<DrainStepStatus()>& sendEof,
    const std::function<DrainStepStatus()>& receiveFrame,
    const std::function<void()>& flushCodec,
    std::string& outError);

/// Real FFmpeg libavcodec H.264 Annex-B decoder prioritizing Intel/AMD VA-API HW decode.
/// Software fallback is strictly refused unless `allowSwFallback` is explicitly enabled.
class VaapiH264Decoder final {
public:
    VaapiH264Decoder() noexcept = default;
    ~VaapiH264Decoder() noexcept;

    VaapiH264Decoder(const VaapiH264Decoder&) = delete;
    VaapiH264Decoder& operator=(const VaapiH264Decoder&) = delete;

    bool Initialize(bool allowSwFallback, const std::string& vaapiDevicePath, std::string& outError);
    bool DecodePacket(
        const uint8_t* annexBData,
        size_t sizeBytes,
        std::vector<DecodedRgbaFrame>& outFrames,
        std::string& outError);
    void FlushForProtectedBlank() noexcept;
    bool DrainEndOfStream(
        std::vector<DecodedRgbaFrame>& outFrames,
        std::string& outError);
    void Shutdown() noexcept;

    DecoderStats GetStats() const noexcept { return m_stats; }

private:
    DrainStepStatus ReceiveAndConvertOneFrame(
        std::vector<DecodedRgbaFrame>& outFrames,
        std::string& outError);
    bool DrainAvailableFrames(
        std::vector<DecodedRgbaFrame>& outFrames,
        std::string& outError);

    struct Impl;
    Impl* m_impl{nullptr};
    DecoderStats m_stats{};
};

} // namespace lumabridge::linux_rx
