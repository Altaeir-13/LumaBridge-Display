// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <cstdint>
#include <string>

#include "NvencH264Encoder.h"

namespace lumabridge::host {

struct M2LanStreamConfig {
    std::string friendlyName{"Win11-NVENC-Host"};
    std::string transport{"quic-datagram"};
    std::string pairAddr{};
    std::string opAddr{};
    std::string pin{};
    std::string peerDeviceIdHex{};
    uint16_t width{1920U};
    uint16_t height{1080U};
    uint16_t fps{60U};
    uint32_t initialBitrateBps{15000000U};
    bool useSelftestLoopbackApproval{false};
};

struct M2LanStreamMetricsSnapshot {
    bool Active{false};
    uint64_t PacketsSubmittedToTransport{0ULL};
    /// Packets accepted into the Rust TX scheduler (`lb_node_host_submit_h264 == LB_STATUS_OK`).
    /// Does not confirm wire transmission; see `CoreFramesSent`, `CoreFramesDelivered`, and `CoreDroppedFrames`.
    uint64_t FramesAcceptedByTransport{0ULL};
    uint64_t TransportBackpressureDrops{0ULL};
    uint64_t TransportSubmitErrors{0ULL};
    uint64_t RemoteForceIdrRequests{0ULL};
    uint64_t DynamicBitrateReconfigurations{0ULL};
    uint64_t ProtectedBlanksSent{0ULL};
    uint64_t CoreFramesSent{0ULL};
    uint64_t CoreFramesDelivered{0ULL};
    uint64_t CoreDroppedFrames{0ULL};
    uint64_t CoreIdrRequests{0ULL};
};

#ifdef LUMABRIDGE_ENABLE_FFI_POC

/// Manages live encrypted LAN streaming (SPAKE2 + mTLS + QUIC/TCP) from Windows Host GPU NVENC
/// output over `lumabridge_ffi.dll` (`lb_node_host_*`).
class M2LanStreamer final {
public:
    M2LanStreamer() noexcept = default;
    ~M2LanStreamer() noexcept;

    M2LanStreamer(const M2LanStreamer&) = delete;
    M2LanStreamer& operator=(const M2LanStreamer&) = delete;

    bool Start(const M2LanStreamConfig& cfg) noexcept;
    bool SubmitEncodedPacket(
        const EncodedFramePacket& pkt,
        uint64_t qpcFreq,
        uint64_t startQpc,
        bool* outForceIdr,
        uint32_t* outNewBitrateBps,
        bool* outSessionClosed) noexcept;
    bool SendProtectedBlank(uint64_t tsUs) noexcept;
    bool PollSessionClosed() noexcept;
    void Stop() noexcept;

    bool IsRunning() const noexcept;
    M2LanStreamMetricsSnapshot GetMetricsSnapshot() const noexcept;

private:
    struct Impl;
    Impl* m_impl{nullptr};
    M2LanStreamMetricsSnapshot m_lastMetrics{};
};

/// Real GPU D3D11 + RTX NVENC -> QUIC/TLS 1.3 -> MF MFT Decode + Bitrate Reconf + ProtectedBlank loopback test.
int RunM2NvencLoopbackSelfTest() noexcept;

/// Real GPU D3D11 + MF Hardware MFT -> QUIC/TLS 1.3 -> MF MFT Decode + Bitrate Reconf + ProtectedBlank loopback test.
int RunM3MfHardwareLoopbackSelfTest() noexcept;

/// Real desktop MIRROR (WindowsMirrorSource + MF HW MFT -> QUIC/TLS 1.3) ProtectedBlank + stale-drop + IDR recovery loopback test.
int RunM3MirrorProtectedBlankSelfTest() noexcept;

#else

class M2LanStreamer final {
public:
    bool Start(const M2LanStreamConfig&) noexcept { return false; }
    bool SubmitEncodedPacket(const EncodedFramePacket&, uint64_t, uint64_t, bool*, uint32_t*, bool*) noexcept {
        return false;
    }
    bool SendProtectedBlank(uint64_t) noexcept { return false; }
    bool PollSessionClosed() noexcept { return false; }
    void Stop() noexcept {}
    bool IsRunning() const noexcept { return false; }
    M2LanStreamMetricsSnapshot GetMetricsSnapshot() const noexcept { return {}; }
};

inline int RunM2NvencLoopbackSelfTest() noexcept { return 1; }
inline int RunM3MfHardwareLoopbackSelfTest() noexcept { return 1; }

#endif

} // namespace lumabridge::host
