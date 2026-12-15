// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <cstdint>
#include <string>

namespace lumabridge::win_rx {

enum class ReceiverCodec : uint8_t
{
    H264 = 1U,
    Hevc = 2U,
};

struct ReceiverConfig
{
    std::string Transport{"quic-datagram"};
    std::string BindAddr{"0.0.0.0:0"};
    uint16_t Width{1920U};
    uint16_t Height{1080U};
    uint16_t Fps{60U};
    ReceiverCodec Codec{ReceiverCodec::H264};
    bool Fullscreen{false};
    bool Headless{false};
    bool AllowSwFallback{false};
    bool EnableMdns{false};
    bool Reconnect{false};
    uint32_t ReconnectDelayMs{500U};
    uint32_t HeartbeatTimeoutMs{8000U};
    uint64_t MaxFrames{0ULL};
    uint32_t DurationMs{0U};
    std::string EndpointOutPath{};
    std::string JsonReportPath{};
    bool CiAutoApprovePairing{false};
    bool Quiet{false};
};

bool ParseReceiverArgs(int argc, wchar_t* argv[], ReceiverConfig& outCfg, bool& outHelpRequested, std::string& outError) noexcept;
void PrintReceiverUsage() noexcept;

} // namespace lumabridge::win_rx
