// SPDX-License-Identifier: Apache-2.0
#include "Config.h"

#include <cstdio>
#include <cstdlib>
#include <cwchar>

namespace lumabridge::win_rx {

namespace {

std::string
NarrowAscii(const wchar_t* wide)
{
    if (wide == nullptr)
    {
        return {};
    }
    std::string out;
    for (const wchar_t* p = wide; *p != L'\0'; ++p)
    {
        out.push_back((*p >= 0x20 && *p <= 0x7E) ? static_cast<char>(*p) : '?');
    }
    return out;
}

bool
ParseU64(const wchar_t* text, uint64_t& outVal) noexcept
{
    if (text == nullptr || text[0] == L'\0')
    {
        return false;
    }
    wchar_t* endPtr = nullptr;
    const unsigned long long parsed = std::wcstoull(text, &endPtr, 0);
    if (endPtr == text || *endPtr != L'\0')
    {
        return false;
    }
    outVal = static_cast<uint64_t>(parsed);
    return true;
}

} // namespace

void
PrintReceiverUsage() noexcept
{
    std::printf(
        "lumabridge-windows-receiver.exe - Native Windows D3D11VA/MF Receiver (M3.3)\n"
        "Usage:\n"
        "  lumabridge-windows-receiver.exe [options]\n\n"
        "Options:\n"
        "  --transport <mode>          quic-datagram|quic-stream|tcp-tls (default: quic-datagram)\n"
        "  --bind <ip:port>            Bind address (default: 0.0.0.0:0)\n"
        "  --width <px>                Nominal width (default: 1920)\n"
        "  --height <px>               Nominal height (default: 1080)\n"
        "  --fps <fps>                 Nominal FPS (default: 60)\n"
        "  --codec <h264|hevc>         Decoder codec (default: h264; hevc opt-in)\n"
        "  --windowed                  Start in windowed mode (default)\n"
        "  --fullscreen                Start in fullscreen borderless mode\n"
        "  --headless                  Run without creating a presentation window (CI/selftest)\n"
        "  --allow-sw-fallback         Allow software MFT decode fallback (diagnostic only)\n"
        "  --mdns                      Enable mDNS receiver advertisement\n"
        "  --reconnect                 Restart receiver listener on session close\n"
        "  --max-frames <n>            Exit after N decoded frames (default: 0 = unlimited)\n"
        "  --duration-ms <ms>          Exit after MS milliseconds (default: 0 = unlimited)\n"
        "  --endpoint-out <path>       Write rendezvous endpoint|deviceId|pin file\n"
        "  --json-report <path>        Write JSON telemetry report on exit\n"
        "  --ci-auto-approve-pairing   Auto-approve pairing for automated loopback/CI tests\n"
        "  --quiet                     Reduce console logging\n"
        "  --help                      Show this help message\n");
}

bool
ParseReceiverArgs(int argc, wchar_t* argv[], ReceiverConfig& outCfg, bool& outHelpRequested, std::string& outError) noexcept
{
    outCfg = ReceiverConfig{};
    outHelpRequested = false;
    outError.clear();

    for (int i = 1; i < argc; ++i)
    {
        const std::wstring arg = argv[i];
        if (arg == L"--help" || arg == L"-h")
        {
            outHelpRequested = true;
            return true;
        }
        else if (arg == L"--transport" && (i + 1) < argc)
        {
            const std::string t = NarrowAscii(argv[++i]);
            if (t != "quic-datagram" && t != "quic-stream" && t != "tcp-tls")
            {
                outError = "Invalid --transport (expected quic-datagram|quic-stream|tcp-tls).";
                return false;
            }
            outCfg.Transport = t;
        }
        else if (arg == L"--bind" && (i + 1) < argc)
        {
            outCfg.BindAddr = NarrowAscii(argv[++i]);
            if (outCfg.BindAddr.empty() || outCfg.BindAddr.size() > 64U)
            {
                outError = "Invalid --bind address length.";
                return false;
            }
        }
        else if (arg == L"--width" && (i + 1) < argc)
        {
            uint64_t v = 0ULL;
            if (!ParseU64(argv[++i], v) || v == 0ULL || v > 7680ULL)
            {
                outError = "Invalid --width.";
                return false;
            }
            outCfg.Width = static_cast<uint16_t>(v);
        }
        else if (arg == L"--height" && (i + 1) < argc)
        {
            uint64_t v = 0ULL;
            if (!ParseU64(argv[++i], v) || v == 0ULL || v > 4320ULL)
            {
                outError = "Invalid --height.";
                return false;
            }
            outCfg.Height = static_cast<uint16_t>(v);
        }
        else if (arg == L"--fps" && (i + 1) < argc)
        {
            uint64_t v = 0ULL;
            if (!ParseU64(argv[++i], v) || v == 0ULL || v > 240ULL)
            {
                outError = "Invalid --fps.";
                return false;
            }
            outCfg.Fps = static_cast<uint16_t>(v);
        }
        else if (arg == L"--codec" && (i + 1) < argc)
        {
            const std::string c = NarrowAscii(argv[++i]);
            if (c == "h264" || c == "H264")
            {
                outCfg.Codec = ReceiverCodec::H264;
            }
            else if (c == "hevc" || c == "HEVC")
            {
                outCfg.Codec = ReceiverCodec::Hevc;
            }
            else
            {
                outError = "Invalid --codec (expected h264|hevc).";
                return false;
            }
        }
        else if (arg == L"--windowed")
        {
            outCfg.Fullscreen = false;
        }
        else if (arg == L"--fullscreen")
        {
            outCfg.Fullscreen = true;
        }
        else if (arg == L"--headless")
        {
            outCfg.Headless = true;
        }
        else if (arg == L"--allow-sw-fallback")
        {
            outCfg.AllowSwFallback = true;
        }
        else if (arg == L"--mdns")
        {
            outCfg.EnableMdns = true;
        }
        else if (arg == L"--reconnect")
        {
            outCfg.Reconnect = true;
        }
        else if (arg == L"--max-frames" && (i + 1) < argc)
        {
            uint64_t v = 0ULL;
            if (!ParseU64(argv[++i], v))
            {
                outError = "Invalid --max-frames.";
                return false;
            }
            outCfg.MaxFrames = v;
        }
        else if (arg == L"--duration-ms" && (i + 1) < argc)
        {
            uint64_t v = 0ULL;
            if (!ParseU64(argv[++i], v) || v > 0xFFFFFFFFULL)
            {
                outError = "Invalid --duration-ms.";
                return false;
            }
            outCfg.DurationMs = static_cast<uint32_t>(v);
        }
        else if (arg == L"--endpoint-out" && (i + 1) < argc)
        {
            outCfg.EndpointOutPath = NarrowAscii(argv[++i]);
        }
        else if (arg == L"--json-report" && (i + 1) < argc)
        {
            outCfg.JsonReportPath = NarrowAscii(argv[++i]);
        }
        else if (arg == L"--ci-auto-approve-pairing")
        {
            outCfg.CiAutoApprovePairing = true;
        }
        else if (arg == L"--quiet")
        {
            outCfg.Quiet = true;
        }
        else
        {
            outError = "Unknown or incomplete argument: " + NarrowAscii(arg.c_str());
            return false;
        }
    }
    return true;
}

} // namespace lumabridge::win_rx
