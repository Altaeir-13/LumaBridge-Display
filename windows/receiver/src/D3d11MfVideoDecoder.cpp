// SPDX-License-Identifier: Apache-2.0
#include "D3d11MfVideoDecoder.h"

#include <d3d11_4.h>
#include <mferror.h>

#include <algorithm>
#include <cstring>

namespace lumabridge::win_rx {

namespace {

std::string
NarrowAscii(const wchar_t* wide, size_t maxChars = 128U)
{
    if (wide == nullptr)
    {
        return {};
    }
    std::string out;
    for (size_t i = 0U; i < maxChars && wide[i] != L'\0'; ++i)
    {
        out.push_back((wide[i] >= 0x20 && wide[i] <= 0x7E) ? static_cast<char>(wide[i]) : '?');
    }
    return out;
}

} // namespace

D3d11MfVideoDecoder::~D3d11MfVideoDecoder() noexcept
{
    Shutdown();
}

HRESULT
D3d11MfVideoDecoder::Initialize(
    ID3D11Device* device,
    ReceiverCodec codec,
    uint32_t width,
    uint32_t height,
    bool allowSwFallback) noexcept
{
    Shutdown();

    if (width == 0U || height == 0U)
    {
        m_metrics.LastHResult = E_INVALIDARG;
        return E_INVALIDARG;
    }
    if (device == nullptr && !allowSwFallback)
    {
        m_metrics.LastHResult = E_INVALIDARG;
        return E_INVALIDARG;
    }

    HRESULT hr = MFStartup(MF_VERSION, MFSTARTUP_LITE);
    if (FAILED(hr))
    {
        m_metrics.LastHResult = hr;
        return hr;
    }
    m_mfStarted = true;
    m_allowSwFallback = allowSwFallback;
    m_codec = codec;
    m_device = device;
    m_metrics = DecoderMetricsSnapshot{};
    m_metrics.Width = width;
    m_metrics.Height = height;

    if (device != nullptr)
    {
        Microsoft::WRL::ComPtr<ID3D11Multithread> multithread;
        if (SUCCEEDED(device->QueryInterface(IID_PPV_ARGS(&multithread))) && multithread != nullptr)
        {
            (void)multithread->SetMultithreadProtected(TRUE);
        }
    }

    MFT_REGISTER_TYPE_INFO inType{};
    inType.guidMajorType = MFMediaType_Video;
    inType.guidSubtype = (codec == ReceiverCodec::Hevc) ? MFVideoFormat_HEVC : MFVideoFormat_H264;

    IMFActivate** activates = nullptr;
    UINT32 count = 0U;
    const UINT32 flags = MFT_ENUM_FLAG_SYNCMFT | MFT_ENUM_FLAG_ASYNCMFT |
                         MFT_ENUM_FLAG_HARDWARE | MFT_ENUM_FLAG_SORTANDFILTER;
    hr = MFTEnumEx(MFT_CATEGORY_VIDEO_DECODER, flags, &inType, nullptr, &activates, &count);
    if (FAILED(hr) || count == 0U || activates == nullptr)
    {
        if (activates != nullptr)
        {
            CoTaskMemFree(activates);
        }
        Shutdown();
        m_metrics.LastHResult = FAILED(hr) ? hr : DXGI_ERROR_UNSUPPORTED;
        return m_metrics.LastHResult;
    }

    bool d3d11ManagerBound = false;
    for (UINT32 i = 0U; i < count; ++i)
    {
        if (activates[i] == nullptr)
        {
            continue;
        }
        Microsoft::WRL::ComPtr<IMFTransform> candidate;
        if (FAILED(activates[i]->ActivateObject(IID_PPV_ARGS(&candidate))) || candidate == nullptr)
        {
            continue;
        }

        WCHAR* friendly = nullptr;
        UINT32 cch = 0U;
        std::string name = "MF Video Decoder";
        if (SUCCEEDED(activates[i]->GetAllocatedString(MFT_FRIENDLY_NAME_Attribute, &friendly, &cch)) && friendly != nullptr)
        {
            name = NarrowAscii(friendly);
            CoTaskMemFree(friendly);
        }

        UINT32 d3d11Aware = 0U;
        Microsoft::WRL::ComPtr<IMFAttributes> attrs;
        if (SUCCEEDED(candidate->GetAttributes(&attrs)) && attrs != nullptr)
        {
            (void)attrs->GetUINT32(MF_SA_D3D11_AWARE, &d3d11Aware);
            UINT32 isAsync = 0U;
            if (SUCCEEDED(attrs->GetUINT32(MF_TRANSFORM_ASYNC, &isAsync)) && isAsync != 0U)
            {
                (void)attrs->SetUINT32(MF_TRANSFORM_ASYNC_UNLOCK, TRUE);
            }
        }

        if (device != nullptr && d3d11Aware != 0U)
        {
            Microsoft::WRL::ComPtr<IMFDXGIDeviceManager> mgr;
            UINT token = 0U;
            if (SUCCEEDED(MFCreateDXGIDeviceManager(&token, &mgr)) &&
                SUCCEEDED(mgr->ResetDevice(device, token)) &&
                SUCCEEDED(candidate->ProcessMessage(MFT_MESSAGE_SET_D3D_MANAGER, reinterpret_cast<ULONG_PTR>(mgr.Get()))))
            {
                m_mft = candidate;
                m_dxgiManager = mgr;
                m_dxgiResetToken = token;
                m_metrics.DecoderName = name;
                d3d11ManagerBound = true;
                break;
            }
        }

        if (m_mft == nullptr && allowSwFallback)
        {
            m_mft = candidate;
            m_metrics.DecoderName = name;
        }
    }

    for (UINT32 i = 0U; i < count; ++i)
    {
        if (activates[i] != nullptr)
        {
            activates[i]->Release();
        }
    }
    CoTaskMemFree(activates);

    if (m_mft == nullptr || (!d3d11ManagerBound && !allowSwFallback))
    {
        Shutdown();
        m_metrics.LastHResult = DXGI_ERROR_UNSUPPORTED;
        return DXGI_ERROR_UNSUPPORTED;
    }

    hr = ConfigureMediaTypes(codec, width, height);
    if (FAILED(hr))
    {
        Shutdown();
        m_metrics.LastHResult = hr;
        return hr;
    }

    (void)m_mft->ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0);
    (void)m_mft->ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0);

    m_initialized = true;
    m_metrics.Initialized = true;
    // HardwareDecodeActive is promoted to true only when an actual decoded IMFDXGIBuffer GPU surface is observed.
    m_metrics.HardwareDecodeActive = false;
    m_metrics.SoftwareFallbackUsed = !d3d11ManagerBound;
    m_metrics.LastHResult = S_OK;
    return S_OK;
}

HRESULT
D3d11MfVideoDecoder::ConfigureMediaTypes(ReceiverCodec codec, uint32_t width, uint32_t height) noexcept
{
    DWORD inCount = 0U;
    DWORD outCount = 0U;
    HRESULT hr = m_mft->GetStreamCount(&inCount, &outCount);
    if (FAILED(hr) || inCount == 0U || outCount == 0U)
    {
        return FAILED(hr) ? hr : E_FAIL;
    }
    std::vector<DWORD> inIds(inCount, 0U);
    std::vector<DWORD> outIds(outCount, 0U);
    if (SUCCEEDED(m_mft->GetStreamIDs(inCount, inIds.data(), outCount, outIds.data())))
    {
        m_inStreamId = inIds[0];
        m_outStreamId = outIds[0];
    }
    else
    {
        m_inStreamId = 0U;
        m_outStreamId = 0U;
    }

    Microsoft::WRL::ComPtr<IMFMediaType> inType;
    hr = MFCreateMediaType(&inType);
    if (FAILED(hr) || inType == nullptr)
    {
        return FAILED(hr) ? hr : E_OUTOFMEMORY;
    }
    (void)inType->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
    (void)inType->SetGUID(MF_MT_SUBTYPE, (codec == ReceiverCodec::Hevc) ? MFVideoFormat_HEVC : MFVideoFormat_H264);
    (void)inType->SetUINT32(MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive);
    (void)MFSetAttributeSize(inType.Get(), MF_MT_FRAME_SIZE, width, height);
    hr = m_mft->SetInputType(m_inStreamId, inType.Get(), 0U);
    if (FAILED(hr))
    {
        return hr;
    }

    bool outSet = false;
    for (DWORD idx = 0U;; ++idx)
    {
        Microsoft::WRL::ComPtr<IMFMediaType> avail;
        const HRESULT enumHr = m_mft->GetOutputAvailableType(m_outStreamId, idx, &avail);
        if (enumHr == MF_E_NO_MORE_TYPES)
        {
            break;
        }
        if (FAILED(enumHr) || avail == nullptr)
        {
            continue;
        }
        GUID sub = GUID_NULL;
        if (SUCCEEDED(avail->GetGUID(MF_MT_SUBTYPE, &sub)) && sub == MFVideoFormat_NV12)
        {
            if (SUCCEEDED(m_mft->SetOutputType(m_outStreamId, avail.Get(), 0U)))
            {
                outSet = true;
                break;
            }
        }
    }
    if (!outSet)
    {
        return DXGI_ERROR_UNSUPPORTED;
    }

    MFT_OUTPUT_STREAM_INFO outInfo{};
    hr = m_mft->GetOutputStreamInfo(m_outStreamId, &outInfo);
    if (FAILED(hr))
    {
        return hr;
    }
    m_outputProvidedByMft =
        ((outInfo.dwFlags & MFT_OUTPUT_STREAM_PROVIDES_SAMPLES) != 0U) ||
        ((outInfo.dwFlags & MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES) != 0U);
    m_outputBufferSize = (outInfo.cbSize > 0U) ? outInfo.cbSize : (width * height * 2U);
    return S_OK;
}

HRESULT
D3d11MfVideoDecoder::ExtractFrameFromSample(IMFSample* sample, DecodedGpuFrame& outFrame) noexcept
{
    outFrame = DecodedGpuFrame{};
    if (sample == nullptr)
    {
        return E_INVALIDARG;
    }

    UINT32 w = m_metrics.Width;
    UINT32 h = m_metrics.Height;
    Microsoft::WRL::ComPtr<IMFMediaType> curOut;
    if (SUCCEEDED(m_mft->GetOutputCurrentType(m_outStreamId, &curOut)) && curOut != nullptr)
    {
        (void)MFGetAttributeSize(curOut.Get(), MF_MT_FRAME_SIZE, &w, &h);
        m_metrics.Width = w;
        m_metrics.Height = h;
    }
    outFrame.Width = w;
    outFrame.Height = h;

    Microsoft::WRL::ComPtr<IMFMediaBuffer> buf;
    HRESULT hr = sample->GetBufferByIndex(0U, &buf);
    if (FAILED(hr) || buf == nullptr)
    {
        return FAILED(hr) ? hr : E_FAIL;
    }

    Microsoft::WRL::ComPtr<IMFDXGIBuffer> dxgiBuf;
    if (SUCCEEDED(buf.As(&dxgiBuf)) && dxgiBuf != nullptr)
    {
        Microsoft::WRL::ComPtr<ID3D11Texture2D> tex;
        UINT subresource = 0U;
        if (SUCCEEDED(dxgiBuf->GetResource(IID_PPV_ARGS(&tex))) && tex != nullptr)
        {
            (void)dxgiBuf->GetSubresourceIndex(&subresource);
            outFrame.IsD3d11Texture = true;
            outFrame.Texture = tex;
            outFrame.SubresourceIndex = subresource;
            m_metrics.HardwareDecodeActive = true;
            m_metrics.SoftwareFallbackUsed = false;
            return S_OK;
        }
    }

    if (!m_allowSwFallback)
    {
        return DXGI_ERROR_UNSUPPORTED;
    }

    // Diagnostic software fallback path: copy tight NV12 bytes cleanly.
    m_metrics.HardwareDecodeActive = false;
    m_metrics.SoftwareFallbackUsed = true;
    const size_t expectedBytes = (static_cast<size_t>(w) * static_cast<size_t>(h) * 3U) / 2U;
    Microsoft::WRL::ComPtr<IMF2DBuffer> twoDBuf;
    if (SUCCEEDED(buf.As(&twoDBuf)) && twoDBuf != nullptr && expectedBytes > 0U)
    {
        outFrame.IsD3d11Texture = false;
        outFrame.SwNv12Bytes.resize(expectedBytes);
        if (SUCCEEDED(twoDBuf->ContiguousCopyTo(outFrame.SwNv12Bytes.data(), static_cast<DWORD>(expectedBytes))))
        {
            return S_OK;
        }
        outFrame.SwNv12Bytes.clear();
    }
    BYTE* raw = nullptr;
    DWORD maxLen = 0U;
    DWORD curLen = 0U;
    hr = buf->Lock(&raw, &maxLen, &curLen);
    if (FAILED(hr) || raw == nullptr || curLen == 0U)
    {
        return FAILED(hr) ? hr : E_FAIL;
    }
    outFrame.IsD3d11Texture = false;
    outFrame.SwNv12Bytes.assign(raw, raw + curLen);
    (void)buf->Unlock();
    return S_OK;
}

HRESULT
D3d11MfVideoDecoder::PullAvailableOutputs(std::vector<DecodedGpuFrame>& outFrames) noexcept
{
    for (int iter = 0; iter < 1024; ++iter)
    {
        MFT_OUTPUT_DATA_BUFFER outData{};
        outData.dwStreamID = m_outStreamId;
        Microsoft::WRL::ComPtr<IMFSample> allocSample;
        if (!m_outputProvidedByMft)
        {
            HRESULT hr = MFCreateSample(&allocSample);
            if (FAILED(hr) || allocSample == nullptr)
            {
                return FAILED(hr) ? hr : E_OUTOFMEMORY;
            }
            Microsoft::WRL::ComPtr<IMFMediaBuffer> buf;
            hr = MFCreateMemoryBuffer(m_outputBufferSize, &buf);
            if (FAILED(hr) || buf == nullptr)
            {
                return FAILED(hr) ? hr : E_OUTOFMEMORY;
            }
            (void)allocSample->AddBuffer(buf.Get());
            outData.pSample = allocSample.Get();
        }

        DWORD status = 0U;
        const HRESULT procHr = m_mft->ProcessOutput(0U, 1U, &outData, &status);
        Microsoft::WRL::ComPtr<IMFSample> outSample;
        if (m_outputProvidedByMft && outData.pSample != nullptr)
        {
            outSample.Attach(outData.pSample);
        }
        else if (outData.pSample != nullptr && outData.pSample != allocSample.Get())
        {
            outSample.Attach(outData.pSample);
        }
        else
        {
            outSample = allocSample;
        }
        if (outData.pEvents != nullptr)
        {
            outData.pEvents->Release();
            outData.pEvents = nullptr;
        }

        if (procHr == MF_E_TRANSFORM_NEED_MORE_INPUT)
        {
            return S_OK;
        }
        if (procHr == MF_E_TRANSFORM_STREAM_CHANGE)
        {
            ++m_metrics.StreamChanges;
            bool negotiated = false;
            for (DWORD idx = 0U;; ++idx)
            {
                Microsoft::WRL::ComPtr<IMFMediaType> avail;
                if (m_mft->GetOutputAvailableType(m_outStreamId, idx, &avail) == MF_E_NO_MORE_TYPES)
                {
                    break;
                }
                GUID sub = GUID_NULL;
                if (avail != nullptr && SUCCEEDED(avail->GetGUID(MF_MT_SUBTYPE, &sub)) && sub == MFVideoFormat_NV12)
                {
                    if (SUCCEEDED(m_mft->SetOutputType(m_outStreamId, avail.Get(), 0U)))
                    {
                        MFT_OUTPUT_STREAM_INFO info{};
                        if (SUCCEEDED(m_mft->GetOutputStreamInfo(m_outStreamId, &info)))
                        {
                            m_outputProvidedByMft =
                                ((info.dwFlags & MFT_OUTPUT_STREAM_PROVIDES_SAMPLES) != 0U) ||
                                ((info.dwFlags & MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES) != 0U);
                            if (info.cbSize > 0U) m_outputBufferSize = info.cbSize;
                        }
                        negotiated = true;
                        break;
                    }
                }
            }
            if (!negotiated)
            {
                return DXGI_ERROR_UNSUPPORTED;
            }
            continue;
        }
        if (FAILED(procHr) || outSample == nullptr)
        {
            return FAILED(procHr) ? procHr : E_FAIL;
        }

        DecodedGpuFrame frame{};
        const HRESULT exHr = ExtractFrameFromSample(outSample.Get(), frame);
        if (FAILED(exHr))
        {
            return exHr;
        }
        ++m_metrics.FramesDecoded;
        if (m_metrics.PendingPacketsSinceFlush > 0ULL)
        {
            --m_metrics.PendingPacketsSinceFlush;
        }
        else
        {
            ++m_metrics.ExtraFramesBeyondSubmitted;
        }
        outFrames.push_back(std::move(frame));
    }
    return E_FAIL;
}

HRESULT
D3d11MfVideoDecoder::SubmitPacket(
    const uint8_t* annexBData,
    size_t sizeBytes,
    bool isKeyframe,
    std::vector<DecodedGpuFrame>& outFrames) noexcept
{
    outFrames.clear();
    if (!m_initialized || m_mft == nullptr)
    {
        m_metrics.LastHResult = E_NOT_VALID_STATE;
        return E_NOT_VALID_STATE;
    }
    if (annexBData == nullptr || sizeBytes == 0U)
    {
        m_metrics.LastHResult = E_INVALIDARG;
        return E_INVALIDARG;
    }

    Microsoft::WRL::ComPtr<IMFMediaBuffer> buf;
    HRESULT hr = MFCreateMemoryBuffer(static_cast<DWORD>(sizeBytes), &buf);
    if (FAILED(hr) || buf == nullptr)
    {
        ++m_metrics.DecodeErrors;
        m_metrics.LastHResult = FAILED(hr) ? hr : E_OUTOFMEMORY;
        return m_metrics.LastHResult;
    }

    BYTE* dst = nullptr;
    hr = buf->Lock(&dst, nullptr, nullptr);
    if (FAILED(hr) || dst == nullptr)
    {
        ++m_metrics.DecodeErrors;
        m_metrics.LastHResult = FAILED(hr) ? hr : E_FAIL;
        return m_metrics.LastHResult;
    }
    std::memcpy(dst, annexBData, sizeBytes);
    (void)buf->Unlock();
    (void)buf->SetCurrentLength(static_cast<DWORD>(sizeBytes));

    Microsoft::WRL::ComPtr<IMFSample> sample;
    hr = MFCreateSample(&sample);
    if (FAILED(hr) || sample == nullptr)
    {
        ++m_metrics.DecodeErrors;
        m_metrics.LastHResult = FAILED(hr) ? hr : E_OUTOFMEMORY;
        return m_metrics.LastHResult;
    }
    (void)sample->AddBuffer(buf.Get());
    if (isKeyframe)
    {
        (void)sample->SetUINT32(MFSampleExtension_CleanPoint, TRUE);
    }

    ++m_metrics.PacketsSubmitted;
    ++m_metrics.PendingPacketsSinceFlush;

    hr = m_mft->ProcessInput(m_inStreamId, sample.Get(), 0U);
    if (FAILED(hr))
    {
        ++m_metrics.DecodeErrors;
        if (m_metrics.PendingPacketsSinceFlush > 0ULL)
        {
            --m_metrics.PendingPacketsSinceFlush;
        }
        m_metrics.LastHResult = hr;
        return hr;
    }

    hr = PullAvailableOutputs(outFrames);
    if (FAILED(hr))
    {
        ++m_metrics.DecodeErrors;
        m_metrics.LastHResult = hr;
        return hr;
    }
    m_metrics.LastHResult = S_OK;
    return S_OK;
}

HRESULT
D3d11MfVideoDecoder::Flush() noexcept
{
    if (!m_initialized || m_mft == nullptr)
    {
        return E_NOT_VALID_STATE;
    }
    const HRESULT hr = m_mft->ProcessMessage(MFT_MESSAGE_COMMAND_FLUSH, 0);
    ++m_metrics.Flushes;
    m_metrics.PendingPacketsSinceFlush = 0ULL;
    m_metrics.LastHResult = hr;
    return hr;
}

HRESULT
D3d11MfVideoDecoder::Drain(std::vector<DecodedGpuFrame>& outFrames) noexcept
{
    outFrames.clear();
    if (!m_initialized || m_mft == nullptr)
    {
        return E_NOT_VALID_STATE;
    }
    const HRESULT drainHr = m_mft->ProcessMessage(MFT_MESSAGE_COMMAND_DRAIN, 0);
    if (FAILED(drainHr))
    {
        ++m_metrics.DrainFailures;
        m_metrics.LastHResult = drainHr;
        return drainHr;
    }
    const HRESULT pullHr = PullAvailableOutputs(outFrames);
    m_metrics.ResidualPacketsAfterDrain = m_metrics.PendingPacketsSinceFlush;
    if (FAILED(pullHr))
    {
        ++m_metrics.DrainFailures;
    }
    m_metrics.LastHResult = pullHr;
    return pullHr;
}

void
D3d11MfVideoDecoder::Shutdown() noexcept
{
    m_initialized = false;
    m_metrics.Initialized = false;
    if (m_mft != nullptr)
    {
        (void)m_mft->ProcessMessage(MFT_MESSAGE_NOTIFY_END_OF_STREAM, 0);
        (void)m_mft->ProcessMessage(MFT_MESSAGE_COMMAND_FLUSH, 0);
        Microsoft::WRL::ComPtr<IMFShutdown> mfShutdown;
        if (SUCCEEDED(m_mft.As(&mfShutdown)) && mfShutdown != nullptr)
        {
            (void)mfShutdown->Shutdown();
        }
    }
    m_mft.Reset();
    m_dxgiManager.Reset();
    m_dxgiResetToken = 0U;
    m_device.Reset();
    if (m_mfStarted)
    {
        (void)MFShutdown();
        m_mfStarted = false;
    }
}

uint64_t
D3d11MfVideoDecoder::UnresolvedPendingPackets() const noexcept
{
    return (m_metrics.PendingPacketsSinceFlush > m_metrics.ResidualPacketsAfterDrain)
               ? (m_metrics.PendingPacketsSinceFlush - m_metrics.ResidualPacketsAfterDrain)
               : 0ULL;
}

DecoderMetricsSnapshot
D3d11MfVideoDecoder::GetMetricsSnapshot() const noexcept
{
    return m_metrics;
}

} // namespace lumabridge::win_rx
