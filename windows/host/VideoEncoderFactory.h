// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <d3d11.h>

#include "HostVideoPipeline.h"
#include "VideoEncoderTypes.h"

#include <memory>
#include <string>
#include <vector>

namespace lumabridge::host {

struct EncoderSelectionResult
{
    bool Selected{false};
    EncoderBackendKind Backend{EncoderBackendKind::Auto};
    VideoCodec Codec{VideoCodec::H264};
    AdapterIdentity Adapter{};
    std::string Reason{};
    bool RequiresCrossAdapterStaging{false};
    bool UsesSoftwareFallback{false};
};

/// Pure deterministic encoder selection from discovered capabilities and policy (CPU-only testable).
EncoderSelectionResult SelectVideoEncoderFromCapabilities(
    const std::vector<EncoderBackendCapability>& capabilities,
    const AdapterIdentity& captureAdapter,
    const VideoEncoderConfig& config) noexcept;

/// Runtime discovery of Windows hardware encoder backends for the given D3D11 device's adapter.
std::vector<EncoderBackendCapability> DiscoverWindowsEncoderCapabilities(ID3D11Device* device) noexcept;

/// Discovers, selects, creates, and initializes an IVideoEncoder respecting policy and codec negotiation.
std::unique_ptr<IVideoEncoder> CreateAndInitializeVideoEncoder(
    ID3D11Device* device,
    ID3D11DeviceContext* context,
    const VideoEncoderConfig& config,
    EncoderSelectionResult* outSelection = nullptr,
    HRESULT* outHr = nullptr) noexcept;

} // namespace lumabridge::host
