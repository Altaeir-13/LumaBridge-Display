// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>

namespace lumabridge::linux_rx {

enum class ProtectedBlankRecoveryState : uint8_t {
    Normal = 0,
    BlankAwaitingKeyframe = 1,
    BlankKeyframeAcceptedAwaitingImage = 2,
};

inline const char* ProtectedBlankRecoveryStateName(ProtectedBlankRecoveryState state) noexcept {
    switch (state) {
    case ProtectedBlankRecoveryState::Normal:
        return "normal";
    case ProtectedBlankRecoveryState::BlankAwaitingKeyframe:
        return "blank_awaiting_keyframe";
    case ProtectedBlankRecoveryState::BlankKeyframeAcceptedAwaitingImage:
        return "blank_keyframe_accepted_awaiting_image";
    }
    return "unknown";
}

enum class PacketGateAction : uint8_t {
    SubmitToDecoder = 0,
    DropPostBlankNonIdr = 1,
    FlushAndDropGopMismatch = 2,
    FlushAndSubmitKeyframe = 3,
};

/// Tracks post-ProtectedBlank recovery separately for keyframe acceptance vs. image production.
/// Uses `std::optional<uint16_t>` for `m_recoveryGopId` so `gopId == 0` (initial or `65535 -> 0`
/// wraparound) is treated identically to any non-zero modular GOP identifier.
class ProtectedBlankRecoveryController final {
public:
    void OnProtectedBlank() noexcept {
        m_state = ProtectedBlankRecoveryState::BlankAwaitingKeyframe;
        m_recoveryGopId.reset();
    }

    PacketGateAction EvaluateIncomingPacket(bool isKeyframe, uint16_t gopId) noexcept {
        if (m_state == ProtectedBlankRecoveryState::Normal) {
            return PacketGateAction::SubmitToDecoder;
        }
        if (m_state == ProtectedBlankRecoveryState::BlankAwaitingKeyframe) {
            if (isKeyframe) {
                return PacketGateAction::SubmitToDecoder;
            }
            ++m_droppedNonIdr;
            return PacketGateAction::DropPostBlankNonIdr;
        }
        // BlankKeyframeAcceptedAwaitingImage:
        if (isKeyframe) {
            if (m_recoveryGopId.has_value() && gopId != *m_recoveryGopId) {
                ++m_supersededRecoveryResets;
                m_state = ProtectedBlankRecoveryState::BlankAwaitingKeyframe;
                m_recoveryGopId.reset();
                return PacketGateAction::FlushAndSubmitKeyframe;
            }
            return PacketGateAction::SubmitToDecoder;
        }
        if (m_recoveryGopId.has_value() && gopId != *m_recoveryGopId) {
            ++m_droppedNonIdr;
            ++m_gopMismatchResets;
            m_state = ProtectedBlankRecoveryState::BlankAwaitingKeyframe;
            m_recoveryGopId.reset();
            return PacketGateAction::FlushAndDropGopMismatch;
        }
        return PacketGateAction::SubmitToDecoder;
    }

    /// Returns true if the caller must flush the decoder due to failed post-blank recovery.
    bool OnPacketDecoded(
        bool isKeyframe,
        uint16_t gopId,
        bool decodeOk,
        size_t framesProduced) noexcept {
        if (m_state == ProtectedBlankRecoveryState::Normal) {
            return false;
        }
        if (m_state == ProtectedBlankRecoveryState::BlankAwaitingKeyframe) {
            if (!decodeOk || !isKeyframe) {
                return !decodeOk;
            }
            ++m_keyframesAccepted;
            if (framesProduced > 0U) {
                ++m_imagesRecovered;
                m_state = ProtectedBlankRecoveryState::Normal;
                m_recoveryGopId.reset();
                return false;
            }
            m_state = ProtectedBlankRecoveryState::BlankKeyframeAcceptedAwaitingImage;
            m_recoveryGopId = gopId;
            return false;
        }
        // BlankKeyframeAcceptedAwaitingImage:
        if (!decodeOk) {
            m_state = ProtectedBlankRecoveryState::BlankAwaitingKeyframe;
            m_recoveryGopId.reset();
            return true;
        }
        if (isKeyframe) {
            ++m_keyframesAccepted;
            m_recoveryGopId = gopId;
        }
        if (framesProduced > 0U) {
            ++m_imagesRecovered;
            m_state = ProtectedBlankRecoveryState::Normal;
            m_recoveryGopId.reset();
        }
        return false;
    }

    bool IsProtectedBlankActive() const noexcept {
        return m_state != ProtectedBlankRecoveryState::Normal;
    }

    bool ShouldDrainOnSessionClose() const noexcept {
        return m_state == ProtectedBlankRecoveryState::Normal;
    }

    ProtectedBlankRecoveryState State() const noexcept { return m_state; }
    uint64_t KeyframesAccepted() const noexcept { return m_keyframesAccepted; }
    uint64_t ImagesRecovered() const noexcept { return m_imagesRecovered; }
    uint64_t DroppedNonIdr() const noexcept { return m_droppedNonIdr; }
    uint64_t GopMismatchResets() const noexcept { return m_gopMismatchResets; }
    uint64_t SupersededRecoveryResets() const noexcept { return m_supersededRecoveryResets; }

private:
    ProtectedBlankRecoveryState m_state{ProtectedBlankRecoveryState::Normal};
    std::optional<uint16_t> m_recoveryGopId{std::nullopt};
    uint64_t m_keyframesAccepted{0ULL};
    uint64_t m_imagesRecovered{0ULL};
    uint64_t m_droppedNonIdr{0ULL};
    uint64_t m_gopMismatchResets{0ULL};
    uint64_t m_supersededRecoveryResets{0ULL};
};

} // namespace lumabridge::linux_rx
