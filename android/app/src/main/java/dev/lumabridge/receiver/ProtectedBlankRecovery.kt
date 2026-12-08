// SPDX-License-Identifier: Apache-2.0
package dev.lumabridge.receiver

enum class ProtectedBlankState {
    NORMAL,
    BLANK_AWAITING_KEYFRAME,
    BLANK_KEYFRAME_ACCEPTED_AWAITING_IMAGE,
}

enum class PacketGateAction {
    SUBMIT_TO_DECODER,
    DROP_POST_BLANK_NON_IDR,
    FLUSH_AND_DROP_GOP_MISMATCH,
    FLUSH_AND_SUBMIT_KEYFRAME,
}

/**
 * Post-ProtectedBlank recovery state machine matching the native Linux & Windows receivers.
 * Uses nullable `recoveryGopId` so `gopId == 0` (initial and `65535 -> 0` wraparound) is handled
 * identically to any non-zero GOP identifier.
 */
class ProtectedBlankRecovery {
    var state: ProtectedBlankState = ProtectedBlankState.NORMAL
        private set
    private var recoveryGopId: Int? = null

    var keyframesAccepted: Long = 0L
        private set
    var imagesRecovered: Long = 0L
        private set
    var droppedNonIdr: Long = 0L
        private set

    fun onProtectedBlank() {
        state = ProtectedBlankState.BLANK_AWAITING_KEYFRAME
        recoveryGopId = null
    }

    fun evaluateIncomingPacket(isKeyframe: Boolean, gopId: Int): PacketGateAction {
        return when (state) {
            ProtectedBlankState.NORMAL -> PacketGateAction.SUBMIT_TO_DECODER
            ProtectedBlankState.BLANK_AWAITING_KEYFRAME -> {
                if (isKeyframe) {
                    PacketGateAction.SUBMIT_TO_DECODER
                } else {
                    droppedNonIdr++
                    PacketGateAction.DROP_POST_BLANK_NON_IDR
                }
            }
            ProtectedBlankState.BLANK_KEYFRAME_ACCEPTED_AWAITING_IMAGE -> {
                val tracked = recoveryGopId
                if (isKeyframe) {
                    if (tracked != null && gopId != tracked) {
                        state = ProtectedBlankState.BLANK_AWAITING_KEYFRAME
                        recoveryGopId = null
                        PacketGateAction.FLUSH_AND_SUBMIT_KEYFRAME
                    } else {
                        PacketGateAction.SUBMIT_TO_DECODER
                    }
                } else if (tracked != null && gopId != tracked) {
                    droppedNonIdr++
                    state = ProtectedBlankState.BLANK_AWAITING_KEYFRAME
                    recoveryGopId = null
                    PacketGateAction.FLUSH_AND_DROP_GOP_MISMATCH
                } else {
                    PacketGateAction.SUBMIT_TO_DECODER
                }
            }
        }
    }

    /** Returns true if the caller must flush MediaCodec due to failed recovery. */
    fun onPacketDecoded(isKeyframe: Boolean, gopId: Int, decodeOk: Boolean, framesProduced: Int): Boolean {
        return when (state) {
            ProtectedBlankState.NORMAL -> false
            ProtectedBlankState.BLANK_AWAITING_KEYFRAME -> {
                if (!decodeOk || !isKeyframe) {
                    return !decodeOk
                }
                keyframesAccepted++
                if (framesProduced > 0) {
                    imagesRecovered++
                    state = ProtectedBlankState.NORMAL
                    recoveryGopId = null
                } else {
                    state = ProtectedBlankState.BLANK_KEYFRAME_ACCEPTED_AWAITING_IMAGE
                    recoveryGopId = gopId
                }
                false
            }
            ProtectedBlankState.BLANK_KEYFRAME_ACCEPTED_AWAITING_IMAGE -> {
                if (!decodeOk) {
                    state = ProtectedBlankState.BLANK_AWAITING_KEYFRAME
                    recoveryGopId = null
                    return true
                }
                if (isKeyframe) {
                    keyframesAccepted++
                    recoveryGopId = gopId
                }
                if (framesProduced > 0) {
                    imagesRecovered++
                    state = ProtectedBlankState.NORMAL
                    recoveryGopId = null
                }
                false
            }
        }
    }
}
