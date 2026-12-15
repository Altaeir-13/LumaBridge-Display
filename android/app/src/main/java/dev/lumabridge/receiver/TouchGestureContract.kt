// SPDX-License-Identifier: Apache-2.0
package dev.lumabridge.receiver

enum class GestureKind {
    TAP,
    DOUBLE_TAP,
    PAN,
    PINCH_ZOOM,
}

data class NormalizedTouchSample(
    val kind: GestureKind,
    val normalizedX: Float,
    val normalizedY: Float,
    val deltaX: Float = 0f,
    val deltaY: Float = 0f,
    val scaleFactor: Float = 1f,
)

/**
 * Prepared touch & gesture architecture for future authorized remote input (M4+).
 * Enforces deny-by-default: remote input emission is blocked unless explicit session
 * input permission has been granted separately from video-viewing permission.
 */
class TouchGestureGate(
    private val remoteInputAuthorizedProvider: () -> Boolean = { false },
) {
    fun shouldForwardRemoteInput(sample: NormalizedTouchSample): Boolean {
        if (!remoteInputAuthorizedProvider()) {
            return false
        }
        return sample.normalizedX in 0.0f..1.0f && sample.normalizedY in 0.0f..1.0f
    }
}
