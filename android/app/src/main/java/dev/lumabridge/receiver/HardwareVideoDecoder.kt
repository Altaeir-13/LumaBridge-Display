// SPDX-License-Identifier: Apache-2.0
package dev.lumabridge.receiver

import android.media.MediaCodec
import android.media.MediaCodecInfo
import android.media.MediaCodecList
import android.media.MediaFormat
import android.os.Build
import android.view.Surface
import java.nio.ByteBuffer

enum class VideoCodecKind(val mimeType: String, val label: String) {
    H264(MediaFormat.MIMETYPE_VIDEO_AVC, "H.264/AVC"),
    HEVC(MediaFormat.MIMETYPE_VIDEO_HEVC, "H.265/HEVC"),
}

data class CodecCandidate(
    val name: String,
    val supportedMimeTypes: List<String>,
    val isEncoder: Boolean,
    val isHardwareAccelerated: Boolean,
    val isSoftwareOnly: Boolean,
)

data class CodecSelectionResult(
    val codecName: String,
    val isHardwareAccelerated: Boolean,
    val isSoftwareFallback: Boolean,
)

/**
 * Pure Kotlin codec selection policy so unit tests can verify deterministic hardware
 * prioritization and strict software-fallback rejection on the JVM.
 */
object HardwareCodecSelector {
    private val softwarePrefixes = listOf(
        "OMX.google.",
        "c2.android.",
        "OMX.ffmpeg.",
        "OMX.SEC.avc.sw",
        "OMX.qcom.video.decoder.avc.sw",
    )

    fun isKnownSoftwareName(name: String): Boolean {
        val lower = name.lowercase()
        return softwarePrefixes.any { lower.startsWith(it.lowercase()) } ||
            lower.contains(".sw.") ||
            lower.endsWith(".sw")
    }

    fun selectDecoder(
        candidates: List<CodecCandidate>,
        codecKind: VideoCodecKind,
        allowSoftwareFallback: Boolean,
    ): CodecSelectionResult? {
        val matching = candidates.filter { candidate ->
            !candidate.isEncoder &&
                candidate.supportedMimeTypes.any { it.equals(codecKind.mimeType, ignoreCase = true) }
        }
        val hardware = matching.firstOrNull { candidate ->
            !candidate.isSoftwareOnly &&
                (candidate.isHardwareAccelerated || !isKnownSoftwareName(candidate.name))
        }
        if (hardware != null) {
            return CodecSelectionResult(
                codecName = hardware.name,
                isHardwareAccelerated = true,
                isSoftwareFallback = false,
            )
        }
        if (!allowSoftwareFallback) {
            return null
        }
        val software = matching.firstOrNull() ?: return null
        return CodecSelectionResult(
            codecName = software.name,
            isHardwareAccelerated = false,
            isSoftwareFallback = true,
        )
    }

    fun fromAndroidMediaCodecList(
        codecKind: VideoCodecKind,
        allowSoftwareFallback: Boolean,
    ): CodecSelectionResult? {
        val list = MediaCodecList(MediaCodecList.REGULAR_CODECS)
        val candidates = list.codecInfos.map { info ->
            val hwAccel = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                info.isHardwareAccelerated
            } else {
                !isKnownSoftwareName(info.name)
            }
            val swOnly = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                info.isSoftwareOnly
            } else {
                isKnownSoftwareName(info.name)
            }
            CodecCandidate(
                name = info.name,
                supportedMimeTypes = info.supportedTypes.toList(),
                isEncoder = info.isEncoder,
                isHardwareAccelerated = hwAccel,
                isSoftwareOnly = swOnly,
            )
        }
        return selectDecoder(candidates, codecKind, allowSoftwareFallback)
    }
}

data class DecoderStatsSnapshot(
    val activeCodecName: String?,
    val codecKind: VideoCodecKind?,
    val isHardwareAccelerated: Boolean,
    val isSoftwareFallback: Boolean,
    val configuredWidth: Int,
    val configuredHeight: Int,
    val framesSubmitted: Long,
    val framesRendered: Long,
    val decodeErrors: Long,
    val reconfigurations: Long,
    val surfaceSwaps: Long,
)

/**
 * Hardware MediaCodec decoder wrapper supporting SurfaceView lifecycle swaps,
 * resolution changes, ProtectedBlank flushes, and strict HW-only enforcement.
 */
class HardwareVideoDecoder(
    private val allowSoftwareFallback: Boolean = false,
) {
    private var codec: MediaCodec? = null
    private var activeSurface: Surface? = null
    private var activeSelection: CodecSelectionResult? = null
    private var activeKind: VideoCodecKind? = null
    private var requestedWidth: Int = 0
    private var requestedHeight: Int = 0
    private var outputWidth: Int = 0
    private var outputHeight: Int = 0

    private var framesSubmitted: Long = 0L
    private var framesRendered: Long = 0L
    private var decodeErrors: Long = 0L
    private var reconfigurations: Long = 0L
    private var surfaceSwaps: Long = 0L

    @Synchronized
    fun ensureConfigured(
        kind: VideoCodecKind,
        width: Int,
        height: Int,
        surface: Surface?,
    ): Boolean {
        require(width > 0 && height > 0) { "Invalid decoder dimensions ${width}x$height" }
        val validSurface = surface?.takeIf { it.isValid } ?: return false

        val needsFullReconfig = codec == null ||
            activeKind != kind ||
            requestedWidth != width ||
            requestedHeight != height ||
            activeSurface == null

        if (!needsFullReconfig) {
            if (validSurface != activeSurface) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                    try {
                        codec?.setOutputSurface(validSurface)
                        activeSurface = validSurface
                        surfaceSwaps++
                        return true
                    } catch (_: IllegalStateException) {
                        // Fall through to full reconfiguration below.
                    }
                }
            } else {
                return true
            }
        }

        releaseCodecOnly()

        val selection = HardwareCodecSelector.fromAndroidMediaCodecList(
            codecKind = kind,
            allowSoftwareFallback = allowSoftwareFallback,
        ) ?: throw IllegalStateException(
            "No hardware MediaCodec decoder available for ${kind.mimeType} (softwareFallback=$allowSoftwareFallback)"
        )

        val format = MediaFormat.createVideoFormat(kind.mimeType, width, height).apply {
            setInteger(MediaFormat.KEY_MAX_INPUT_SIZE, width * height)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                setInteger(MediaFormat.KEY_LOW_LATENCY, 1)
            }
        }

        val instance = MediaCodec.createByCodecName(selection.codecName)
        instance.configure(format, validSurface, null, 0)
        instance.start()

        codec = instance
        activeSurface = validSurface
        activeSelection = selection
        activeKind = kind
        requestedWidth = width
        requestedHeight = height
        outputWidth = width
        outputHeight = height
        reconfigurations++
        return true
    }

    @Synchronized
    fun onSurfaceAvailable(surface: Surface) {
        if (!surface.isValid) return
        val active = codec
        if (active != null && activeSurface != surface && Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            try {
                active.setOutputSurface(surface)
                activeSurface = surface
                surfaceSwaps++
                return
            } catch (_: IllegalStateException) {
                // Fall back to full reconfiguration on next frame if codec cannot swap surface.
            }
        }
        activeSurface = surface
    }

    @Synchronized
    fun onSurfaceDestroyed() {
        activeSurface = null
        // Release codec so MediaCodec never renders into a destroyed Surface.
        releaseCodecOnly()
    }

    @Synchronized
    fun flush() {
        try {
            codec?.flush()
        } catch (_: IllegalStateException) {
            decodeErrors++
        }
    }

    @Synchronized
    fun submitAccessUnit(
        payload: ByteArray,
        presentationTimeUs: Long,
        isKeyframe: Boolean,
        onFrameRendered: (decodeUs: Long, presentUs: Long, presentMeasured: Boolean) -> Unit,
    ): Boolean {
        val active = codec ?: return false
        val startNs = System.nanoTime()
        return try {
            val inputIndex = active.dequeueInputBuffer(10_000L)
            if (inputIndex < 0) {
                return false
            }
            val inputBuffer: ByteBuffer = active.getInputBuffer(inputIndex) ?: return false
            inputBuffer.clear()
            if (payload.size > inputBuffer.remaining()) {
                decodeErrors++
                active.queueInputBuffer(inputIndex, 0, 0, presentationTimeUs, 0)
                return false
            }
            inputBuffer.put(payload)
            val flags = if (isKeyframe) MediaCodec.BUFFER_FLAG_KEY_FRAME else 0
            active.queueInputBuffer(inputIndex, 0, payload.size, presentationTimeUs, flags)
            framesSubmitted++

            drainOutputs(active, startNs, onFrameRendered)
            true
        } catch (_: IllegalStateException) {
            decodeErrors++
            false
        } catch (_: MediaCodec.CodecException) {
            decodeErrors++
            false
        }
    }

    private fun drainOutputs(
        active: MediaCodec,
        submitStartNs: Long,
        onFrameRendered: (decodeUs: Long, presentUs: Long, presentMeasured: Boolean) -> Unit,
    ) {
        val info = MediaCodec.BufferInfo()
        while (true) {
            val outIndex = active.dequeueOutputBuffer(info, 0L)
            when {
                outIndex == MediaCodec.INFO_TRY_AGAIN_LATER -> break
                outIndex == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED -> {
                    val newFormat = active.outputFormat
                    if (newFormat.containsKey(MediaFormat.KEY_WIDTH)) {
                        outputWidth = newFormat.getInteger(MediaFormat.KEY_WIDTH)
                    }
                    if (newFormat.containsKey(MediaFormat.KEY_HEIGHT)) {
                        outputHeight = newFormat.getInteger(MediaFormat.KEY_HEIGHT)
                    }
                }
                outIndex >= 0 -> {
                    val renderStartNs = System.nanoTime()
                    val canRender = activeSurface != null && info.size > 0
                    active.releaseOutputBuffer(outIndex, canRender)
                    val endNs = System.nanoTime()
                    if (canRender) {
                        framesRendered++
                    }
                    val decodeUs = ((renderStartNs - submitStartNs) / 1_000L).coerceAtLeast(0L)
                    val presentUs = if (canRender) {
                        ((endNs - renderStartNs) / 1_000L).coerceAtLeast(0L)
                    } else {
                        0L
                    }
                    onFrameRendered(decodeUs, presentUs, canRender)
                }
            }
        }
    }

    @Synchronized
    fun snapshot(): DecoderStatsSnapshot = DecoderStatsSnapshot(
        activeCodecName = activeSelection?.codecName,
        codecKind = activeKind,
        isHardwareAccelerated = activeSelection?.isHardwareAccelerated ?: false,
        isSoftwareFallback = activeSelection?.isSoftwareFallback ?: false,
        configuredWidth = outputWidth,
        configuredHeight = outputHeight,
        framesSubmitted = framesSubmitted,
        framesRendered = framesRendered,
        decodeErrors = decodeErrors,
        reconfigurations = reconfigurations,
        surfaceSwaps = surfaceSwaps,
    )

    @Synchronized
    fun release() {
        releaseCodecOnly()
        activeSurface = null
    }

    private fun releaseCodecOnly() {
        val existing = codec ?: return
        codec = null
        try {
            existing.stop()
        } catch (_: IllegalStateException) {
            // Ignore already-stopped codec during teardown.
        }
        try {
            existing.release()
        } catch (_: IllegalStateException) {
            // Ignore release error during teardown.
        }
    }
}
