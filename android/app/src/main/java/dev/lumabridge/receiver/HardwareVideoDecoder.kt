// SPDX-License-Identifier: Apache-2.0
package dev.lumabridge.receiver

import android.media.MediaCodec
import android.media.MediaCodecList
import android.media.MediaFormat
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.view.Surface
import java.nio.ByteBuffer
import java.util.ArrayDeque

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

enum class SubmitOutcome {
    SUBMITTED,
    INPUT_BUFFER_UNAVAILABLE,
    NO_CODEC,
    PAYLOAD_TOO_LARGE,
    CODEC_EXCEPTION,
}

data class SubmitResult(
    val outcome: SubmitOutcome,
    val decodedCount: Int,
    val releasedToSurfaceCount: Int,
)

data class PendingRenderEntry(
    val presentationTimeUs: Long,
    val codecInstanceSeq: Long,
    val sessionGeneration: Long,
    val submitStartNs: Long,
    val releaseStartNs: Long,
)

data class RenderMatchResult(
    val confirmed: Boolean,
    val surfaceToConfirmUs: Long,
    val submitToConfirmUs: Long,
)

data class RenderCorrelationSnapshot(
    val confirmedCount: Long,
    val cumulativeConfirmedCount: Long,
    val staleOrUncorrelatedCount: Long,
    val duplicateCount: Long,
    val unmatchedPendingDroppedCount: Long,
    val pendingCount: Int,
)

/**
 * Pure Kotlin correlator for `MediaCodec.OnFrameRenderedListener` callbacks.
 * Enforces strict `(sessionGeneration, codecInstanceSeq, presentationTimeUs)` ownership,
 * rejects stale or duplicate callbacks, tracks unmatched dropped entries, and supports bounded
 * drain waiting before final `rx-report` export.
 */
class FrameRenderCorrelator(private val maxPending: Int = 64) {
    private val lock = Object()
    private val pending = ArrayDeque<PendingRenderEntry>(maxPending)

    private var activeSessionGeneration: Long = 0L
    private var activeCodecInstanceSeq: Long = 0L

    private var confirmedCount: Long = 0L
    private var cumulativeConfirmedCount: Long = 0L
    private var staleOrUncorrelatedCount: Long = 0L
    private var duplicateCount: Long = 0L
    private var unmatchedPendingDroppedCount: Long = 0L

    fun beginSession(sessionGeneration: Long) {
        synchronized(lock) {
            activeSessionGeneration = sessionGeneration
            confirmedCount = 0L
            staleOrUncorrelatedCount = 0L
            duplicateCount = 0L
            unmatchedPendingDroppedCount = 0L
            pending.clear()
            lock.notifyAll()
        }
    }

    fun nextCodecInstance(): Long {
        synchronized(lock) {
            activeCodecInstanceSeq++
            pending.clear()
            lock.notifyAll()
            return activeCodecInstanceSeq
        }
    }

    fun clearPendingForFlushOrClose() {
        synchronized(lock) {
            pending.clear()
            lock.notifyAll()
        }
    }

    fun recordReleasedToSurface(
        presentationTimeUs: Long,
        codecInstanceSeq: Long,
        sessionGeneration: Long,
        submitStartNs: Long,
        releaseStartNs: Long,
    ) {
        synchronized(lock) {
            if (sessionGeneration != activeSessionGeneration || codecInstanceSeq != activeCodecInstanceSeq) {
                return
            }
            while (pending.size >= maxPending) {
                pending.removeFirst()
                unmatchedPendingDroppedCount++
            }
            pending.addLast(
                PendingRenderEntry(
                    presentationTimeUs = presentationTimeUs,
                    codecInstanceSeq = codecInstanceSeq,
                    sessionGeneration = sessionGeneration,
                    submitStartNs = submitStartNs,
                    releaseStartNs = releaseStartNs,
                ),
            )
        }
    }

    fun onCallback(
        callbackCodecInstanceSeq: Long,
        callbackSessionGeneration: Long,
        presentationTimeUs: Long,
        callbackNowNs: Long,
    ): RenderMatchResult {
        synchronized(lock) {
            if (callbackSessionGeneration != activeSessionGeneration ||
                callbackCodecInstanceSeq != activeCodecInstanceSeq
            ) {
                staleOrUncorrelatedCount++
                return RenderMatchResult(confirmed = false, surfaceToConfirmUs = 0L, submitToConfirmUs = 0L)
            }

            var matched: PendingRenderEntry? = null
            var droppedOlder = 0L
            val iter = pending.iterator()
            var index = 0
            var matchIndex = -1
            while (iter.hasNext()) {
                val entry = iter.next()
                if (entry.presentationTimeUs == presentationTimeUs &&
                    entry.codecInstanceSeq == callbackCodecInstanceSeq &&
                    entry.sessionGeneration == callbackSessionGeneration
                ) {
                    matched = entry
                    matchIndex = index
                    break
                }
                index++
            }

            if (matched == null) {
                duplicateCount++
                return RenderMatchResult(confirmed = false, surfaceToConfirmUs = 0L, submitToConfirmUs = 0L)
            }

            // Remove matched entry and any strictly older unmatched entries preceding it.
            repeat(matchIndex) {
                if (pending.isNotEmpty()) {
                    pending.removeFirst()
                    droppedOlder++
                }
            }
            if (pending.isNotEmpty()) {
                pending.removeFirst()
            }
            unmatchedPendingDroppedCount += droppedOlder
            confirmedCount++
            cumulativeConfirmedCount++
            lock.notifyAll()

            val surfaceToConfirmUs = ((callbackNowNs - matched.releaseStartNs) / 1_000L).coerceAtLeast(0L)
            val submitToConfirmUs = ((callbackNowNs - matched.submitStartNs) / 1_000L).coerceAtLeast(0L)
            return RenderMatchResult(
                confirmed = true,
                surfaceToConfirmUs = surfaceToConfirmUs,
                submitToConfirmUs = submitToConfirmUs,
            )
        }
    }

    fun awaitPending(timeoutMs: Long): Int {
        val deadlineMs = System.currentTimeMillis() + timeoutMs.coerceAtLeast(0L)
        synchronized(lock) {
            while (pending.isNotEmpty()) {
                val remain = deadlineMs - System.currentTimeMillis()
                if (remain <= 0L) {
                    break
                }
                try {
                    lock.wait(remain)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    break
                }
            }
            return pending.size
        }
    }

    fun snapshot(): RenderCorrelationSnapshot {
        synchronized(lock) {
            return RenderCorrelationSnapshot(
                confirmedCount = confirmedCount,
                cumulativeConfirmedCount = cumulativeConfirmedCount,
                staleOrUncorrelatedCount = staleOrUncorrelatedCount,
                duplicateCount = duplicateCount,
                unmatchedPendingDroppedCount = unmatchedPendingDroppedCount,
                pendingCount = pending.size,
            )
        }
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
    val inputBufferUnavailable: Long,
    val framesDecoded: Long,
    val framesReleasedToSurface: Long,
    val framesConfirmedRendered: Long,
    val confirmedRenderSupported: Boolean,
    val staleOrUncorrelatedRenderCallbacks: Long,
    val duplicateRenderCallbacks: Long,
    val unmatchedPendingRenderDropped: Long,
    val pendingRenderCallbacksAtExport: Int,
    val cumulativeFramesReleased: Long,
    val cumulativeFramesConfirmedRendered: Long,
    val framesRendered: Long,
    val decodeErrors: Long,
    val reconfigurations: Long,
    val surfaceSwaps: Long,
    val framesPendingInDecoder: Int,
    val surfaceAttached: Boolean,
)

/**
 * Hardware MediaCodec decoder wrapper supporting SurfaceView lifecycle swaps,
 * resolution changes, ProtectedBlank flushes, correlated `OnFrameRenderedListener`
 * presentation confirmation, generation-gated teardown, and strict HW-only enforcement.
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

    private var activeSessionGeneration: Long = 0L
    private var currentCodecInstanceSeq: Long = 0L

    // Per-session counters (reset at each operational session generation).
    private var framesSubmitted: Long = 0L
    private var inputBufferUnavailable: Long = 0L
    private var framesDecoded: Long = 0L
    private var framesReleasedToSurface: Long = 0L
    private var decodeErrors: Long = 0L
    private var reconfigurations: Long = 0L
    private var surfaceSwaps: Long = 0L
    private var framesPendingInDecoder: Int = 0

    // Process-lifetime cumulative counters.
    private var cumulativeFramesReleased: Long = 0L

    // Per-frame submit timestamp FIFO (PTS -> submitStartNs) for true submit-to-render latency.
    private val queuedSubmitTimes = ArrayDeque<Pair<Long, Long>>(64)
    private val renderCorrelator = FrameRenderCorrelator(maxPending = 64)
    private var renderListenerThread: HandlerThread? = null
    private var renderListenerHandler: Handler? = null
    @Volatile
    private var confirmedRenderCallback: ((surfaceToConfirmUs: Long, submitToConfirmUs: Long) -> Unit)? = null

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

        val instance = MediaCodec.createByCodecName(selection.codecName)
        val listenerCodecSeq = renderCorrelator.nextCodecInstance()
        val listenerSessionGen = activeSessionGeneration
        currentCodecInstanceSeq = listenerCodecSeq

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            val handler = ensureRenderListenerHandler()
            instance.setOnFrameRenderedListener(
                { _, presentationTimeUs, _ ->
                    val match = renderCorrelator.onCallback(
                        callbackCodecInstanceSeq = listenerCodecSeq,
                        callbackSessionGeneration = listenerSessionGen,
                        presentationTimeUs = presentationTimeUs,
                        callbackNowNs = System.nanoTime(),
                    )
                    if (match.confirmed) {
                        confirmedRenderCallback?.invoke(match.surfaceToConfirmUs, match.submitToConfirmUs)
                    }
                },
                handler,
            )
        }
        val format = MediaFormat.createVideoFormat(kind.mimeType, width, height).apply {
            setInteger(MediaFormat.KEY_MAX_INPUT_SIZE, width * height)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                setInteger(MediaFormat.KEY_LOW_LATENCY, 1)
            }
        }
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
        releaseCodecOnly()
    }

    @Synchronized
    fun setConfirmedRenderCallback(callback: ((surfaceToConfirmUs: Long, submitToConfirmUs: Long) -> Unit)?) {
        confirmedRenderCallback = callback
    }

    @Synchronized
    fun beginSession(sessionGeneration: Long) {
        activeSessionGeneration = sessionGeneration
        framesSubmitted = 0L
        inputBufferUnavailable = 0L
        framesDecoded = 0L
        framesReleasedToSurface = 0L
        decodeErrors = 0L
        reconfigurations = 0L
        surfaceSwaps = 0L
        framesPendingInDecoder = 0
        queuedSubmitTimes.clear()
        renderCorrelator.beginSession(sessionGeneration)
    }

    fun awaitPendingRenderCallbacks(timeoutMs: Long = 100L): Int =
        renderCorrelator.awaitPending(timeoutMs)

    @Synchronized
    fun onSessionClosed(sessionGeneration: Long) {
        if (sessionGeneration != activeSessionGeneration) {
            return
        }
        releaseCodecOnly()
    }

    @Synchronized
    fun flush() {
        try {
            codec?.flush()
            framesPendingInDecoder = 0
            queuedSubmitTimes.clear()
            renderCorrelator.clearPendingForFlushOrClose()
        } catch (_: IllegalStateException) {
            decodeErrors++
        }
    }

    @Synchronized
    fun submitAccessUnit(
        payload: ByteArray,
        presentationTimeUs: Long,
        isKeyframe: Boolean,
        onFrameRendered: (submitCallUs: Long, surfaceReleaseCallUs: Long, presentMeasured: Boolean) -> Unit,
    ): SubmitResult {
        val active = codec ?: return SubmitResult(SubmitOutcome.NO_CODEC, 0, 0)
        val submitStartNs = System.nanoTime()
        var decodedTotal = 0
        var releasedTotal = 0
        return try {
            val (preDec, preRel) = drainOutputs(
                active,
                ((System.nanoTime() - submitStartNs) / 1_000L).coerceAtLeast(0L),
                onFrameRendered,
            )
            decodedTotal += preDec
            releasedTotal += preRel

            val inputIndex = active.dequeueInputBuffer(10_000L)
            if (inputIndex < 0) {
                inputBufferUnavailable++
                return SubmitResult(SubmitOutcome.INPUT_BUFFER_UNAVAILABLE, decodedTotal, releasedTotal)
            }
            val inputBuffer: ByteBuffer = active.getInputBuffer(inputIndex)
                ?: run {
                    inputBufferUnavailable++
                    return SubmitResult(SubmitOutcome.INPUT_BUFFER_UNAVAILABLE, decodedTotal, releasedTotal)
                }
            inputBuffer.clear()
            if (payload.size > inputBuffer.remaining()) {
                decodeErrors++
                active.queueInputBuffer(inputIndex, 0, 0, presentationTimeUs, 0)
                return SubmitResult(SubmitOutcome.PAYLOAD_TOO_LARGE, decodedTotal, releasedTotal)
            }
            inputBuffer.put(payload)
            val flags = if (isKeyframe) MediaCodec.BUFFER_FLAG_KEY_FRAME else 0
            while (queuedSubmitTimes.size >= 64) {
                queuedSubmitTimes.removeFirst()
            }
            queuedSubmitTimes.addLast(presentationTimeUs to submitStartNs)
            active.queueInputBuffer(inputIndex, 0, payload.size, presentationTimeUs, flags)
            val submitCallUs = ((System.nanoTime() - submitStartNs) / 1_000L).coerceAtLeast(0L)
            framesSubmitted++
            framesPendingInDecoder++

            val (postDec, postRel) = drainOutputs(active, submitCallUs, onFrameRendered)
            decodedTotal += postDec
            releasedTotal += postRel
            if (postRel == 0 && preRel == 0) {
                onFrameRendered(submitCallUs, 0L, false)
            }
            SubmitResult(SubmitOutcome.SUBMITTED, decodedTotal, releasedTotal)
        } catch (_: IllegalStateException) {
            decodeErrors++
            SubmitResult(SubmitOutcome.CODEC_EXCEPTION, decodedTotal, releasedTotal)
        } catch (_: MediaCodec.CodecException) {
            decodeErrors++
            SubmitResult(SubmitOutcome.CODEC_EXCEPTION, decodedTotal, releasedTotal)
        }
    }

    private fun takeSubmitTimeNs(ptsUs: Long, fallbackNs: Long): Long {
        while (queuedSubmitTimes.isNotEmpty()) {
            val head = queuedSubmitTimes.peekFirst() ?: break
            if (head.first == ptsUs) {
                queuedSubmitTimes.removeFirst()
                return head.second
            } else if (head.first < ptsUs) {
                queuedSubmitTimes.removeFirst()
            } else {
                break
            }
        }
        return fallbackNs
    }

    private fun drainOutputs(
        active: MediaCodec,
        submitCallOrFallbackUs: Long,
        onFrameRendered: (submitCallUs: Long, surfaceReleaseCallUs: Long, presentMeasured: Boolean) -> Unit,
    ): Pair<Int, Int> {
        val info = MediaCodec.BufferInfo()
        var decoded = 0
        var released = 0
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
                    val frameSubmitNs = takeSubmitTimeNs(info.presentationTimeUs, renderStartNs)
                    val canRender = activeSurface != null && info.size > 0
                    if (info.size > 0) {
                        framesDecoded++
                        decoded++
                    }
                    if (framesPendingInDecoder > 0) {
                        framesPendingInDecoder--
                    }
                    if (canRender) {
                        renderCorrelator.recordReleasedToSurface(
                            presentationTimeUs = info.presentationTimeUs,
                            codecInstanceSeq = currentCodecInstanceSeq,
                            sessionGeneration = activeSessionGeneration,
                            submitStartNs = frameSubmitNs,
                            releaseStartNs = renderStartNs,
                        )
                    }
                    active.releaseOutputBuffer(outIndex, canRender)
                    val endNs = System.nanoTime()
                    if (canRender) {
                        framesReleasedToSurface++
                        cumulativeFramesReleased++
                        released++
                    }
                    val releaseCallUs = if (canRender) {
                        ((endNs - renderStartNs) / 1_000L).coerceAtLeast(0L)
                    } else {
                        0L
                    }
                    onFrameRendered(submitCallOrFallbackUs, releaseCallUs, canRender)
                }
            }
        }
        return decoded to released
    }

    @Synchronized
    fun snapshot(): DecoderStatsSnapshot {
        val corr = renderCorrelator.snapshot()
        return DecoderStatsSnapshot(
            activeCodecName = activeSelection?.codecName,
            codecKind = activeKind,
            isHardwareAccelerated = activeSelection?.isHardwareAccelerated ?: false,
            isSoftwareFallback = activeSelection?.isSoftwareFallback ?: false,
            configuredWidth = outputWidth,
            configuredHeight = outputHeight,
            framesSubmitted = framesSubmitted,
            inputBufferUnavailable = inputBufferUnavailable,
            framesDecoded = framesDecoded,
            framesReleasedToSurface = framesReleasedToSurface,
            framesConfirmedRendered = corr.confirmedCount,
            confirmedRenderSupported = Build.VERSION.SDK_INT >= Build.VERSION_CODES.M,
            staleOrUncorrelatedRenderCallbacks = corr.staleOrUncorrelatedCount,
            duplicateRenderCallbacks = corr.duplicateCount,
            unmatchedPendingRenderDropped = corr.unmatchedPendingDroppedCount,
            pendingRenderCallbacksAtExport = corr.pendingCount,
            cumulativeFramesReleased = cumulativeFramesReleased,
            cumulativeFramesConfirmedRendered = corr.cumulativeConfirmedCount,
            framesRendered = framesReleasedToSurface,
            decodeErrors = decodeErrors,
            reconfigurations = reconfigurations,
            surfaceSwaps = surfaceSwaps,
            framesPendingInDecoder = framesPendingInDecoder,
            surfaceAttached = activeSurface?.isValid == true,
        )
    }

    @Synchronized
    fun release() {
        releaseCodecOnly()
        activeSurface = null
        confirmedRenderCallback = null
        renderListenerThread?.quitSafely()
        renderListenerThread = null
        renderListenerHandler = null
    }

    private fun ensureRenderListenerHandler(): Handler {
        val existing = renderListenerHandler
        if (existing != null) return existing
        val thread = HandlerThread("LumaBridgeFrameRendered").apply { start() }
        val handler = Handler(thread.looper)
        renderListenerThread = thread
        renderListenerHandler = handler
        return handler
    }

    private fun releaseCodecOnly() {
        val existing = codec ?: return
        codec = null
        framesPendingInDecoder = 0
        queuedSubmitTimes.clear()
        renderCorrelator.clearPendingForFlushOrClose()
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
