// SPDX-License-Identifier: Apache-2.0
package dev.lumabridge.receiver

import android.os.SystemClock
import java.io.File
import java.util.Locale

data class LatencyPercentiles(
    val samples: Int,
    val p50Us: Long,
    val p95Us: Long,
    val p99Us: Long,
)

/**
 * Bounded circular latency sample buffer (`capacity = 4096`) for p50/p95/p99 stage accounting.
 */
class LatencyHistogram(private val capacity: Int = 4096) {
    private val ring = LongArray(capacity.coerceAtLeast(1))
    private var count: Int = 0
    private var nextIndex: Int = 0

    @Synchronized
    fun record(valueUs: Long) {
        val clamped = valueUs.coerceAtLeast(0L)
        ring[nextIndex] = clamped
        nextIndex = (nextIndex + 1) % ring.size
        if (count < ring.size) {
            count++
        }
    }

    @Synchronized
    fun reset() {
        count = 0
        nextIndex = 0
    }

    @Synchronized
    fun snapshot(): LatencyPercentiles {
        if (count == 0) {
            return LatencyPercentiles(samples = 0, p50Us = 0L, p95Us = 0L, p99Us = 0L)
        }
        val copy = ring.copyOfRange(0, count)
        copy.sort()
        fun pct(p: Int): Long {
            val idx = (((count - 1) * p) / 100).coerceIn(0, count - 1)
            return copy[idx]
        }
        return LatencyPercentiles(
            samples = count,
            p50Us = pct(50),
            p95Us = pct(95),
            p99Us = pct(99),
        )
    }
}

data class SessionRxReport(
    val schemaVersion: Int,
    val sessionSeq: Long,
    val attemptId: String,
    val startedMonotonicMs: Long,
    val endedMonotonicMs: Long,
    val durationMs: Long,
    val endReason: String,
    val displayBackend: String,
    val decodeBackend: String,
    val transport: String,
    val codecName: String?,
    val codecKind: String?,
    val hardwareAccelerated: Boolean,
    val softwareFallback: Boolean,
    val width: Int,
    val height: Int,
    val networkMediums: List<String>,
    val ffiVideoFramesReceived: Long,
    val ffiProtectedBlanksReceived: Long,
    val ffiSessionClosedReceived: Long,
    val ffiPollEmptyCount: Long,
    val droppedPostBlankNonIdr: Long,
    val droppedGopMismatch: Long,
    val droppedSurfaceNotReady: Long,
    val droppedInvalidPayload: Long,
    val framesSubmittedToCodec: Long,
    val submitReturnedFalseCount: Long,
    val inputBufferUnavailableCount: Long,
    val framesDecoded: Long,
    val framesReleasedToSurface: Long,
    val framesConfirmedRendered: Long,
    val confirmedRenderSupported: Boolean,
    val decodeErrors: Long,
    val reconfigurations: Long,
    val surfaceSwaps: Long,
    val decoderFlushes: Long,
    val protectedBlanksApplied: Long,
    val postBlankKeyframesAccepted: Long,
    val postBlankImagesRecovered: Long,
    val reconnections: Long,
    val cumulativeFramesReleased: Long,
    val cumulativeFramesConfirmedRendered: Long,
    val effectiveReleasedFps: Double,
    val effectiveConfirmedRenderedFps: Double,
    val pollConsumeUs: LatencyPercentiles,
    val decodeUs: LatencyPercentiles,
    val surfaceReleaseUs: LatencyPercentiles,
    val confirmedRenderUs: LatencyPercentiles,
    val decoderPendingAtShutdown: Int,
    val surfaceAttachedAtShutdown: Boolean,
    val coreTelemetryJson: String?,
)

/**
 * Tracks strictly per-session Android pipeline metrics isolated from process-lifetime totals.
 */
class SessionMetricsTracker(
    private val sessionSeq: Long,
    private val attemptId: String,
    private val transport: String,
    private val width: Int,
    private val height: Int,
    private val reconnections: Long,
    private val startedMonotonicMs: Long = SystemClock.elapsedRealtime(),
) {
    var ffiVideoFramesReceived: Long = 0L
    var ffiProtectedBlanksReceived: Long = 0L
    var ffiSessionClosedReceived: Long = 0L
    var ffiPollEmptyCount: Long = 0L
    var droppedSurfaceNotReady: Long = 0L
    var droppedInvalidPayload: Long = 0L
    var submitReturnedFalseCount: Long = 0L
    var decoderFlushes: Long = 0L

    val pollConsumeHist = LatencyHistogram()
    val decodeHist = LatencyHistogram()
    val surfaceReleaseHist = LatencyHistogram()
    val confirmedRenderHist = LatencyHistogram()

    fun buildReport(
        endedMonotonicMs: Long,
        endReason: String,
        networkMediums: List<String>,
        decoderStats: DecoderStatsSnapshot,
        blankSnapshot: ProtectedBlankSnapshot,
        coreTelemetryJson: String?,
    ): SessionRxReport {
        val durationMs = (endedMonotonicMs - startedMonotonicMs).coerceAtLeast(1L)
        val durationSec = durationMs.toDouble() / 1000.0
        val releasedFps = decoderStats.framesReleasedToSurface.toDouble() / durationSec
        val confirmedFps = decoderStats.framesConfirmedRendered.toDouble() / durationSec
        return SessionRxReport(
            schemaVersion = 1,
            sessionSeq = sessionSeq,
            attemptId = attemptId,
            startedMonotonicMs = startedMonotonicMs,
            endedMonotonicMs = endedMonotonicMs,
            durationMs = durationMs,
            endReason = endReason,
            displayBackend = "android_surface_view",
            decodeBackend = "android_mediacodec",
            transport = transport,
            codecName = decoderStats.activeCodecName,
            codecKind = decoderStats.codecKind?.name,
            hardwareAccelerated = decoderStats.isHardwareAccelerated,
            softwareFallback = decoderStats.isSoftwareFallback,
            width = if (decoderStats.configuredWidth > 0) decoderStats.configuredWidth else width,
            height = if (decoderStats.configuredHeight > 0) decoderStats.configuredHeight else height,
            networkMediums = networkMediums,
            ffiVideoFramesReceived = ffiVideoFramesReceived,
            ffiProtectedBlanksReceived = ffiProtectedBlanksReceived,
            ffiSessionClosedReceived = ffiSessionClosedReceived,
            ffiPollEmptyCount = ffiPollEmptyCount,
            droppedPostBlankNonIdr = blankSnapshot.droppedNonIdr,
            droppedGopMismatch = blankSnapshot.droppedGopMismatch,
            droppedSurfaceNotReady = droppedSurfaceNotReady,
            droppedInvalidPayload = droppedInvalidPayload,
            framesSubmittedToCodec = decoderStats.framesSubmitted,
            submitReturnedFalseCount = submitReturnedFalseCount,
            inputBufferUnavailableCount = decoderStats.inputBufferUnavailable,
            framesDecoded = decoderStats.framesDecoded,
            framesReleasedToSurface = decoderStats.framesReleasedToSurface,
            framesConfirmedRendered = decoderStats.framesConfirmedRendered,
            confirmedRenderSupported = decoderStats.confirmedRenderSupported,
            decodeErrors = decoderStats.decodeErrors,
            reconfigurations = decoderStats.reconfigurations,
            surfaceSwaps = decoderStats.surfaceSwaps,
            decoderFlushes = decoderFlushes,
            protectedBlanksApplied = blankSnapshot.protectedBlanksApplied,
            postBlankKeyframesAccepted = blankSnapshot.keyframesAccepted,
            postBlankImagesRecovered = blankSnapshot.imagesRecovered,
            reconnections = reconnections,
            cumulativeFramesReleased = decoderStats.cumulativeFramesReleased,
            cumulativeFramesConfirmedRendered = decoderStats.cumulativeFramesConfirmedRendered,
            effectiveReleasedFps = releasedFps,
            effectiveConfirmedRenderedFps = confirmedFps,
            pollConsumeUs = pollConsumeHist.snapshot(),
            decodeUs = decodeHist.snapshot(),
            surfaceReleaseUs = surfaceReleaseHist.snapshot(),
            confirmedRenderUs = confirmedRenderHist.snapshot(),
            decoderPendingAtShutdown = decoderStats.framesPendingInDecoder,
            surfaceAttachedAtShutdown = decoderStats.surfaceAttached,
            coreTelemetryJson = coreTelemetryJson,
        )
    }
}

/**
 * Deterministic, dependency-free JSON serializer for [SessionRxReport].
 * Never serializes PINs, device keys, or pairing secrets.
 */
object RxReportJsonSerializer {
    private fun escapeJson(s: String): String {
        val sb = StringBuilder(s.length + 16)
        for (ch in s) {
            when (ch) {
                '\\' -> sb.append("\\\\")
                '"' -> sb.append("\\\"")
                '\n' -> sb.append("\\n")
                '\r' -> sb.append("\\r")
                '\t' -> sb.append("\\t")
                else -> if (ch < ' ') {
                    sb.append(String.format(Locale.US, "\\u%04x", ch.code))
                } else {
                    sb.append(ch)
                }
            }
        }
        return sb.toString()
    }

    private fun jsonStr(v: String?): String = if (v == null) "null" else "\"${escapeJson(v)}\""

    private fun pctJson(p: LatencyPercentiles): String =
        "{\"samples\":${p.samples},\"p50_us\":${p.p50Us},\"p95_us\":${p.p95Us},\"p99_us\":${p.p99Us}}"

    fun toJson(r: SessionRxReport): String {
        val meds = r.networkMediums.joinToString(",") { jsonStr(it) }
        val coreRaw = r.coreTelemetryJson?.trim()?.takeIf { it.startsWith("{") && it.endsWith("}") } ?: "null"
        val relFps = String.format(Locale.US, "%.2f", r.effectiveReleasedFps)
        val confFps = String.format(Locale.US, "%.2f", r.effectiveConfirmedRenderedFps)
        return buildString(2048) {
            append("{\n")
            append("  \"schema_version\": ${r.schemaVersion},\n")
            append("  \"session_seq\": ${r.sessionSeq},\n")
            append("  \"attempt_id\": ${jsonStr(r.attemptId)},\n")
            append("  \"started_monotonic_ms\": ${r.startedMonotonicMs},\n")
            append("  \"ended_monotonic_ms\": ${r.endedMonotonicMs},\n")
            append("  \"duration_ms\": ${r.durationMs},\n")
            append("  \"end_reason\": ${jsonStr(r.endReason)},\n")
            append("  \"display_backend\": ${jsonStr(r.displayBackend)},\n")
            append("  \"decode_backend\": ${jsonStr(r.decodeBackend)},\n")
            append("  \"transport\": ${jsonStr(r.transport)},\n")
            append("  \"codec_name\": ${jsonStr(r.codecName)},\n")
            append("  \"codec_kind\": ${jsonStr(r.codecKind)},\n")
            append("  \"hardware_accelerated\": ${r.hardwareAccelerated},\n")
            append("  \"software_fallback\": ${r.softwareFallback},\n")
            append("  \"width\": ${r.width},\n")
            append("  \"height\": ${r.height},\n")
            append("  \"network_mediums\": [$meds],\n")
            append("  \"ffi_video_frames_received\": ${r.ffiVideoFramesReceived},\n")
            append("  \"ffi_protected_blanks_received\": ${r.ffiProtectedBlanksReceived},\n")
            append("  \"ffi_session_closed_received\": ${r.ffiSessionClosedReceived},\n")
            append("  \"ffi_poll_empty_count\": ${r.ffiPollEmptyCount},\n")
            append("  \"dropped_post_blank_non_idr\": ${r.droppedPostBlankNonIdr},\n")
            append("  \"dropped_gop_mismatch\": ${r.droppedGopMismatch},\n")
            append("  \"dropped_surface_not_ready\": ${r.droppedSurfaceNotReady},\n")
            append("  \"dropped_invalid_payload\": ${r.droppedInvalidPayload},\n")
            append("  \"frames_submitted_to_codec\": ${r.framesSubmittedToCodec},\n")
            append("  \"submit_returned_false_count\": ${r.submitReturnedFalseCount},\n")
            append("  \"input_buffer_unavailable_count\": ${r.inputBufferUnavailableCount},\n")
            append("  \"frames_decoded\": ${r.framesDecoded},\n")
            append("  \"frames_released_to_surface\": ${r.framesReleasedToSurface},\n")
            append("  \"frames_confirmed_rendered\": ${r.framesConfirmedRendered},\n")
            append("  \"confirmed_render_supported\": ${r.confirmedRenderSupported},\n")
            append("  \"decode_errors\": ${r.decodeErrors},\n")
            append("  \"reconfigurations\": ${r.reconfigurations},\n")
            append("  \"surface_swaps\": ${r.surfaceSwaps},\n")
            append("  \"decoder_flushes\": ${r.decoderFlushes},\n")
            append("  \"protected_blanks_applied\": ${r.protectedBlanksApplied},\n")
            append("  \"post_blank_keyframes_accepted\": ${r.postBlankKeyframesAccepted},\n")
            append("  \"post_blank_images_recovered\": ${r.postBlankImagesRecovered},\n")
            append("  \"reconnections\": ${r.reconnections},\n")
            append("  \"cumulative_frames_released\": ${r.cumulativeFramesReleased},\n")
            append("  \"cumulative_frames_confirmed_rendered\": ${r.cumulativeFramesConfirmedRendered},\n")
            append("  \"effective_released_fps\": $relFps,\n")
            append("  \"effective_confirmed_rendered_fps\": $confFps,\n")
            append("  \"latencies_us\": {\n")
            append("    \"poll_consume\": ${pctJson(r.pollConsumeUs)},\n")
            append("    \"decode\": ${pctJson(r.decodeUs)},\n")
            append("    \"surface_release\": ${pctJson(r.surfaceReleaseUs)},\n")
            append("    \"confirmed_render\": ${pctJson(r.confirmedRenderUs)}\n")
            append("  },\n")
            append("  \"decoder_pending_at_shutdown\": ${r.decoderPendingAtShutdown},\n")
            append("  \"surface_attached_at_shutdown\": ${r.surfaceAttachedAtShutdown},\n")
            append("  \"core_telemetry\": $coreRaw\n")
            append("}\n")
        }
    }
}

object RxReportExporter {
    fun writeAtomic(reportsDir: File, report: SessionRxReport): File {
        if (!reportsDir.exists()) {
            reportsDir.mkdirs()
        }
        val json = RxReportJsonSerializer.toJson(report)
        val perSession = File(reportsDir, "rx-report-session-${report.sessionSeq}.json")
        perSession.writeText(json, Charsets.UTF_8)

        val tmp = File(reportsDir, "rx-report-latest.json.tmp")
        val latest = File(reportsDir, "rx-report-latest.json")
        tmp.writeText(json, Charsets.UTF_8)
        if (!tmp.renameTo(latest)) {
            latest.writeText(json, Charsets.UTF_8)
            tmp.delete()
        }
        return latest
    }
}
