// SPDX-License-Identifier: Apache-2.0
package dev.lumabridge.receiver

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ReceiverUnitTests {
    @Test
    fun hardwareCodecSelectorPrioritizesHardwareAndRejectsSoftwareWhenDisallowed() {
        val mixed = listOf(
            CodecCandidate(
                name = "c2.android.avc.decoder",
                supportedMimeTypes = listOf("video/avc"),
                isEncoder = false,
                isHardwareAccelerated = false,
                isSoftwareOnly = true,
            ),
            CodecCandidate(
                name = "c2.qti.avc.decoder",
                supportedMimeTypes = listOf("video/avc"),
                isEncoder = false,
                isHardwareAccelerated = true,
                isSoftwareOnly = false,
            ),
        )
        val selected = HardwareCodecSelector.selectDecoder(
            candidates = mixed,
            codecKind = VideoCodecKind.H264,
            allowSoftwareFallback = false,
        )
        assertNotNull(selected)
        assertEquals("c2.qti.avc.decoder", selected?.codecName)
        assertTrue(selected?.isHardwareAccelerated == true)
        assertFalse(selected?.isSoftwareFallback == true)

        val swOnly = listOf(mixed.first())
        assertNull(
            HardwareCodecSelector.selectDecoder(
                candidates = swOnly,
                codecKind = VideoCodecKind.H264,
                allowSoftwareFallback = false,
            ),
        )
        val fallback = HardwareCodecSelector.selectDecoder(
            candidates = swOnly,
            codecKind = VideoCodecKind.H264,
            allowSoftwareFallback = true,
        )
        assertNotNull(fallback)
        assertTrue(fallback?.isSoftwareFallback == true)
    }

    @Test
    fun protectedBlankRecoveryHandlesGopZeroAndWraparound() {
        val recovery = ProtectedBlankRecovery()
        assertEquals(ProtectedBlankState.NORMAL, recovery.state)

        recovery.onProtectedBlank()
        assertEquals(ProtectedBlankState.BLANK_AWAITING_KEYFRAME, recovery.state)

        // Non-IDR packets must be dropped while awaiting recovery IDR.
        assertEquals(
            PacketGateAction.DROP_POST_BLANK_NON_IDR,
            recovery.evaluateIncomingPacket(isKeyframe = false, gopId = 0),
        )
        assertEquals(1L, recovery.droppedNonIdr)

        // Keyframe on gopId = 0 (both initial and 65535 -> 0 wraparound) must be accepted cleanly.
        assertEquals(
            PacketGateAction.SUBMIT_TO_DECODER,
            recovery.evaluateIncomingPacket(isKeyframe = true, gopId = 0),
        )
        assertFalse(recovery.onPacketDecoded(isKeyframe = true, gopId = 0, decodeOk = true, framesProduced = 0))
        assertEquals(ProtectedBlankState.BLANK_KEYFRAME_ACCEPTED_AWAITING_IMAGE, recovery.state)

        // Same GOP P-frame is submitted while awaiting rendered image.
        assertEquals(
            PacketGateAction.SUBMIT_TO_DECODER,
            recovery.evaluateIncomingPacket(isKeyframe = false, gopId = 0),
        )

        // Mismatched non-IDR GOP flushes and drops.
        assertEquals(
            PacketGateAction.FLUSH_AND_DROP_GOP_MISMATCH,
            recovery.evaluateIncomingPacket(isKeyframe = false, gopId = 1),
        )
        assertEquals(ProtectedBlankState.BLANK_AWAITING_KEYFRAME, recovery.state)

        // New recovery keyframe transitions back to NORMAL once rendered.
        assertEquals(
            PacketGateAction.SUBMIT_TO_DECODER,
            recovery.evaluateIncomingPacket(isKeyframe = true, gopId = 65535),
        )
        assertFalse(recovery.onPacketDecoded(isKeyframe = true, gopId = 65535, decodeOk = true, framesProduced = 1))
        assertEquals(ProtectedBlankState.NORMAL, recovery.state)
    }

    @Test
    fun touchGestureGateAndUsbInterfaceClassifierEnforceContracts() {
        val sample = NormalizedTouchSample(
            kind = GestureKind.TAP,
            normalizedX = 0.5f,
            normalizedY = 0.25f,
        )
        val denyByDefault = TouchGestureGate()
        assertFalse(denyByDefault.shouldForwardRemoteInput(sample))

        val authorized = TouchGestureGate(remoteInputAuthorizedProvider = { true })
        assertTrue(authorized.shouldForwardRemoteInput(sample))
        assertFalse(
            authorized.shouldForwardRemoteInput(
                sample.copy(normalizedX = 1.2f),
            ),
        )

        assertEquals(ActiveTransportMedium.USB_TETHERING_IP, UsbInterfaceClassifier.classifyMedium("rndis0"))
        assertEquals(ActiveTransportMedium.WIFI, UsbInterfaceClassifier.classifyMedium("wlan0"))
        assertEquals(ActiveTransportMedium.ETHERNET_LAN, UsbInterfaceClassifier.classifyMedium("eth0"))
    }

    @Test
    fun latencyHistogramComputesBoundedPercentiles() {
        val hist = LatencyHistogram(capacity = 8)
        for (v in listOf(100L, 200L, 300L, 400L, 500L, 600L, 700L, 800L, 900L, 1000L)) {
            hist.record(v)
        }
        val pct = hist.snapshot()
        assertEquals(8, pct.samples)
        assertTrue(pct.p50Us in 600L..700L)
        assertTrue(pct.p95Us >= 900L)
        assertTrue(pct.p99Us in 900L..1000L)
        hist.reset()
        assertEquals(0, hist.snapshot().samples)
    }

    @Test
    fun sessionRxReportIsolatesPerSessionMetricsAndRedactsSecrets() {
        val tracker = SessionMetricsTracker(
            sessionSeq = 4L,
            attemptId = "FB-04-test",
            transport = "QUIC_DATAGRAM",
            width = 1920,
            height = 1080,
            reconnections = 1L,
            startedMonotonicMs = 1_000L,
        )
        tracker.ffiVideoFramesReceived = 900L
        tracker.submitReturnedFalseCount = 2L
        tracker.decodeHist.record(4200L)
        tracker.confirmedRenderHist.record(1800L)

        val decStats = DecoderStatsSnapshot(
            activeCodecName = "c2.mtk.avc.decoder",
            codecKind = VideoCodecKind.H264,
            isHardwareAccelerated = true,
            isSoftwareFallback = false,
            configuredWidth = 1920,
            configuredHeight = 1080,
            framesSubmitted = 898L,
            inputBufferUnavailable = 2L,
            framesDecoded = 898L,
            framesReleasedToSurface = 896L,
            framesConfirmedRendered = 895L,
            confirmedRenderSupported = true,
            cumulativeFramesReleased = 52_000L,
            cumulativeFramesConfirmedRendered = 51_900L,
            framesRendered = 896L,
            decodeErrors = 0L,
            reconfigurations = 1L,
            surfaceSwaps = 0L,
            framesPendingInDecoder = 0,
            surfaceAttached = true,
        )
        val blankSnap = ProtectedBlankSnapshot(
            state = ProtectedBlankState.NORMAL,
            protectedBlanksApplied = 1L,
            keyframesAccepted = 1L,
            imagesRecovered = 1L,
            droppedNonIdr = 3L,
            droppedGopMismatch = 0L,
        )

        val report = tracker.buildReport(
            endedMonotonicMs = 16_000L,
            endReason = "session_closed",
            networkMediums = listOf("USB_TETHERING_IP:10.118.125.80"),
            decoderStats = decStats,
            blankSnapshot = blankSnap,
            coreTelemetryJson = "{\"frames_delivered\":900}",
        )

        assertEquals(896L, report.framesReleasedToSurface)
        assertEquals(895L, report.framesConfirmedRendered)
        assertEquals(52_000L, report.cumulativeFramesReleased)
        assertEquals(15_000L, report.durationMs)
        assertEquals(0, report.decoderPendingAtShutdown)

        val json = RxReportJsonSerializer.toJson(report)
        assertTrue(json.contains("\"attempt_id\": \"FB-04-test\""))
        assertTrue(json.contains("\"frames_confirmed_rendered\": 895"))
        assertTrue(json.contains("\"cumulative_frames_released\": 52000"))
        assertTrue(json.contains("\"core_telemetry\": {\"frames_delivered\":900}"))
        // Negative security assertions: no PIN, private key, or pairing secret fields.
        assertFalse(json.contains("pin_ascii", ignoreCase = true))
        assertFalse(json.contains("private_key", ignoreCase = true))
        assertFalse(json.contains("pairing_secret", ignoreCase = true))
    }

    @Test
    fun protectedBlankResetClearsStateForNewSession() {
        val recovery = ProtectedBlankRecovery()
        recovery.onProtectedBlank()
        assertEquals(ProtectedBlankState.BLANK_AWAITING_KEYFRAME, recovery.state)
        assertEquals(1L, recovery.protectedBlanksApplied)
        recovery.resetForNewSession()
        assertEquals(ProtectedBlankState.NORMAL, recovery.state)
        assertEquals(0L, recovery.protectedBlanksApplied)
        assertEquals(0L, recovery.droppedNonIdr)
        assertEquals(0L, recovery.droppedGopMismatch)
    }
}
