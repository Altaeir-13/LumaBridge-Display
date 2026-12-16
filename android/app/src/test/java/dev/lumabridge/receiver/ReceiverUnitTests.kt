// SPDX-License-Identifier: Apache-2.0
package dev.lumabridge.receiver

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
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
            sessionGeneration = 7L,
            sessionSeq = 4L,
            attemptId = "FB-04-test",
            transport = "QUIC_DATAGRAM",
            width = 1920,
            height = 1080,
            reconnections = 1L,
            startedMonotonicMs = 1_000L,
        )
        tracker.ffiVideoFramesReceived = 900L
        tracker.markVideoFrameObserved(monotonicMs = 3_000L)
        tracker.markVideoFrameObserved(monotonicMs = 18_000L)
        tracker.submitReturnedFalseCount = 2L
        tracker.mediacodecSubmitCallHist.record(420L)
        tracker.surfaceReleaseCallHist.record(180L)
        tracker.surfaceToConfirmHist.record(1100L)
        tracker.submitToConfirmHist.record(1800L)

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
            staleOrUncorrelatedRenderCallbacks = 0L,
            duplicateRenderCallbacks = 0L,
            unmatchedPendingRenderDropped = 0L,
            pendingRenderCallbacksAtExport = 0,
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
            endedMonotonicMs = 18_500L,
            endReason = "session_closed",
            networkMediums = listOf("USB_TETHERING_IP:10.118.125.80"),
            decoderStats = decStats,
            blankSnapshot = blankSnap,
            coreTelemetryJson = "{\"frames_delivered\":900}",
        )

        assertEquals(896L, report.framesReleasedToSurface)
        assertEquals(895L, report.framesConfirmedRendered)
        assertEquals(52_000L, report.cumulativeFramesReleased)
        assertEquals(17_500L, report.sessionLifecycleDurationMs)
        assertEquals(2_000L, report.listenAndPairDurationMs)
        assertEquals(15_000L, report.streamingDurationMs)
        assertEquals(0, report.decoderPendingAtShutdown)

        val reportId2 = SessionMetricsTracker.generateReportId(4L)
        assertNotEquals(report.reportId, reportId2)

        val json = RxReportJsonSerializer.toJson(report)
        assertTrue(json.contains("\"attempt_id\": \"FB-04-test\""))
        assertTrue(json.contains("\"listen_and_pair_duration_ms\": 2000"))
        assertTrue(json.contains("\"streaming_duration_ms\": 15000"))
        assertTrue(json.contains("\"latency_sampling_methodology\": \"sliding_circular_window_4096_nearest_rank_percentiles\""))
        assertTrue(json.contains("\"mediacodec_submit_to_confirmed_render\":"))
        assertTrue(json.contains("\"surface_to_frame_rendered_confirm\":"))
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

    @Test
    fun rapidStopStartSerializesWorkersAndProtectsNewGenerationState() = runBlocking<Unit> {
        val coordinator = SessionLifecycleCoordinator()
        val oldFinallyStarted = CompletableDeferred<Unit>()
        val allowOldFinallyFinish = CompletableDeferred<Unit>()
        val events = mutableListOf<String>()

        coordinator.launchStartSerialized(
            scope = this,
            dispatcher = Dispatchers.Default,
            onImmediateInterruptOld = {},
        ) { gen1 ->
            try {
                events.add("start:$gen1")
                delay(5_000L)
            } finally {
                oldFinallyStarted.complete(Unit)
                allowOldFinallyFinish.await()
                if (coordinator.isCurrentGeneration(gen1)) {
                    events.add("old_wiped_state:$gen1")
                } else {
                    events.add("old_finally_gated:$gen1")
                }
            }
        }
        delay(50L)
        allowOldFinallyFinish.complete(Unit)
        val gen2 = coordinator.restartSerialized(
            scope = this,
            dispatcher = Dispatchers.Default,
            onImmediateInterruptOld = { events.add("interrupt_old") },
        ) { gen ->
            events.add("start:$gen")
            assertTrue(coordinator.isCurrentGeneration(gen))
        }
        delay(80L)
        assertTrue(events.contains("old_finally_gated:1"))
        assertFalse(events.any { it.startsWith("old_wiped_state:") })
        assertTrue(events.contains("start:$gen2"))

        // Also verify non-suspending requestStopAsync -> immediate launchStartSerialized never cancels the new start.
        val startedAsync = CompletableDeferred<Long>()
        coordinator.requestStopAsync(
            scope = this,
            dispatcher = Dispatchers.Default,
            onImmediateInterrupt = {},
        )
        coordinator.launchStartSerialized(
            scope = this,
            dispatcher = Dispatchers.Default,
            onImmediateInterruptOld = {},
        ) { gen ->
            startedAsync.complete(gen)
            delay(500L)
        }
        val gen3 = startedAsync.await()
        assertTrue(coordinator.isCurrentGeneration(gen3))
        coordinator.stopAndJoin()
    }

    @Test
    fun frameRenderCorrelatorRejectsStaleCodecSessionAndDuplicates() {
        val correlator = FrameRenderCorrelator(maxPending = 8)
        correlator.beginSession(sessionGeneration = 1L)
        val codec1 = correlator.nextCodecInstance()

        correlator.recordReleasedToSurface(
            presentationTimeUs = 1000L,
            codecInstanceSeq = codec1,
            sessionGeneration = 1L,
            submitStartNs = 10_000L,
            releaseStartNs = 20_000L,
        )
        // Exact match confirms once.
        val ok = correlator.onCallback(codec1, 1L, 1000L, 35_000L)
        assertTrue(ok.confirmed)
        assertEquals(15L, ok.surfaceToConfirmUs)
        assertEquals(25L, ok.submitToConfirmUs)

        // Duplicate PTS rejected.
        val dup = correlator.onCallback(codec1, 1L, 1000L, 40_000L)
        assertFalse(dup.confirmed)

        // Old codec instance / new session generation rejected as stale.
        val codec2 = correlator.nextCodecInstance()
        correlator.recordReleasedToSurface(2000L, codec2, 1L, 50_000L, 60_000L)
        assertFalse(correlator.onCallback(codec1, 1L, 2000L, 70_000L).confirmed)
        assertFalse(correlator.onCallback(codec2, 99L, 2000L, 70_000L).confirmed)

        // Matching codec2 drains cleanly to 0 pending.
        assertTrue(correlator.onCallback(codec2, 1L, 2000L, 80_000L).confirmed)
        assertEquals(0, correlator.awaitPending(50L))

        val snap = correlator.snapshot()
        assertEquals(2L, snap.confirmedCount)
        assertEquals(1L, snap.duplicateCount)
        assertEquals(2L, snap.staleOrUncorrelatedCount)
    }

    @Test
    fun decoderGenerationGuardIgnoresStaleCloseAndSurvivesSurfaceRecreation() {
        val decoder = HardwareVideoDecoder(allowSoftwareFallback = false)
        decoder.beginSession(sessionGeneration = 10L)
        decoder.onSurfaceDestroyed()
        assertFalse(decoder.snapshot().surfaceAttached)
        // Closing stale generation 9 must be a no-op; closing active generation 10 succeeds.
        decoder.onSessionClosed(sessionGeneration = 9L)
        decoder.onSessionClosed(sessionGeneration = 10L)
        assertEquals(0, decoder.snapshot().framesPendingInDecoder)
        decoder.release()
    }
}
