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
}
