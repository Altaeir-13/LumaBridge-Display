// SPDX-License-Identifier: Apache-2.0
package dev.lumabridge.receiver

import android.app.Application
import android.view.Surface
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull
import uniffi.lumabridge_ffi.AndroidMediaEventKind
import uniffi.lumabridge_ffi.AndroidPairingApprovalHandler
import uniffi.lumabridge_ffi.AndroidPairingDecision
import uniffi.lumabridge_ffi.AndroidPairingPrompt
import uniffi.lumabridge_ffi.AndroidReceiverConfig
import uniffi.lumabridge_ffi.AndroidReceiverEndpoints
import uniffi.lumabridge_ffi.AndroidReceiverSession
import uniffi.lumabridge_ffi.AndroidTransportKind
import uniffi.lumabridge_ffi.FfiPocCodec

enum class SessionUiState {
    IDLE,
    LISTENING,
    PAIRING_PROMPT,
    STREAMING,
    PROTECTED_BLANK,
    RECONNECTING,
    ERROR,
}

data class ReceiverUiState(
    val sessionState: SessionUiState = SessionUiState.IDLE,
    val transport: AndroidTransportKind = AndroidTransportKind.QUIC_DATAGRAM,
    val bindAddr: String = "0.0.0.0:0",
    val friendlyName: String = "LumaBridge Android",
    val autoReconnect: Boolean = true,
    val reconnectDelayMs: Long = 1500L,
    val endpoints: AndroidReceiverEndpoints? = null,
    val pendingPairing: AndroidPairingPrompt? = null,
    val networkCandidates: List<NetworkEndpointCandidate> = emptyList(),
    val decoderStats: DecoderStatsSnapshot = DecoderStatsSnapshot(
        activeCodecName = null,
        codecKind = null,
        isHardwareAccelerated = false,
        isSoftwareFallback = false,
        configuredWidth = 0,
        configuredHeight = 0,
        framesSubmitted = 0L,
        framesRendered = 0L,
        decodeErrors = 0L,
        reconfigurations = 0L,
        surfaceSwaps = 0L,
    ),
    val blankState: ProtectedBlankState = ProtectedBlankState.NORMAL,
    val videoWidth: Int = 1920,
    val videoHeight: Int = 1080,
    val lastError: String? = null,
    val telemetryJson: String? = null,
)

class ReceiverViewModel(application: Application) : AndroidViewModel(application) {
    private val trustStorage = SecureTrustStorage(application)
    private val blankRecovery = ProtectedBlankRecovery()
    private val decoder = HardwareVideoDecoder(allowSoftwareFallback = false)
    private val networkMonitor = UsbNetworkMonitor(application) { candidates ->
        _uiState.update { it.copy(networkCandidates = candidates) }
    }

    private val _uiState = MutableStateFlow(ReceiverUiState())
    val uiState: StateFlow<ReceiverUiState> = _uiState.asStateFlow()

    @Volatile
    private var currentSurface: Surface? = null
    @Volatile
    private var activeSession: AndroidReceiverSession? = null
    @Volatile
    private var userStopped: Boolean = false
    @Volatile
    private var pendingDecisionDeferred: CompletableDeferred<AndroidPairingDecision>? = null
    private var workerJob: Job? = null

    init {
        networkMonitor.start()
    }

    fun updateTransport(transport: AndroidTransportKind) {
        _uiState.update { it.copy(transport = transport) }
    }

    fun updateBindAddr(addr: String) {
        _uiState.update { it.copy(bindAddr = addr) }
    }

    fun updateFriendlyName(name: String) {
        _uiState.update { it.copy(friendlyName = name) }
    }

    fun updateAutoReconnect(enabled: Boolean) {
        _uiState.update { it.copy(autoReconnect = enabled) }
    }

    fun onSurfaceAvailable(surface: Surface) {
        currentSurface = surface
        decoder.onSurfaceAvailable(surface)
        _uiState.update { it.copy(decoderStats = decoder.snapshot()) }
    }

    fun onSurfaceDestroyed() {
        currentSurface = null
        decoder.onSurfaceDestroyed()
        _uiState.update { it.copy(decoderStats = decoder.snapshot()) }
    }

    fun startReceiver() {
        if (workerJob?.isActive == true) return
        userStopped = false
        workerJob = viewModelScope.launch(Dispatchers.IO) {
            runSessionLoop()
        }
    }

    fun stopReceiver() {
        userStopped = true
        pendingDecisionDeferred?.cancel()
        pendingDecisionDeferred = null
        workerJob?.cancel()
        workerJob = null
        teardownSessionOnly()
        _uiState.update {
            it.copy(
                sessionState = SessionUiState.IDLE,
                endpoints = null,
                pendingPairing = null,
            )
        }
    }

    fun respondToPairing(approved: Boolean, grantViewOnly: Boolean = true) {
        val prompt = _uiState.value.pendingPairing ?: return
        val deferred = pendingDecisionDeferred ?: return
        if (approved) {
            trustStorage.saveApprovedPeer(
                TrustedPeerRecord(
                    peerDeviceIdHex = prompt.peerDeviceIdHex,
                    certFingerprintHex = prompt.certFingerprintHex,
                    friendlyName = prompt.untrustedFriendlyName,
                    viewOnly = grantViewOnly,
                    approvedAtEpochMs = System.currentTimeMillis(),
                ),
            )
        }
        _uiState.update { it.copy(pendingPairing = null) }
        deferred.complete(
            AndroidPairingDecision(
                pairingAttemptId = prompt.pairingAttemptId,
                peerDeviceIdHex = prompt.peerDeviceIdHex,
                approved = approved,
                grantViewOnly = grantViewOnly,
            ),
        )
    }

    private suspend fun runSessionLoop() {
        while (viewModelScope.isActive && !userStopped) {
            val snapshot = _uiState.value
            val config = AndroidReceiverConfig(
                friendlyName = snapshot.friendlyName.ifBlank { "LumaBridge Android" },
                transport = snapshot.transport,
                bindAddr = snapshot.bindAddr.ifBlank { "0.0.0.0:0" },
                width = snapshot.videoWidth.toUShort(),
                height = snapshot.videoHeight.toUShort(),
                fps = 60u,
                enableMdns = true,
                heartbeatTimeoutMs = 5000u,
            )

            val approvalHandler = object : AndroidPairingApprovalHandler {
                override fun requestApproval(prompt: AndroidPairingPrompt): AndroidPairingDecision {
                    val deferred = CompletableDeferred<AndroidPairingDecision>()
                    pendingDecisionDeferred = deferred
                    _uiState.update {
                        it.copy(
                            sessionState = SessionUiState.PAIRING_PROMPT,
                            pendingPairing = prompt,
                        )
                    }
                    val result = runBlocking {
                        withTimeoutOrNull(60_000L) {
                            deferred.await()
                        }
                    }
                    pendingDecisionDeferred = null
                    _uiState.update { it.copy(pendingPairing = null) }
                    return result ?: AndroidPairingDecision(
                        pairingAttemptId = prompt.pairingAttemptId,
                        peerDeviceIdHex = prompt.peerDeviceIdHex,
                        approved = false,
                        grantViewOnly = true,
                    )
                }
            }

            try {
                val session = AndroidReceiverSession(config, approvalHandler)
                activeSession = session
                val endpoints = session.endpoints()
                _uiState.update {
                    it.copy(
                        sessionState = SessionUiState.LISTENING,
                        endpoints = endpoints,
                        lastError = null,
                    )
                }

                pollSessionEvents(session)
            } catch (t: Throwable) {
                _uiState.update {
                    it.copy(
                        sessionState = SessionUiState.ERROR,
                        lastError = t.message ?: t::class.java.simpleName,
                    )
                }
            } finally {
                teardownSessionOnly()
            }

            if (userStopped || !_uiState.value.autoReconnect) {
                break
            }
            _uiState.update { it.copy(sessionState = SessionUiState.RECONNECTING, endpoints = null) }
            delay(_uiState.value.reconnectDelayMs)
        }
    }

    private fun pollSessionEvents(session: AndroidReceiverSession) {
        var telemetryTick = 0
        while (viewModelScope.isActive && !userStopped) {
            val event = session.pollEvent(25u)
            when (event.kind) {
                AndroidMediaEventKind.NONE -> {
                    telemetryTick++
                    if (telemetryTick % 40 == 0) {
                        val json = runCatching { session.exportTelemetryJson() }.getOrNull()
                        _uiState.update {
                            it.copy(
                                telemetryJson = json,
                                decoderStats = decoder.snapshot(),
                                blankState = blankRecovery.state,
                            )
                        }
                    }
                }
                AndroidMediaEventKind.PROTECTED_BLANK -> {
                    blankRecovery.onProtectedBlank()
                    decoder.flush()
                    _uiState.update {
                        it.copy(
                            sessionState = SessionUiState.PROTECTED_BLANK,
                            blankState = blankRecovery.state,
                        )
                    }
                }
                AndroidMediaEventKind.VIDEO_FRAME -> {
                    handleVideoFrame(session, event)
                }
                AndroidMediaEventKind.SESSION_CLOSED -> {
                    val json = runCatching { session.exportTelemetryJson() }.getOrNull()
                    _uiState.update { it.copy(telemetryJson = json) }
                    return
                }
            }
        }
    }

    private fun handleVideoFrame(
        session: AndroidReceiverSession,
        event: uniffi.lumabridge_ffi.AndroidMediaEvent,
    ) {
        val action = blankRecovery.evaluateIncomingPacket(
            isKeyframe = event.isKeyframe,
            gopId = event.gopId.toInt(),
        )
        when (action) {
            PacketGateAction.DROP_POST_BLANK_NON_IDR -> return
            PacketGateAction.FLUSH_AND_DROP_GOP_MISMATCH -> {
                decoder.flush()
                return
            }
            PacketGateAction.FLUSH_AND_SUBMIT_KEYFRAME -> {
                decoder.flush()
            }
            PacketGateAction.SUBMIT_TO_DECODER -> Unit
        }

        val kind = when (event.codec) {
            FfiPocCodec.H264_ANNEX_B -> VideoCodecKind.H264
            FfiPocCodec.HEVC_ANNEX_B -> VideoCodecKind.HEVC
            else -> throw IllegalArgumentException("Unsupported codec ${event.codec} in Android M3.4")
        }
        val state = _uiState.value
        try {
            val ready = decoder.ensureConfigured(
                kind = kind,
                width = state.videoWidth,
                height = state.videoHeight,
                surface = currentSurface,
            )
            if (!ready) {
                return
            }
            var framesProduced = 0
            val submitted = decoder.submitAccessUnit(
                payload = event.payload,
                presentationTimeUs = event.captureTsUs.toLong(),
                isKeyframe = event.isKeyframe,
            ) { decodeUs, presentUs, presentMeasured ->
                if (presentMeasured) {
                    framesProduced++
                }
                session.recordFrameTiming(
                    decodeUs = decodeUs.toULong(),
                    presentUs = presentUs.toULong(),
                    presentMeasured = presentMeasured,
                )
            }
            if (blankRecovery.onPacketDecoded(
                    isKeyframe = event.isKeyframe,
                    gopId = event.gopId.toInt(),
                    decodeOk = submitted,
                    framesProduced = framesProduced,
                )
            ) {
                decoder.flush()
            }
            if (submitted) {
                val nextUiState = if (blankRecovery.state == ProtectedBlankState.NORMAL) {
                    SessionUiState.STREAMING
                } else {
                    SessionUiState.PROTECTED_BLANK
                }
                _uiState.update {
                    it.copy(
                        sessionState = nextUiState,
                        blankState = blankRecovery.state,
                        decoderStats = decoder.snapshot(),
                    )
                }
            }
        } catch (t: Throwable) {
            _uiState.update {
                it.copy(
                    sessionState = SessionUiState.ERROR,
                    lastError = t.message ?: "Decoder error",
                    decoderStats = decoder.snapshot(),
                )
            }
        }
    }

    private fun teardownSessionOnly() {
        val existing = activeSession
        activeSession = null
        if (existing != null) {
            runCatching { existing.stop() }
            runCatching { existing.close() }
        }
    }

    override fun onCleared() {
        stopReceiver()
        decoder.release()
        networkMonitor.stop()
        super.onCleared()
    }
}
