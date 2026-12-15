// SPDX-License-Identifier: Apache-2.0
package dev.lumabridge.receiver

import android.os.Bundle
import android.view.SurfaceHolder
import android.view.SurfaceView
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.viewModels
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.WindowInsetsControllerCompat
import uniffi.lumabridge_ffi.AndroidTransportKind

class MainActivity : ComponentActivity() {
    private val viewModel: ReceiverViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        setContent {
            MaterialTheme {
                Surface(modifier = Modifier.fillMaxSize()) {
                    ReceiverScreen(
                        viewModel = viewModel,
                        onToggleFullscreen = { enabled -> setImmersiveFullscreen(enabled) },
                    )
                }
            }
        }
    }

    private fun setImmersiveFullscreen(enabled: Boolean) {
        WindowCompat.setDecorFitsSystemWindows(window, !enabled)
        val controller = WindowInsetsControllerCompat(window, window.decorView)
        if (enabled) {
            controller.hide(WindowInsetsCompat.Type.systemBars())
            controller.systemBarsBehavior =
                WindowInsetsControllerCompat.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE
        } else {
            controller.show(WindowInsetsCompat.Type.systemBars())
        }
    }
}

@Composable
fun ReceiverScreen(
    viewModel: ReceiverViewModel,
    onToggleFullscreen: (Boolean) -> Unit,
) {
    val state by viewModel.uiState.collectAsState()
    var fullscreen by remember { mutableStateOf(false) }

    val pendingPrompt = state.pendingPairing
    if (pendingPrompt != null) {
        AlertDialog(
            onDismissRequest = { viewModel.respondToPairing(approved = false) },
            title = { Text("Authorize LumaBridge Sender") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("Name: ${pendingPrompt.untrustedFriendlyName}")
                    Text("Device ID: ${pendingPrompt.peerDeviceIdHex.take(16)}...")
                    Text("Cert SHA-256: ${pendingPrompt.certFingerprintHex.take(24)}...")
                    Text("Verify the PIN matches on the Windows sender before approving.")
                }
            },
            confirmButton = {
                Button(onClick = { viewModel.respondToPairing(approved = true, grantViewOnly = true) }) {
                    Text("Approve (View-Only)")
                }
            },
            dismissButton = {
                TextButton(onClick = { viewModel.respondToPairing(approved = false) }) {
                    Text("Reject")
                }
            },
        )
    }

    Box(modifier = Modifier.fillMaxSize().background(Color.Black)) {
        val aspect = if (state.videoHeight > 0) {
            state.videoWidth.toFloat() / state.videoHeight.toFloat()
        } else {
            16f / 9f
        }

        AndroidView(
            modifier = Modifier
                .align(Alignment.Center)
                .fillMaxWidth()
                .aspectRatio(aspect)
                .pointerInput(Unit) {
                    detectTapGestures(
                        onDoubleTap = {
                            fullscreen = !fullscreen
                            onToggleFullscreen(fullscreen)
                        },
                    )
                },
            factory = { context ->
                SurfaceView(context).apply {
                    holder.addCallback(
                        object : SurfaceHolder.Callback {
                            override fun surfaceCreated(holder: SurfaceHolder) {
                                viewModel.onSurfaceAvailable(holder.surface)
                            }

                            override fun surfaceChanged(
                                holder: SurfaceHolder,
                                format: Int,
                                width: Int,
                                height: Int,
                            ) {
                                viewModel.onSurfaceAvailable(holder.surface)
                            }

                            override fun surfaceDestroyed(holder: SurfaceHolder) {
                                viewModel.onSurfaceDestroyed()
                            }
                        },
                    )
                }
            },
        )

        val protectedOverlayText = when (state.sessionState) {
            SessionUiState.PROTECTED_BLANK -> "Protected Content Blanked — Content Hidden"
            SessionUiState.RECOVERING_IDR -> "Recovering Stream — Awaiting IDR Keyframe"
            else -> null
        }

        if (protectedOverlayText != null) {
            Box(
                modifier = Modifier.fillMaxSize().background(Color.Black),
                contentAlignment = Alignment.Center,
            ) {
                Text(
                    text = protectedOverlayText,
                    color = Color.White,
                )
            }
        } else if (state.sessionState != SessionUiState.STREAMING) {
            val statusText = when (state.sessionState) {
                SessionUiState.IDLE -> "Idle — Tap Start to Listen"
                SessionUiState.LISTENING -> "Awaiting Sender Connection"
                SessionUiState.PAIRING_PROMPT -> "Pairing Approval Required"
                SessionUiState.RECONNECTING -> "Reconnecting Receiver Session..."
                SessionUiState.DISCONNECTED -> "Session Disconnected"
                SessionUiState.ERROR -> "Receiver Error"
                else -> state.sessionState.name
            }
            Box(
                modifier = Modifier.fillMaxSize().background(Color.Black),
                contentAlignment = Alignment.Center,
            ) {
                Text(
                    text = statusText,
                    color = Color.LightGray,
                )
            }
        }

        if (!fullscreen) {
            ControlOverlay(
                state = state,
                onTransportSelected = viewModel::updateTransport,
                onBindAddrChanged = viewModel::updateBindAddr,
                onFriendlyNameChanged = viewModel::updateFriendlyName,
                onAutoReconnectChanged = viewModel::updateAutoReconnect,
                onStart = viewModel::startReceiver,
                onStop = viewModel::stopReceiver,
                onFullscreen = {
                    fullscreen = true
                    onToggleFullscreen(true)
                },
            )
        }
    }
}

@Composable
private fun ControlOverlay(
    state: ReceiverUiState,
    onTransportSelected: (AndroidTransportKind) -> Unit,
    onBindAddrChanged: (String) -> Unit,
    onFriendlyNameChanged: (String) -> Unit,
    onAutoReconnectChanged: (Boolean) -> Unit,
    onStart: () -> Unit,
    onStop: () -> Unit,
    onFullscreen: () -> Unit,
) {
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .padding(12.dp),
    ) {
        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(
                text = "LumaBridge Android Receiver (${state.sessionState.name})",
                style = MaterialTheme.typography.titleMedium,
            )
            val netSummary = if (state.networkCandidates.isEmpty()) {
                "none"
            } else {
                state.networkCandidates.joinToString(", ") { "${it.medium.name}:${it.ipv4Address}" }
            }
            Text(
                text = "Network: $netSummary | " +
                    "Decoder: ${state.decoderStats.activeCodecName ?: "idle"} " +
                    "(HW=${state.decoderStats.isHardwareAccelerated}, " +
                    "rendered=${state.decoderStats.framesReleasedToSurface}, " +
                    "confirmed=${state.decoderStats.framesConfirmedRendered}, " +
                    "totalRel=${state.decoderStats.cumulativeFramesReleased})",
                style = MaterialTheme.typography.bodySmall,
            )
            state.endpoints?.let { ep ->
                Text(
                    text = "Pair: ${ep.pairAddr} | Op: ${ep.opAddr} | PIN: ${ep.pinAscii}",
                    style = MaterialTheme.typography.bodySmall,
                )
            }
            state.lastError?.let { err ->
                Text(
                    text = "Error: $err",
                    color = MaterialTheme.colorScheme.error,
                    style = MaterialTheme.typography.bodySmall,
                )
            }

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                AndroidTransportKind.entries.forEach { kind ->
                    FilterChip(
                        selected = state.transport == kind,
                        onClick = { onTransportSelected(kind) },
                        label = { Text(kind.name) },
                    )
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                OutlinedTextField(
                    value = state.bindAddr,
                    onValueChange = onBindAddrChanged,
                    label = { Text("Bind Addr") },
                    modifier = Modifier.weight(1f),
                    singleLine = true,
                )
                OutlinedTextField(
                    value = state.friendlyName,
                    onValueChange = onFriendlyNameChanged,
                    label = { Text("Device Name") },
                    modifier = Modifier.weight(1f),
                    singleLine = true,
                )
            }

            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Text("Auto-Reconnect")
                Switch(
                    checked = state.autoReconnect,
                    onCheckedChange = onAutoReconnectChanged,
                )
                Spacer(modifier = Modifier.weight(1f))
                if (state.sessionState == SessionUiState.IDLE ||
                    state.sessionState == SessionUiState.DISCONNECTED ||
                    state.sessionState == SessionUiState.ERROR
                ) {
                    Button(onClick = onStart) { Text("Start") }
                } else {
                    OutlinedButton(onClick = onStop) { Text("Stop") }
                }
                OutlinedButton(onClick = onFullscreen) { Text("Fullscreen") }
            }
            Spacer(modifier = Modifier.height(2.dp))
        }
    }
}
