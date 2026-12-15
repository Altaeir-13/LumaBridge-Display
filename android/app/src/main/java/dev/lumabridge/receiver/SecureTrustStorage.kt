// SPDX-License-Identifier: Apache-2.0
package dev.lumabridge.receiver

import android.content.Context
import android.content.SharedPreferences

data class TrustedPeerRecord(
    val peerDeviceIdHex: String,
    val certFingerprintHex: String,
    val friendlyName: String,
    val viewOnly: Boolean,
    val approvedAtEpochMs: Long,
)

/**
 * Local trust-store record keeping for explicit user-approved pairing decisions.
 * Transport authentication, pinning, and session enforcement remain in Rust core;
 * this store persists user consent metadata across app restarts.
 */
class SecureTrustStorage(private val prefs: SharedPreferences) {
    constructor(context: Context) : this(
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE),
    )

    fun saveApprovedPeer(record: TrustedPeerRecord) {
        val key = keyFor(record.peerDeviceIdHex)
        val encoded = listOf(
            record.peerDeviceIdHex,
            record.certFingerprintHex,
            record.friendlyName.replace("|", "_"),
            record.viewOnly.toString(),
            record.approvedAtEpochMs.toString(),
        ).joinToString("|")
        prefs.edit().putString(key, encoded).apply()
    }

    fun findPeer(peerDeviceIdHex: String): TrustedPeerRecord? {
        val raw = prefs.getString(keyFor(peerDeviceIdHex), null) ?: return null
        val parts = raw.split("|")
        if (parts.size != 5) return null
        return TrustedPeerRecord(
            peerDeviceIdHex = parts[0],
            certFingerprintHex = parts[1],
            friendlyName = parts[2],
            viewOnly = parts[3].toBooleanStrictOrNull() ?: true,
            approvedAtEpochMs = parts[4].toLongOrNull() ?: 0L,
        )
    }

    fun isFingerprintTrusted(peerDeviceIdHex: String, certFingerprintHex: String): Boolean {
        val existing = findPeer(peerDeviceIdHex) ?: return false
        return existing.certFingerprintHex.equals(certFingerprintHex, ignoreCase = true)
    }

    fun revokePeer(peerDeviceIdHex: String) {
        prefs.edit().remove(keyFor(peerDeviceIdHex)).apply()
    }

    fun listPeers(): List<TrustedPeerRecord> {
        return prefs.all.keys
            .filter { it.startsWith(KEY_PREFIX) }
            .mapNotNull { key ->
                val id = key.removePrefix(KEY_PREFIX)
                findPeer(id)
            }
    }

    private fun keyFor(peerDeviceIdHex: String): String = "$KEY_PREFIX${peerDeviceIdHex.lowercase()}"

    companion object {
        private const val PREFS_NAME = "lumabridge_trusted_peers"
        private const val KEY_PREFIX = "peer_"
    }
}
