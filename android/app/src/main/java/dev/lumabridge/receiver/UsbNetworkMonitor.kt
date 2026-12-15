// SPDX-License-Identifier: Apache-2.0
package dev.lumabridge.receiver

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import java.net.Inet4Address
import java.net.NetworkInterface

enum class ActiveTransportMedium {
    NONE,
    WIFI,
    ETHERNET_LAN,
    USB_TETHERING_IP,
}

data class NetworkEndpointCandidate(
    val medium: ActiveTransportMedium,
    val interfaceName: String,
    val ipv4Address: String,
)

object UsbInterfaceClassifier {
    private val usbPrefixes = listOf("rndis", "usb", "ncm", "eth_usb")

    fun isUsbTetheringInterfaceName(name: String): Boolean {
        val lower = name.lowercase()
        return usbPrefixes.any { lower.startsWith(it) }
    }

    fun classifyMedium(name: String): ActiveTransportMedium {
        val lower = name.lowercase()
        return when {
            isUsbTetheringInterfaceName(lower) -> ActiveTransportMedium.USB_TETHERING_IP
            lower.startsWith("wlan") || lower.startsWith("wifi") -> ActiveTransportMedium.WIFI
            lower.startsWith("eth") || lower.startsWith("en") -> ActiveTransportMedium.ETHERNET_LAN
            else -> ActiveTransportMedium.NONE
        }
    }
}

class UsbNetworkMonitor(
    context: Context,
    private val onTopologyChanged: (List<NetworkEndpointCandidate>) -> Unit,
) {
    private val connectivityManager =
        context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager

    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) = refresh()
        override fun onLost(network: Network) = refresh()
        override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) = refresh()
    }

    fun start() {
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        connectivityManager.registerNetworkCallback(req, callback)
        refresh()
    }

    fun stop() {
        runCatching { connectivityManager.unregisterNetworkCallback(callback) }
    }

    fun refresh() {
        val candidates = mutableListOf<NetworkEndpointCandidate>()
        val ifaces = runCatching { NetworkInterface.getNetworkInterfaces()?.toList() }.getOrNull().orEmpty()
        for (iface in ifaces) {
            if (!iface.isUp || iface.isLoopback) continue
            val medium = UsbInterfaceClassifier.classifyMedium(iface.name)
            if (medium == ActiveTransportMedium.NONE) continue
            for (addr in iface.inetAddresses.toList()) {
                if (addr is Inet4Address && !addr.isLoopbackAddress) {
                    candidates += NetworkEndpointCandidate(
                        medium = medium,
                        interfaceName = iface.name,
                        ipv4Address = addr.hostAddress ?: continue,
                    )
                }
            }
        }
        onTopologyChanged(candidates.sortedBy { it.medium.ordinal })
    }
}
