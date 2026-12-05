package at.haos.mobile

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.Inet4Address
import java.net.InetSocketAddress

/**
 * Sends a standard Wake-on-LAN magic packet on the user's own LAN.
 *
 * Sending a UDP datagram does NOT prove that the PC woke up. The PC must support
 * WoL in firmware/driver and remain supplied with standby power. This is not
 * remote wake from cellular networks, and never contacts a cloud relay.
 */
object WakeOnLan {
    fun parseMac(mac: String): ByteArray {
        val normalized = mac.trim()
        require(Regex("(?i)^[0-9a-f]{2}([:-][0-9a-f]{2}){5}$").matches(normalized)) {
            "MAC-Adresse im Format AA:BB:CC:DD:EE:FF eingeben."
        }
        val groups = normalized.split(':', '-')
        return ByteArray(6) { groups[it].toInt(16).toByte() }.also {
            // Broadcast and multicast source addresses cannot be valid WoL NIC targets.
            require((it[0].toInt() and 1) == 0) { "Ungültige Multicast-/Broadcast-MAC." }
            require(it.any { b -> b.toInt() != 0 }) { "Die Null-MAC ist kein Gerät." }
        }
    }

    fun packet(mac: String): ByteArray {
        val address = parseMac(mac)
        return ByteArray(6 + 16 * 6).also { packet ->
            for (i in 0 until 6) packet[i] = 0xff.toByte()
            for (i in 0 until 16) address.copyInto(packet, 6 + i * 6)
        }
    }

    fun broadcastFor(address: Inet4Address, prefix: Int): InetAddress {
        val octets = address.address.map { it.toInt() and 255 }
        val privatePrefix = when {
            octets[0] == 10 -> 8
            octets[0] == 172 && octets[1] in 16..31 -> 12
            octets[0] == 192 && octets[1] == 168 -> 16
            else -> 33
        }
        require(prefix >= privatePrefix && prefix <= 30) { "Kein privates IPv4-LAN mit Broadcast erkannt." }
        val ip = octets.fold(0L) { acc, part -> (acc shl 8) or part.toLong() }
        val hostMask = (1L shl (32 - prefix)) - 1
        require((ip and hostMask) != 0L && (ip and hostMask) != hostMask) { "Ungültige lokale IPv4-Adresse." }
        val broadcast = ip or hostMask
        return InetAddress.getByAddress(ByteArray(4) { (broadcast ushr (24 - 8 * it)).toByte() })
    }

    suspend fun send(context: Context, mac: String) = withContext(Dispatchers.IO) {
        val payload = packet(mac)
        val manager = context.getSystemService(ConnectivityManager::class.java)
        val network = manager?.activeNetwork
        val caps = network?.let { manager?.getNetworkCapabilities(it) }
        require(network != null && caps != null &&
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
            (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
                caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET))) {
            "Lokales Einschalten benötigt das aktive WLAN oder Ethernet ohne VPN. Für Fernstart ist ein lokaler Sender am Ziel nötig."
        }
        val ipv4 = manager?.getLinkProperties(network)?.linkAddresses.orEmpty()
            .mapNotNull { link ->
                val source = link.address as? Inet4Address ?: return@mapNotNull null
                runCatching { source to broadcastFor(source, link.prefixLength) }.getOrNull()
            }.distinct().singleOrNull()
        requireNotNull(ipv4) { "Keine eindeutige private IPv4-Adresse im aktiven LAN gefunden." }
        DatagramSocket(null).use { socket ->
            network.bindSocket(socket)
            socket.bind(InetSocketAddress(ipv4.first, 0))
            socket.broadcast = true
            socket.send(DatagramPacket(payload, payload.size, ipv4.second, 9))
        }
    }
}
