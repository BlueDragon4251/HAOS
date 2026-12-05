package at.haos.mobile

import java.net.Inet4Address
import java.net.InetAddress
import org.junit.Assert.*
import org.junit.Test

class WakeOnLanTest {
    @Test fun magicPacketIsSixFFsAndSixteenExactMacRepetitions() {
        val mac = byteArrayOf(0x02, 0x11, 0x22, 0x33, 0x44, 0x55)
        val packet = WakeOnLan.packet("02:11:22:33:44:55")
        assertEquals(102, packet.size)
        assertTrue(packet.take(6).all { it == 0xff.toByte() })
        for (copy in 0 until 16)
            assertArrayEquals(mac, packet.copyOfRange(6 + 6 * copy, 12 + 6 * copy))
        assertArrayEquals(mac, WakeOnLan.parseMac("02-11-22-33-44-55"))
    }

    @Test fun malformedMulticastAndNullMacsAreDenied() {
        for (mac in listOf("01:11:22:33:44:55", "ff:ff:ff:ff:ff:ff",
            "00:00:00:00:00:00", "02:11:22:33:44", "02:11:22:33:44:gg",
            "02:11:22:33:44:55:66", "02:11:22:33:44:55\nhello")) {
            assertThrows(IllegalArgumentException::class.java) { WakeOnLan.packet(mac) }
        }
    }

    @Test fun broadcastFollowsLocalAddressAndPrefix() {
        assertEquals("10.11.20.255", WakeOnLan.broadcastFor(ip(10,11,20,42), 24).hostAddress)
        assertEquals("10.11.21.255", WakeOnLan.broadcastFor(ip(10,11,21,42), 24).hostAddress)
        assertEquals("10.11.21.255", WakeOnLan.broadcastFor(ip(10,11,20,42), 23).hostAddress)
        assertEquals("10.11.20.127", WakeOnLan.broadcastFor(ip(10,11,20,88), 26).hostAddress)
    }

    @Test fun ambiguousOrNonPrivateBroadcastsAreDenied() {
        for ((addr, prefix) in listOf(
            ip(8,8,8,8) to 24, ip(100,64,5,120) to 24, ip(169,254,5,120) to 24,
            ip(192,168,0,42) to 15, ip(10,11,20,42) to 31, ip(10,11,20,0) to 24,
            ip(10,11,20,255) to 24
        )) assertThrows(IllegalArgumentException::class.java) { WakeOnLan.broadcastFor(addr, prefix) }
    }

    private fun ip(vararg octets: Int): Inet4Address =
        InetAddress.getByAddress(octets.map { it.toByte() }.toByteArray()) as Inet4Address
}
