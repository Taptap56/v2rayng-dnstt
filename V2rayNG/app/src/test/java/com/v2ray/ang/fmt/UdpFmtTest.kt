package com.v2ray.ang.fmt

import com.v2ray.ang.AppConfig
import com.v2ray.ang.enums.EConfigType
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/** Udp entry link (udp://...?engine=mkcp|zivpn|hysteria). */
class UdpFmtTest {

    private fun roundTrip(link: String) =
        UdpFmt.parse("udp://" + UdpFmt.toUri(UdpFmt.parse(link)))

    @Test
    fun mkcpRoundTrip() {
        val profile = UdpFmt.parse(
            "udp://11111111-2222-3333-4444-555555555555@example.com:36712" +
                "?engine=mkcp&seed=abc123&mtu=1250&tti=20#udp-mkcp"
        )
        assertEquals(EConfigType.UDP, profile.configType)
        assertEquals(AppConfig.UDP_ENGINE_MKCP, profile.udpEngine)
        assertEquals("11111111-2222-3333-4444-555555555555", profile.password)
        assertEquals("kcp", profile.network)
        assertEquals("", profile.security)
        assertEquals("abc123", profile.seed)
        assertEquals(1250, profile.kcpMtu)
        assertEquals(20, profile.kcpTti)

        val again = roundTrip(
            "udp://11111111-2222-3333-4444-555555555555@example.com:36712" +
                "?engine=mkcp&seed=abc123&mtu=1250&tti=20#udp-mkcp"
        )
        assertEquals(profile.udpEngine, again.udpEngine)
        assertEquals(profile.password, again.password)
        assertEquals(profile.server, again.server)
        assertEquals(profile.serverPort, again.serverPort)
        assertEquals(profile.seed, again.seed)
        assertEquals(profile.kcpMtu, again.kcpMtu)
        assertEquals(profile.kcpTti, again.kcpTti)
        assertEquals(profile.remarks, again.remarks)
    }

    @Test
    fun zivpnRoundTrip() {
        val link = "udp://secret@example.com:6000?engine=zivpn" +
            "&obfs=salamander&obfs-password=obfspw&mport=6000-19999" +
            "&sni=example.com&insecure=1#udp-zivpn"
        val profile = UdpFmt.parse(link)
        assertEquals(AppConfig.UDP_ENGINE_ZIVPN, profile.udpEngine)
        assertEquals("hysteria", profile.network)
        assertEquals(AppConfig.TLS, profile.security)
        assertEquals("obfspw", profile.obfsPassword)
        assertEquals("6000-19999", profile.portHopping)
        assertEquals(true, profile.insecure)

        val again = roundTrip(link)
        assertEquals(profile.udpEngine, again.udpEngine)
        assertEquals(profile.password, again.password)
        assertEquals(profile.obfsPassword, again.obfsPassword)
        assertEquals(profile.portHopping, again.portHopping)
        assertEquals(profile.sni, again.sni)
        assertEquals(profile.insecure, again.insecure)
        assertTrue(UdpFmt.toUri(profile).contains("engine=zivpn"))
    }

    @Test
    fun hysteriaRoundTrip() {
        val link = "udp://secret@example.com:443?engine=hysteria" +
            "&obfs=salamander&obfs-password=obfspw&mport=20000-30000" +
            "&hop-interval=30&up=50%20mbps&down=100%20mbps" +
            "&sni=example.org&insecure=0#udp-hy"
        val profile = UdpFmt.parse(link)
        assertEquals(AppConfig.UDP_ENGINE_HYSTERIA, profile.udpEngine)
        assertEquals("30", profile.portHoppingInterval)
        assertEquals("50 mbps", profile.bandwidthUp)
        assertEquals("100 mbps", profile.bandwidthDown)
        assertEquals(false, profile.insecure)

        val again = roundTrip(link)
        assertEquals(profile.udpEngine, again.udpEngine)
        assertEquals(profile.portHopping, again.portHopping)
        assertEquals(profile.portHoppingInterval, again.portHoppingInterval)
        assertEquals(profile.bandwidthUp, again.bandwidthUp)
        assertEquals(profile.bandwidthDown, again.bandwidthDown)
        assertEquals(profile.sni, again.sni)
    }

    @Test
    fun hysteriaDnsttRoundTrip() {
        val fp = "1c2f145e83f88c4c5c68748dd02800e269a3c49ae20f33eb8813854b188d6539"
        val link = "udp://secret@example.com:36713?engine=hysteria" +
            "&obfs=salamander&obfs-password=<redacted>" +
            "&sni=udp.example.com&pinSHA256=$fp" +
            "&slowdns_enabled=1&slowdns_ns=mdns2.example.com" +
            "&slowdns_pubkey=" + "ab".repeat(32) +
            "&slowdns_resolver=203.0.113.10%3A53&slowdns_type=th" +
            "&slowdns_kcp_window=8192" +
            "&slowdns_tuning=edns%3D1800%3Bmtu%3D1800%3Bsessions%3D10" +
            "&relay_uuid=11111111-2222-3333-4444-555555555555" +
            "&relay_port=5656#udp-hy-dnstt"
        val profile = UdpFmt.parse(link)
        assertEquals(true, profile.dnsttEnabled)
        assertEquals("mdns2.example.com", profile.dnsttNS)
        assertEquals("1ft2", profile.dnsttRecordType)
        assertEquals(8192, profile.dnsttKcpWindow)
        assertEquals("edns=1800;mtu=1800;sessions=10", profile.dnsttTuning)
        assertEquals(
            "11111111-2222-3333-4444-555555555555", profile.udpDnsttRelayUuid
        )
        assertEquals(5656, profile.udpDnsttRelayPort)
        assertTrue(profile.isUdpDnstt())

        val uri = UdpFmt.toUri(profile)
        assertTrue(uri.contains("slowdns_type=th"), uri)
        assertTrue(uri.contains("relay_uuid=11111111"), uri)
        assertTrue(!uri.contains("insecure"), uri)
        val again = roundTrip(link)
        assertEquals(profile.dnsttNS, again.dnsttNS)
        assertEquals(profile.dnsttPubkey, again.dnsttPubkey)
        assertEquals(profile.dnsttResolver, again.dnsttResolver)
        assertEquals(profile.dnsttRecordType, again.dnsttRecordType)
        assertEquals(profile.dnsttKcpWindow, again.dnsttKcpWindow)
        assertEquals(profile.dnsttTuning, again.dnsttTuning)
        assertEquals(profile.udpDnsttRelayUuid, again.udpDnsttRelayUuid)
        assertEquals(profile.udpDnsttRelayPort, again.udpDnsttRelayPort)
        assertEquals(profile.pinnedCA256, again.pinnedCA256)
        assertTrue(again.isUdpDnstt())
    }

    @Test
    fun plainHysteriaLinkHasNoSlowdns() {
        val profile = UdpFmt.parse(
            "udp://secret@example.com:36713?engine=hysteria&sni=udp.example.com#x"
        )
        assertNull(profile.dnsttEnabled)
        assertTrue(!profile.isUdpDnstt())
        assertTrue(!UdpFmt.toUri(profile).contains("slowdns"))
    }

    @Test
    fun missingOrUnknownEngineDefaultsToMkcp() {
        assertEquals(
            AppConfig.UDP_ENGINE_MKCP,
            UdpFmt.parse("udp://uuid@example.com:36712#x").udpEngine
        )
        assertEquals(
            AppConfig.UDP_ENGINE_MKCP,
            UdpFmt.parse("udp://uuid@example.com:36712?engine=unknown#x").udpEngine
        )
        assertNull(UdpFmt.parse("udp://uuid@example.com:36712#x").seed)
    }

    @Test
    fun pinnedFingerprintDropsInsecure() {
        val fp = "1c2f145e83f88c4c5c68748dd02800e269a3c49ae20f33eb8813854b188d6539"
        val link = "udp://secret@example.com:36714?engine=zivpn" +
            "&sni=udp.example.com&insecure=1&pinSHA256=$fp#udp-zivpn"
        val profile = UdpFmt.parse(link)
        assertEquals(fp, profile.pinnedCA256)
        assertEquals(false, profile.insecure)
        val uri = UdpFmt.toUri(profile)
        assertTrue(uri.contains("pinSHA256=$fp"))
        assertTrue(!uri.contains("insecure"))
    }

    @Test
    fun wireguardRoundTrip() {
        val link = "udp://x@example.com:36715?engine=wireguard" +
            "&secretKey=SK&publicKey=PK&preSharedKey=PSK" +
            "&address=10.7.0.2%2F32&wgmtu=1280#udp-wg"
        val profile = UdpFmt.parse(link)
        assertEquals(AppConfig.UDP_ENGINE_WIREGUARD, profile.udpEngine)
        assertEquals("SK", profile.secretKey)
        assertEquals("PK", profile.publicKey)
        assertEquals("10.7.0.2/32", profile.localAddress)
        assertEquals(1280, profile.mtu)
        val again = roundTrip(link)
        assertEquals(profile.secretKey, again.secretKey)
        assertEquals(profile.publicKey, again.publicKey)
        assertEquals(profile.localAddress, again.localAddress)
    }
}
