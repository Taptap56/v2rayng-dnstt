package com.v2ray.ang.fmt

import com.v2ray.ang.AppConfig
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import java.net.URI

class Hysteria2FmtTest {

    @Test
    fun hysteria2WithoutPortUses443() {
        val profile = Hysteria2Fmt.parse("hysteria2://test@example.com/")

        assertEquals("example.com", profile.server)
        assertEquals("443", profile.serverPort)
    }

    @Test
    fun hy2WithoutPortUses443() {
        val profile = Hysteria2Fmt.parse("hy2://test@example.com/")

        assertEquals("example.com", profile.server)
        assertEquals("443", profile.serverPort)
    }

    @Test
    fun uriWithoutCredentialsUses443() {
        val profile = Hysteria2Fmt.parse("hysteria2://example.com/")

        assertEquals("example.com", profile.server)
        assertEquals("443", profile.serverPort)
    }

    @Test
    fun omittedPortPreservesTlsParameters() {
        val profile = Hysteria2Fmt.parse(
            "hy2://test@example.com/?sni=example.org&insecure=0&pinSHA256=test-pin#example"
        )

        assertEquals("test", profile.password)
        assertEquals("example", profile.remarks)
        assertEquals(AppConfig.TLS, profile.security)
        assertEquals("example.org", profile.sni)
        assertEquals(false, profile.insecure)
        assertEquals("test-pin", profile.pinnedCA256)
        assertEquals("443", profile.serverPort)
    }

    @Test
    fun ipv6WithoutPortUses443() {
        val profile = Hysteria2Fmt.parse("hysteria2://test@[2001:db8::1]/")

        assertEquals("2001:db8::1", profile.server)
        assertEquals("443", profile.serverPort)
    }

    @Test
    fun explicitPortsArePreserved() {
        for (scheme in listOf("hysteria2", "hy2")) {
            // Port range validation is separate from choosing a missing-port default.
            for (port in listOf(0, 443, 8443, 65535, 65536)) {
                val profile = Hysteria2Fmt.parse("$scheme://test@example.com:$port/")

                assertEquals("example.com", profile.server)
                assertEquals(port.toString(), profile.serverPort)
            }
        }
    }

    @Test
    fun nonnumericPortDoesNotAcquireAHost() {
        val profile = Hysteria2Fmt.parse("hysteria2://test@example.com:invalid/")

        assertEquals("", profile.server)
    }

    @Test
    fun defaultPortSurvivesUriRoundTrip() {
        val profile = Hysteria2Fmt.parse("hy2://test@example.com/?sni=example.org")
        val exported = "hysteria2://${Hysteria2Fmt.toUri(profile)}"
        val reparsed = Hysteria2Fmt.parse(exported)

        assertEquals(443, URI(exported).port)
        assertEquals("443", reparsed.serverPort)
        assertEquals(profile.server, reparsed.server)
        assertEquals(profile.password, reparsed.password)
        assertEquals(profile.sni, reparsed.sni)
    }

    @Test
    fun dnsttSectionRoundTripsWithoutRelayKeys() {
        val link = "hy2://secret@203.0.113.7:36713?sni=udp.example.id" +
            "&obfs=salamander&obfs-password=obfssecret&pinSHA256=abc123" +
            "&up=3mbps&down=5mbps" +
            "&slowdns_enabled=1&slowdns_ns=hy2.mdns2.example.id" +
            "&slowdns_pubkey=00112233445566778899aabbccddeeff" +
            "00112233445566778899aabbccddeeff" +
            "&slowdns_resolver=203.0.113.7%3A53&slowdns_type=th" +
            "&slowdns_kcp_window=1024" +
            "&slowdns_tuning=edns%3D1800%3Bnodelay%3D0%3Binterval%3D2" +
            "%3Bresend%3D6%3Bmaxpolls%3D4%3Bqueue%3D2048%3Bsessions%3D1%3Backnodelay%3D0" +
            "#hy2-dnstt"
        val profile = Hysteria2Fmt.parse(link)

        assertEquals(EConfigType.HYSTERIA2, profile.configType)
        assertTrue(profile.isHysteria2Dnstt())
        assertEquals("hy2.mdns2.example.id", profile.dnsttNS)
        assertEquals("203.0.113.7:53", profile.dnsttResolver)
        assertEquals(1024, profile.dnsttKcpWindow)
        assertEquals("3mbps", profile.bandwidthUp)
        assertEquals("5mbps", profile.bandwidthDown)
        assertEquals(false, profile.insecure)

        val exported = "hy2://${Hysteria2Fmt.toUri(profile)}"
        assertTrue(exported.contains("slowdns_type=th"))
        assertFalse(exported.contains("relay"))
        val reparsed = Hysteria2Fmt.parse(exported)
        assertTrue(reparsed.isHysteria2Dnstt())
        assertEquals(profile.dnsttNS, reparsed.dnsttNS)
        assertEquals(profile.dnsttPubkey, reparsed.dnsttPubkey)
        assertEquals(profile.dnsttTuning, reparsed.dnsttTuning)
        assertEquals(profile.pinnedCA256, reparsed.pinnedCA256)
        assertEquals(profile.obfsPassword, reparsed.obfsPassword)
        assertEquals(AppConfig.DNSTT_HYSTERIA2_DEFAULT_TUNING, reparsed.dnsttTuning)
        assertEquals("3mbps", reparsed.bandwidthUp)
        assertEquals("5mbps", reparsed.bandwidthDown)
    }

    @Test
    fun hysteria2DefaultTuningIsSingleSessionWithoutIgnoredKeys() {
        // One framed stream = one DNSTT session (full KCP window,
        // one idle poller); mtu/tomato/pollactive are ignored by
        // this fork and must not be advertised in the default.
        val tuning = AppConfig.DNSTT_HYSTERIA2_DEFAULT_TUNING
        assertTrue(tuning.contains("sessions=1"))
        assertFalse(tuning.contains("mtu="))
        assertFalse(tuning.contains("sockets="))
        assertFalse(tuning.contains("pollactive="))
    }

    @Test
    fun plainLinkCarriesNoSlowdnsKeys() {
        val profile = Hysteria2Fmt.parse("hy2://secret@example.com:443?sni=example.org")
        assertFalse(profile.isHysteria2Dnstt())
        val exported = Hysteria2Fmt.toUri(profile)
        assertFalse(exported.contains("slowdns"))
        assertFalse(exported.contains("relay"))
    }

    @Test
    fun legacyUdpHysteriaMigratesToHysteria2() {
        val legacy = ProfileItem.create(EConfigType.UDP).apply {
            remarks = "taptapapp-udp-hysteria-dnstt"
            server = "203.0.113.7"
            serverPort = "36713"
            password = "secret"
            udpEngine = "hysteria"
            obfsPassword = "obfssecret"
            pinnedCA256 = "abc123"
            dnsttEnabled = true
            dnsttNS = "mdns2.example.id"
            dnsttPubkey = "0011"
            udpDnsttRelayUuid = "legacy-relay-uuid"
        }
        val migrated = legacy.migrateLegacyUdpHysteria()
        assertEquals(EConfigType.HYSTERIA2, migrated.configType)
        assertEquals("hysteria", migrated.network)
        assertEquals("secret", migrated.password)
        assertEquals("mdns2.example.id", migrated.dnsttNS)
        assertNull(migrated.udpEngine)
        assertNull(migrated.udpDnsttRelayUuid)

        val other = ProfileItem.create(EConfigType.UDP).apply { udpEngine = "mkcp" }
        assertEquals(EConfigType.UDP, other.migrateLegacyUdpHysteria().configType)
        val taptapDns = ProfileItem.create(EConfigType.TAPTAPDNS)
        assertEquals(EConfigType.TAPTAPDNS, taptapDns.migrateLegacyUdpHysteria().configType)
    }
}
