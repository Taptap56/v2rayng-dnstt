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
            
            "&slowdns_enabled=1&slowdns_ns=hy2.mdns2.example.id" +
            "&slowdns_pubkey=00112233445566778899aabbccddeeff" +
            "00112233445566778899aabbccddeeff" +
            "&slowdns_resolver=203.0.113.7%3A53&slowdns_type=th" +
            "&slowdns_kcp_window=576" +
            "&slowdns_tuning=edns%3D1800%3Bnodelay%3D0%3Binterval%3D2" +
            "%3Bresend%3D6%3Bmaxpolls%3D8%3Bqueue%3D2048%3Bsessions%3D1%3Backnodelay%3D1%3Blanes%3D3%3Bqms%3D100" +
            "#hy2-dnstt"
        val profile = Hysteria2Fmt.parse(link)

        assertEquals(EConfigType.HYSTERIA2, profile.configType)
        assertTrue(profile.isHysteria2Dnstt())
        assertEquals("hy2.mdns2.example.id", profile.dnsttNS)
        assertEquals("203.0.113.7:53", profile.dnsttResolver)
        assertEquals(576, profile.dnsttKcpWindow)
        // r4: Bandwidth empty (no brutal; BBR + qms drop).
        assertTrue(profile.bandwidthUp.isNullOrBlank())
        assertTrue(profile.bandwidthDown.isNullOrBlank())
        assertEquals(false, profile.insecure)

        val exported = "hy2://${Hysteria2Fmt.toUri(profile)}"
        assertTrue(exported.contains("slowdns_type=th"))
        assertFalse(exported.contains("relay"))
        assertFalse(exported.contains("insecure"))
        assertFalse(exported.contains("up="))
        assertFalse(exported.contains("down="))
        assertTrue(exported.contains("slowdns_kcp_window=576"))
        val reparsed = Hysteria2Fmt.parse(exported)
        assertTrue(reparsed.isHysteria2Dnstt())
        assertEquals(profile.dnsttNS, reparsed.dnsttNS)
        assertEquals(profile.dnsttPubkey, reparsed.dnsttPubkey)
        assertEquals(profile.dnsttTuning, reparsed.dnsttTuning)
        assertEquals(profile.pinnedCA256, reparsed.pinnedCA256)
        assertEquals(profile.obfsPassword, reparsed.obfsPassword)
        assertEquals(AppConfig.DNSTT_HYSTERIA2_DEFAULT_TUNING, reparsed.dnsttTuning)
        assertTrue(reparsed.bandwidthUp.isNullOrBlank())
        assertTrue(reparsed.bandwidthDown.isNullOrBlank())
        assertEquals(576, reparsed.dnsttKcpWindow)
        assertTrue(reparsed.dnsttTuning.orEmpty().contains("lanes=3"))
        assertTrue(reparsed.dnsttTuning.orEmpty().contains("qms=100"))
    }

    @Test
    fun dnsttAaaaTypeRoundTrips() {
        // AAAA eksperimen on the shared DNSTT section:
        // slowdns_type=aaaa + window + tuning survive
        // export/import exactly.
        val link = "hy2://secret@203.0.113.7:36713?sni=udp.example.id" +
            "&slowdns_enabled=1&slowdns_ns=hy2.mdns2.example.id" +
            "&slowdns_pubkey=00112233445566778899aabbccddeeff" +
            "00112233445566778899aabbccddeeff" +
            "&slowdns_resolver=203.0.113.7%3A53&slowdns_type=aaaa" +
            "&slowdns_kcp_window=576" +
            "&slowdns_tuning=edns%3D1800%3Bnodelay%3D0%3Binterval%3D2" +
            "%3Bresend%3D6%3Bmaxpolls%3D8%3Bqueue%3D2048%3Bsessions%3D1%3Backnodelay%3D1%3Blanes%3D3%3Bqms%3D100" +
            "#hy2-dnstt-aaaa"
        val profile = Hysteria2Fmt.parse(link)

        assertTrue(profile.isHysteria2Dnstt())
        assertEquals("aaaa", profile.dnsttRecordType)
        assertEquals(576, profile.dnsttKcpWindow)

        val exported = "hy2://${Hysteria2Fmt.toUri(profile)}"
        assertTrue(exported.contains("slowdns_type=aaaa"), "export must carry slowdns_type=aaaa: $exported")
        assertTrue(exported.contains("slowdns_kcp_window=576"))

        val reparsed = Hysteria2Fmt.parse(exported)
        assertEquals("aaaa", reparsed.dnsttRecordType)
        assertEquals(576, reparsed.dnsttKcpWindow)
        assertEquals(profile.dnsttTuning, reparsed.dnsttTuning)
    }

    @Test
    fun hysteria2DefaultTuningIsR4LanesWithoutIgnoredKeys() {
        // r4: lanes=3/qms=100, window 576 total; mtu/tomato/
        // pollactive are ignored by this fork and must not be
        // advertised in the default.
        val tuning = AppConfig.DNSTT_HYSTERIA2_DEFAULT_TUNING
        assertEquals(
            "edns=1800;nodelay=0;interval=2;resend=6;maxpolls=8;queue=2048;sessions=1;acknodelay=1;lanes=3;qms=100",
            tuning
        )
        assertEquals(576, AppConfig.DNSTT_HYSTERIA2_DEFAULT_KCP_WINDOW)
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
