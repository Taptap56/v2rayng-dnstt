package com.v2ray.ang.fmt

import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * Trojan share/import, including the DNSTT (SlowDNS) + Pemicu
 * fields carried as query parameters (Tapp names slowdns_* / pemicu*).
 *
 * The same parsers serve every import entry point — clipboard, QR
 * code and file all funnel into AngConfigManager.parseConfig via
 * importBatchConfig (MainActivity.importClipboard / importQRcode /
 * importConfigLocal -> MainAction.ImportBatchConfig), so a link that
 * parses here imports identically from all three.
 */
class TrojanFmtTest {

    private fun trojanDnsttProfile() = ProfileItem(
        configType = EConfigType.TROJAN,
        remarks = "trojan dns",
        server = "example.com",
        serverPort = "443",
        password = "trojan-password",
        network = "ws",
        host = "example.com",
        path = "/trojan",
        security = "tls",
        sni = "example.com",
        dnsttEnabled = true,
        dnsttNS = "ns.example.com",
        dnsttPubkey = "a".repeat(64),
        dnsttResolver = "1.1.1.1:53",
        dnsttRecordType = "1f",
        pemicuEnabled = true,
        pemicuDomain = "www.udemy.com",
        pemicuPort = 443,
        pemicuInterval = 15,
    )

    @Test
    fun roundTrip_trojanSlowdns1fPemicuLink() {
        // Tapp-Go link shape: SlowDNS 1F + Pemicu, written with
        // the Tapp names (slowdns_*/pemicu*), never the fork's
        // legacy dnstt_* names.
        val uri = "trojan://" + TrojanFmt.toUri(trojanDnsttProfile())

        assertTrue(uri.contains("slowdns_type=1f"), "export must carry slowdns_type=1f: $uri")
        assertTrue(uri.contains("slowdns_ns=ns.example.com"), "export must carry slowdns_ns: $uri")
        assertTrue(uri.contains("pemicu=1"), "export must carry pemicu=1: $uri")
        assertTrue(uri.contains("pemicu_domain=www.udemy.com"), "export must carry pemicu_domain: $uri")
        assertFalse(uri.contains("dnstt_"), "export must not carry legacy dnstt_ params: $uri")

        val parsed = TrojanFmt.parse(uri)

        assertEquals(EConfigType.TROJAN, parsed.configType)
        assertEquals("example.com", parsed.server)
        assertEquals("443", parsed.serverPort)
        assertEquals("trojan-password", parsed.password)
        assertEquals("ws", parsed.network)
        assertEquals("tls", parsed.security)
        assertEquals(true, parsed.dnsttEnabled)
        assertEquals("ns.example.com", parsed.dnsttNS)
        assertEquals("a".repeat(64), parsed.dnsttPubkey)
        assertEquals("1.1.1.1:53", parsed.dnsttResolver)
        assertEquals("1f", parsed.dnsttRecordType)
        assertTrue(parsed.isDnsttEnabled())
        assertEquals(true, parsed.pemicuEnabled)
        assertEquals("www.udemy.com", parsed.pemicuDomain)
        assertEquals(443, parsed.pemicuPort)
        assertEquals(15, parsed.pemicuInterval)
    }

    @Test
    fun importFromTapp_trojanSlowdns1ft2Link() {
        // A literal link as TaptapApp-Go writes it (hand-built):
        // slowdns_type=1ft2 must survive, not become "txt".
        val link = "trojan://trojan-password@example.com:443" +
            "?security=tls&type=ws&host=example.com&path=%2Ftrojan&sni=example.com" +
            "&slowdns_enabled=1" +
            "&slowdns_ns=ns.example.com" +
            "&slowdns_pubkey=" + "a".repeat(64) +
            "&slowdns_type=1ft2" +
            "&pemicu=1&pemicu_domain=chat.sociomile.com" +
            "#trojan%20dns"

        val parsed = TrojanFmt.parse(link)

        assertEquals(EConfigType.TROJAN, parsed.configType)
        assertEquals("example.com", parsed.server)
        assertEquals("1ft2", parsed.dnsttRecordType)
        assertTrue(parsed.isDnsttEnabled())
        assertEquals(true, parsed.pemicuEnabled)
        assertEquals("chat.sociomile.com", parsed.pemicuDomain)
    }

    @Test
    fun toUri_plainTrojanExportsWithoutSlowdnsPemicuParams() {
        val profile = trojanDnsttProfile().apply {
            dnsttEnabled = false
            dnsttNS = null
            dnsttPubkey = null
            dnsttResolver = null
            dnsttRecordType = null
            pemicuEnabled = false
            pemicuDomain = null
            pemicuPort = null
            pemicuInterval = null
        }

        val uri = TrojanFmt.toUri(profile)

        assertFalse(uri.contains("dnstt_"), "plain Trojan export must not carry DNSTT params: $uri")
        assertFalse(uri.contains("slowdns_"), "plain Trojan export must not carry SlowDNS params: $uri")
        assertFalse(uri.contains("pemicu"), "plain Trojan export must not carry Pemicu params: $uri")
    }

    @Test
    fun importOneFTunnel_trojanSlowdnsLink() {
        // A 1FTunnel Trojan link: the NS + pubkey ride as
        // "slowdns"/"slowdnskey", not slowdns_ns/slowdns_pubkey.
        // No slowdns_enabled param — the NS + pubkey alone must
        // enable SlowDNS, like Tapp v1.0.30 does.
        val link = "trojan://trojan-password@example.com:80" +
            "?security=none&type=ws&host=example.com&path=%2Ftrojan" +
            "&slowdns=ns.example.com" +
            "&slowdnskey=" + "a".repeat(64) +
            "#trojan%20dns"

        val parsed = TrojanFmt.parse(link)

        assertEquals(EConfigType.TROJAN, parsed.configType)
        assertEquals("example.com", parsed.server)
        assertEquals(true, parsed.dnsttEnabled)
        assertEquals("ns.example.com", parsed.dnsttNS)
        assertEquals("a".repeat(64), parsed.dnsttPubkey)
        assertTrue(parsed.isDnsttEnabled())
        assertEquals("trojan dns", parsed.remarks)
    }
}
