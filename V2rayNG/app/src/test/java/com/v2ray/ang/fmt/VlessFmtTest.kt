package com.v2ray.ang.fmt

import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * VLESS share/import, including the DNSTT (SlowDNS) fields carried
 * as query parameters.
 *
 * The same parsers serve every import entry point — clipboard, QR
 * code and file all funnel into AngConfigManager.parseConfig via
 * importBatchConfig (MainActivity.importClipboard / importQRcode /
 * importConfigLocal -> MainAction.ImportBatchConfig), so a link that
 * parses here imports identically from all three.
 */
class VlessFmtTest {

    private fun vlessDnsttProfile() = ProfileItem(
        configType = EConfigType.VLESS,
        remarks = "vless dns",
        server = "example.com",
        serverPort = "443",
        password = "11111111-2222-4333-8444-555555555555",
        method = "none",
        network = "ws",
        host = "example.com",
        path = "/vless",
        security = "tls",
        sni = "example.com",
        dnsttEnabled = true,
        dnsttNS = "ns.example.com",
        dnsttPubkey = "a".repeat(64),
        dnsttResolver = "1.1.1.1:53",
        dnsttRecordType = "txt",
    )

    private fun assertDnsttRestored(config: ProfileItem?, recordType: String = "txt") {
        assertEquals(EConfigType.VLESS, config?.configType)
        assertEquals("example.com", config?.server)
        assertEquals("443", config?.serverPort)
        assertEquals("11111111-2222-4333-8444-555555555555", config?.password)
        assertEquals("ws", config?.network)
        assertEquals("tls", config?.security)
        assertEquals(true, config?.dnsttEnabled)
        assertEquals("ns.example.com", config?.dnsttNS)
        assertEquals("a".repeat(64), config?.dnsttPubkey)
        assertEquals("1.1.1.1:53", config?.dnsttResolver)
        assertEquals(recordType, config?.dnsttRecordType)
        assertTrue(config?.isDnsttEnabled() == true)
    }

    @Test
    fun roundTrip_vlessDnsttLink() {
        val uri = "vless://" + VlessFmt.toUri(vlessDnsttProfile())

        val parsed = VlessFmt.parse(uri)

        assertDnsttRestored(parsed)
        assertEquals("vless dns", parsed?.remarks)
    }

    @Test
    fun importFromQrOrFile_vlessDnsttLinkRestoresDnsttSettings() {
        // A literal link as it would arrive from a QR scan or a file.
        val link = "vless://11111111-2222-4333-8444-555555555555@example.com:443" +
            "?encryption=none&security=tls&type=ws&host=example.com&path=%2Fvless&sni=example.com" +
            "&dnstt_ns=ns.example.com" +
            "&dnstt_pubkey=" + "a".repeat(64) +
            "&dnstt_resolver=1.1.1.1%3A53" +
            "&dnstt_record_type=txt" +
            "#vless%20dns"

        val parsed = VlessFmt.parse(link)

        assertDnsttRestored(parsed)
        assertEquals("vless dns", parsed?.remarks)
    }

    @Test
    fun roundTrip_vlessSlowdns1fPemicuLink() {
        // Tapp-Go link shape: SlowDNS 1F + Pemicu, written with
        // the Tapp names (slowdns_*/pemicu*), never the fork's
        // legacy dnstt_* names.
        val profile = vlessDnsttProfile().apply {
            dnsttRecordType = "1f"
            pemicuEnabled = true
            pemicuDomain = "www.udemy.com"
            pemicuPort = 443
            pemicuInterval = 15
        }

        val uri = "vless://" + VlessFmt.toUri(profile)

        assertTrue(uri.contains("slowdns_type=ts"), "export must carry slowdns_type=ts: $uri")
        assertTrue(uri.contains("slowdns_ns=ns.example.com"), "export must carry slowdns_ns: $uri")
        assertTrue(uri.contains("pemicu=1"), "export must carry pemicu=1: $uri")
        assertTrue(uri.contains("pemicu_domain=www.udemy.com"), "export must carry pemicu_domain: $uri")
        assertFalse(uri.contains("dnstt_"), "export must not carry legacy dnstt_ params: $uri")

        val parsed = VlessFmt.parse(uri)

        assertDnsttRestored(parsed, "1f")
        assertEquals(true, parsed?.pemicuEnabled)
        assertEquals("www.udemy.com", parsed?.pemicuDomain)
        assertEquals(443, parsed?.pemicuPort)
        assertEquals(15, parsed?.pemicuInterval)
    }

    @Test
    fun roundTrip_vlessSlowdnsKcpWindowTuningLink() {
        // Copy link must carry KCP window + tuning lanjutan
        // (fix36-ts-th copy-link edit), tuning verbatim with
        // its "=" and ";" separators.
        val tuning = "edns=1400;mtu=1400;nodelay=0;interval=2;resend=6;maxpolls=8;queue=16384;sessions=10"
        val profile = vlessDnsttProfile().apply {
            dnsttRecordType = "1ft2"
            dnsttKcpWindow = 8192
            dnsttTuning = tuning
        }

        val uri = "vless://" + VlessFmt.toUri(profile)

        assertTrue(uri.contains("slowdns_type=th"), "export must carry slowdns_type=th: $uri")
        assertTrue(uri.contains("slowdns_kcp_window=8192"), "export must carry slowdns_kcp_window: $uri")
        assertTrue(uri.contains("slowdns_tuning="), "export must carry slowdns_tuning: $uri")
        assertFalse(uri.contains("dnstt_"), "export must not carry legacy dnstt_ params: $uri")

        val parsed = VlessFmt.parse(uri)

        assertDnsttRestored(parsed, "1ft2")
        assertEquals(8192, parsed?.dnsttKcpWindow)
        assertEquals(tuning, parsed?.dnsttTuning)
    }

    @Test
    fun roundTrip_vlessSlowdnsAaaaKcpWindowTuningLink() {
        // AAAA eksperimen: copy link carries slowdns_type=aaaa
        // plus KCP window + tuning, import restores all three
        // exactly (never TXT fallback).
        val tuning = "edns=1800;nodelay=0;interval=2;resend=6;maxpolls=8;queue=16384;sessions=10"
        val profile = vlessDnsttProfile().apply {
            dnsttRecordType = "aaaa"
            dnsttKcpWindow = 8192
            dnsttTuning = tuning
        }

        val uri = "vless://" + VlessFmt.toUri(profile)

        assertTrue(uri.contains("slowdns_type=aaaa"), "export must carry slowdns_type=aaaa: $uri")
        assertTrue(uri.contains("slowdns_kcp_window=8192"), "export must carry slowdns_kcp_window: $uri")
        assertTrue(uri.contains("slowdns_tuning="), "export must carry slowdns_tuning: $uri")

        val parsed = VlessFmt.parse(uri)

        assertDnsttRestored(parsed, "aaaa")
        assertEquals(8192, parsed?.dnsttKcpWindow)
        assertEquals(tuning, parsed?.dnsttTuning)
    }

    @Test
    fun roundTrip_vlessSlowdnsBlockQuicOptOutLink() {
        // Default (ON) writes nothing; opt-out travels as
        // slowdns_block_quic=0 and imports back as false.
        val profile = vlessDnsttProfile()
        val uriDefault = "vless://" + VlessFmt.toUri(profile)
        assertFalse(uriDefault.contains("block_quic"), "default link unchanged: $uriDefault")
        assertNull(VlessFmt.parse(uriDefault)?.dnsttBlockQuic)

        profile.dnsttBlockQuic = false
        val uri = "vless://" + VlessFmt.toUri(profile)
        assertTrue(uri.contains("slowdns_block_quic=0"), "export must carry opt-out: $uri")
        assertEquals(false, VlessFmt.parse(uri)?.dnsttBlockQuic)
    }

    @Test
    fun import_oldVlessSlowdnsLinkWithoutKcpTuning() {
        // Old link (no slowdns_kcp_window/slowdns_tuning) still
        // imports, both fields null = defaults.
        val link = "vless://11111111-2222-4333-8444-555555555555@example.com:443" +
            "?encryption=none&security=none&type=tcp" +
            "&slowdns_enabled=1" +
            "&slowdns_ns=ns.example.com" +
            "&slowdns_pubkey=" + "a".repeat(64) +
            "&slowdns_resolver=1.1.1.1%3A53" +
            "&slowdns_type=1ft2" +
            "#vless%20dns"

        val parsed = VlessFmt.parse(link)

        assertEquals(true, parsed?.dnsttEnabled)
        assertEquals("1ft2", parsed?.dnsttRecordType)
        assertNull(parsed?.dnsttKcpWindow)
        assertNull(parsed?.dnsttTuning)
    }

    @Test
    fun importFromTapp_vlessSlowdns1ft2PemicuLink() {
        // A literal link as TaptapApp-Go writes it (hand-built,
        // not via the exporter) so the format itself is the test
        // subject: slowdns_type=1ft2 must survive, not become
        // "txt"/"otomatis".
        val link = "vless://11111111-2222-4333-8444-555555555555@example.com:443" +
            "?encryption=none&security=tls&type=ws&host=example.com&path=%2Fvless&sni=example.com" +
            "&slowdns_enabled=1" +
            "&slowdns_ns=ns.example.com" +
            "&slowdns_pubkey=" + "a".repeat(64) +
            "&slowdns_resolver=1.1.1.1%3A53" +
            "&slowdns_type=1ft2" +
            "&pemicu=1&pemicu_domain=chat.sociomile.com&pemicu_port=443&pemicu_interval=15" +
            "#vless%20dns"

        val parsed = VlessFmt.parse(link)

        assertDnsttRestored(parsed, "1ft2")
        assertEquals(true, parsed?.pemicuEnabled)
        assertEquals("chat.sociomile.com", parsed?.pemicuDomain)
        assertEquals(443, parsed?.pemicuPort)
        assertEquals(15, parsed?.pemicuInterval)
    }

    @Test
    fun import_legacyRecordTypeSvcbNormalizesTo1f() {
        // A v2/v5 link (or a Tapp SSH dnstt_record_type=svcb)
        // must read back as the editor-canonical "1f", never as
        // the raw "svcb" — the round-trip trap Tapp hit when
        // svcb/https became "otomatis"/"txt" in the edit form.
        val link = "vless://11111111-2222-4333-8444-555555555555@example.com:443" +
            "?encryption=none&security=tls&type=ws&host=example.com&path=%2Fvless&sni=example.com" +
            "&dnstt_ns=ns.example.com" +
            "&dnstt_pubkey=" + "a".repeat(64) +
            "&dnstt_record_type=svcb" +
            "#vless%20dns"

        val parsed = VlessFmt.parse(link)

        assertEquals("1f", parsed?.dnsttRecordType)
        assertTrue(parsed?.isDnsttEnabled() == true)
    }

    @Test
    fun toUri_plainVlessExportsWithoutDnsttParams() {
        val profile = vlessDnsttProfile().apply {
            dnsttEnabled = false
            dnsttNS = null
            dnsttPubkey = null
            dnsttResolver = null
            dnsttRecordType = null
        }

        val uri = VlessFmt.toUri(profile)

        assertFalse(uri.contains("dnstt_"), "plain VLESS export must not carry DNSTT params: $uri")
    }

    @Test
    fun strayResolverParamIgnoredOnImport() {
        // v7-fix9: the per-entry Resolver (v7, port TB v1.0.117)
        // is removed, so no link ever carries a bare "resolver="
        // param. A link with such a stray param must still import
        // cleanly, and the param must not leak into the DNSTT
        // resolver (slowdns_resolver, which is a different field).
        val uri = VlessFmt.toUri(vlessDnsttProfile())
        // "slowdns_resolver" (SlowDNS) is expected; a standalone
        // "resolver=" param must not be.
        assertFalse(uri.contains("&resolver=") || uri.contains("?resolver="),
            "export must not carry a standalone resolver param: $uri")

        val link = "vless://11111111-2222-4333-8444-555555555555@example.com:443" +
            "?encryption=none&security=tls&type=ws&host=example.com&path=%2Fvless&sni=example.com" +
            "&resolver=8.8.8.8" +
            "#vless%20dns"
        val parsed = VlessFmt.parse(link)
        assertEquals("example.com", parsed?.server)
        assertNull(parsed?.dnsttResolver)
    }

    @Test
    fun parse_plainVlessLinkBackwardCompatible() {
        val plain = vlessDnsttProfile().apply {
            dnsttEnabled = false
            dnsttNS = null
            dnsttPubkey = null
            dnsttResolver = null
            dnsttRecordType = null
        }
        val uri = "vless://" + VlessFmt.toUri(plain)

        val parsed = VlessFmt.parse(uri)

        assertEquals(EConfigType.VLESS, parsed?.configType)
        assertEquals("example.com", parsed?.server)
        assertEquals("443", parsed?.serverPort)
        assertEquals("ws", parsed?.network)
        assertEquals("tls", parsed?.security)
        assertNull(parsed?.dnsttEnabled)
        assertNull(parsed?.dnsttNS)
        assertNull(parsed?.dnsttPubkey)
        assertNull(parsed?.dnsttResolver)
        assertNull(parsed?.dnsttRecordType)
        assertFalse(parsed?.isDnsttEnabled() == true)
    }

    @Test
    fun importOneFTunnel_vlessSlowdnsLink() {
        // A 1FTunnel VLESS link: the NS + pubkey ride as
        // "slowdns"/"slowdnskey", not slowdns_ns/slowdns_pubkey.
        // No slowdns_enabled param — the NS + pubkey alone must
        // enable SlowDNS, like Tapp v1.0.30 does.
        val link = "vless://11111111-2222-4333-8444-555555555555@example.com:443" +
            "?encryption=none&security=none&type=ws&host=example.com&path=%2Fvless" +
            "&slowdns=ns.example.com" +
            "&slowdnskey=" + "a".repeat(64) +
            "#vless%20dns"

        val parsed = VlessFmt.parse(link)

        assertEquals(EConfigType.VLESS, parsed?.configType)
        assertEquals(true, parsed?.dnsttEnabled)
        assertEquals("ns.example.com", parsed?.dnsttNS)
        assertEquals("a".repeat(64), parsed?.dnsttPubkey)
        assertTrue(parsed?.isDnsttEnabled() == true)
        assertEquals("vless dns", parsed?.remarks)
    }

    @Test
    fun importOneFTunnel_explicitSlowdnsNsWins() {
        // Both the Tapp names and the 1FTunnel names present:
        // the explicit slowdns_ns/slowdns_pubkey win, the
        // 1FTunnel values are ignored.
        val link = "vless://11111111-2222-4333-8444-555555555555@example.com:443" +
            "?encryption=none&security=tls&type=ws&host=example.com&path=%2Fvless&sni=example.com" +
            "&slowdns_ns=ns-explicit.example.com" +
            "&slowdns_pubkey=" + "b".repeat(64) +
            "&slowdns=ns.example.com" +
            "&slowdnskey=" + "a".repeat(64) +
            "#vless%20dns"

        val parsed = VlessFmt.parse(link)

        assertEquals("ns-explicit.example.com", parsed?.dnsttNS)
        assertEquals("b".repeat(64), parsed?.dnsttPubkey)
        assertTrue(parsed?.isDnsttEnabled() == true)
    }
}
