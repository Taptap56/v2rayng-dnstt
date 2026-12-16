package com.v2ray.ang.fmt

import android.text.TextUtils
import android.util.Base64
import android.util.Log
import com.v2ray.ang.dto.VmessQRCode
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.util.JsonUtil
import com.v2ray.ang.util.Utils
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.MockedStatic
import org.mockito.Mockito
import org.mockito.Mockito.mockStatic
import java.util.Base64 as JavaBase64

/**
 * VMess share/import, including the DNSTT (SlowDNS) fields carried in
 * the legacy base64-JSON link and in the standard URI form.
 *
 * The same parsers serve every import entry point — clipboard, QR
 * code and file all funnel into AngConfigManager.parseConfig via
 * importBatchConfig (MainActivity.importClipboard / importQRcode /
 * importConfigLocal -> MainAction.ImportBatchConfig), so a link that
 * parses here imports identically from all three.
 */
class VmessFmtTest {

    private lateinit var mockBase64: MockedStatic<Base64>
    private lateinit var mockLog: MockedStatic<Log>
    private lateinit var mockTextUtils: MockedStatic<TextUtils>

    @BeforeEach
    fun setUp() {
        mockLog = mockStatic(Log::class.java, Mockito.RETURNS_DEFAULTS)

        mockBase64 = mockStatic(Base64::class.java)
        mockBase64.`when`<ByteArray> {
            Base64.decode(Mockito.anyString(), Mockito.anyInt())
        }.thenAnswer { invocation ->
            val input = invocation.arguments[0] as String
            val flags = invocation.arguments[1] as Int
            val isUrlSafe = (flags and Base64.URL_SAFE) != 0
            val decoder = if (isUrlSafe) JavaBase64.getUrlDecoder() else JavaBase64.getDecoder()
            decoder.decode(input)
        }
        mockBase64.`when`<String> {
            Base64.encodeToString(Mockito.any(ByteArray::class.java), Mockito.anyInt())
        }.thenAnswer { invocation ->
            val input = invocation.arguments[0] as ByteArray
            val flags = invocation.arguments[1] as Int
            val isUrlSafe = (flags and Base64.URL_SAFE) != 0
            val noPadding = (flags and Base64.NO_PADDING) != 0
            var encoder = if (isUrlSafe) JavaBase64.getUrlEncoder() else JavaBase64.getEncoder()
            if (noPadding) {
                encoder = encoder.withoutPadding()
            }
            encoder.encodeToString(input)
        }

        mockTextUtils = mockStatic(TextUtils::class.java)
        mockTextUtils.`when`<Boolean> {
            TextUtils.isEmpty(Mockito.anyString())
        }.thenAnswer { invocation ->
            (invocation.arguments[0] as? CharSequence).isNullOrEmpty()
        }
    }

    @AfterEach
    fun tearDown() {
        mockTextUtils.close()
        mockLog.close()
        mockBase64.close()
    }

    private fun vmessDnsttProfile() = ProfileItem(
        configType = EConfigType.VMESS,
        remarks = "vmess dns",
        server = "example.com",
        serverPort = "443",
        password = "11111111-2222-4333-8444-555555555555",
        method = "auto",
        network = "ws",
        headerType = "none",
        host = "example.com",
        path = "/vmess",
        security = "tls",
        sni = "example.com",
        dnsttEnabled = true,
        dnsttNS = "ns.example.com",
        dnsttPubkey = "a".repeat(64),
        dnsttResolver = "1.1.1.1:53",
        dnsttRecordType = "null",
    )

    private fun assertDnsttRestored(config: ProfileItem?, recordType: String = "null") {
        assertEquals(EConfigType.VMESS, config?.configType)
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
    fun roundTrip_vmessSlowdns1ft2PemicuLegacyLink() {
        // Tapp-Go link shape: SlowDNS 1FT2 + Pemicu, written
        // with the Tapp JSON names (slowdns_*/pemicu*), never the
        // fork's legacy dnstt_* keys.
        val profile = vmessDnsttProfile().apply {
            dnsttRecordType = "1ft2"
            pemicuEnabled = true
            pemicuDomain = "www.udemy.com"
            pemicuPort = 443
            pemicuInterval = 15
        }

        val json = Utils.decode(VmessFmt.toUri(profile))

        assertTrue(json.contains("\"slowdns_type\":\"th\""), "export must carry slowdns_type th: $json")
        assertTrue(json.contains("\"slowdns_ns\":\"ns.example.com\""), "export must carry slowdns_ns: $json")
        assertTrue(json.contains("\"pemicu\":\"1\""), "export must carry pemicu: $json")
        assertTrue(json.contains("\"pemicu_domain\":\"www.udemy.com\""), "export must carry pemicu_domain: $json")
        assertFalse(json.contains("dnstt_"), "export must not carry legacy dnstt_ keys: $json")

        val parsed = VmessFmt.parse("vmess://" + VmessFmt.toUri(profile))

        assertDnsttRestored(parsed, "1ft2")
        assertEquals(true, parsed?.pemicuEnabled)
        assertEquals("www.udemy.com", parsed?.pemicuDomain)
        assertEquals(443, parsed?.pemicuPort)
        assertEquals(15, parsed?.pemicuInterval)
    }

    @Test
    fun roundTrip_vmessSlowdnsKcpWindowTuningLink() {
        // Copy link JSON must carry KCP window + tuning
        // lanjutan (fix36-ts-th copy-link edit), tuning
        // verbatim; window preserved as entered (10086, the
        // outbound builder clamps it).
        val tuning = "edns=1400;mtu=1400;nodelay=0;interval=2;resend=6;maxpolls=8;queue=16384;sessions=10"
        val profile = vmessDnsttProfile().apply {
            dnsttRecordType = "1ft2"
            dnsttKcpWindow = 10086
            dnsttTuning = tuning
        }

        val json = Utils.decode(VmessFmt.toUri(profile))

        assertTrue(json.contains("\"slowdns_kcp_window\":\"10086\""), "export must carry slowdns_kcp_window: $json")
        // Gson escapes "=" in the tuning value, so assert the
        // key here; verbatim value is asserted after parse.
        assertTrue(json.contains("\"slowdns_tuning\":"), "export must carry slowdns_tuning: $json")
        assertFalse(json.contains("dnstt_"), "export must not carry legacy dnstt_ keys: $json")

        val parsed = VmessFmt.parse("vmess://" + VmessFmt.toUri(profile))

        assertDnsttRestored(parsed, "1ft2")
        assertEquals(10086, parsed?.dnsttKcpWindow)
        assertEquals(tuning, parsed?.dnsttTuning)
    }

    @Test
    fun roundTrip_vmessSlowdnsAaaaKcpWindowTuningLink() {
        // AAAA eksperimen: JSON copy link carries
        // "slowdns_type":"aaaa" plus window + tuning.
        val tuning = "edns=1800;nodelay=0;interval=2;resend=6;maxpolls=8;queue=16384;sessions=10"
        val profile = vmessDnsttProfile().apply {
            dnsttRecordType = "aaaa"
            dnsttKcpWindow = 8192
            dnsttTuning = tuning
        }

        val json = Utils.decode(VmessFmt.toUri(profile))

        assertTrue(json.contains("\"slowdns_type\":\"aaaa\""), "export must carry slowdns_type aaaa: $json")
        assertTrue(json.contains("\"slowdns_kcp_window\":\"8192\""), "export must carry slowdns_kcp_window: $json")
        assertTrue(json.contains("\"slowdns_tuning\":"), "export must carry slowdns_tuning: $json")

        val parsed = VmessFmt.parse("vmess://" + VmessFmt.toUri(profile))

        assertDnsttRestored(parsed, "aaaa")
        assertEquals(8192, parsed?.dnsttKcpWindow)
        assertEquals(tuning, parsed?.dnsttTuning)
    }

    @Test
    fun import_oldVmessSlowdnsLinkWithoutKcpTuning() {
        // Old JSON link (no slowdns_kcp_window/slowdns_tuning)
        // still imports, both fields null = defaults.
        val json = "{\"v\":\"2\",\"ps\":\"vmess dns\",\"add\":\"example.com\",\"port\":\"443\",\"id\":\"11111111-2222-4333-8444-555555555555\",\"aid\":\"0\",\"scy\":\"auto\",\"net\":\"tcp\",\"type\":\"none\",\"host\":\"\",\"path\":\"\",\"tls\":\"\",\"sni\":\"\",\"slowdns_enabled\":\"1\",\"slowdns_ns\":\"ns.example.com\",\"slowdns_pubkey\":\"" + "a".repeat(64) + "\",\"slowdns_resolver\":\"1.1.1.1:53\",\"slowdns_type\":\"1ft2\"}"
        val link = "vmess://" + Utils.encode(json)

        val parsed = VmessFmt.parse(link)

        assertEquals(true, parsed?.dnsttEnabled)
        assertEquals("1ft2", parsed?.dnsttRecordType)
        assertNull(parsed?.dnsttKcpWindow)
        assertNull(parsed?.dnsttTuning)
    }

    @Test
    fun importFromTapp_vmessSlowdns1fPemicuJson() {
        // A literal JSON link as TaptapApp-Go writes it
        // (hand-built, not via the exporter): slowdns_type=1f
        // must survive, not become "txt"/"otomatis".
        val qrCode = VmessQRCode(
            v = "2",
            ps = "vmess dns",
            add = "example.com",
            port = "443",
            id = "11111111-2222-4333-8444-555555555555",
            aid = "0",
            scy = "auto",
            net = "ws",
            type = "none",
            host = "example.com",
            path = "/vmess",
            tls = "tls",
            sni = "example.com",
            slowdns_enabled = "1",
            slowdns_ns = "ns.example.com",
            slowdns_pubkey = "a".repeat(64),
            slowdns_resolver = "1.1.1.1:53",
            slowdns_type = "1f",
            pemicu = "1",
            pemicu_domain = "chat.sociomile.com",
            pemicu_port = "443",
            pemicu_interval = "15",
        )
        val link = "vmess://" + Utils.encode(JsonUtil.toJson(qrCode))

        val parsed = VmessFmt.parse(link)

        assertDnsttRestored(parsed, "1f")
        assertEquals(true, parsed?.pemicuEnabled)
        assertEquals("chat.sociomile.com", parsed?.pemicuDomain)
        assertEquals(443, parsed?.pemicuPort)
        assertEquals(15, parsed?.pemicuInterval)
    }

    @Test
    fun roundTrip_vmessDnsttLegacyLink() {
        val uri = "vmess://" + VmessFmt.toUri(vmessDnsttProfile())

        val parsed = VmessFmt.parse(uri)

        assertDnsttRestored(parsed)
        assertEquals("vmess dns", parsed?.remarks)
    }

    @Test
    fun importFromQrOrFile_vmessDnsttLinkRestoresDnsttSettings() {
        // A literal link as it would arrive from a QR scan or a file,
        // built by hand (not via the exporter) so the format itself
        // is what the test proves.
        val qrCode = VmessQRCode(
            v = "2",
            ps = "vmess dns",
            add = "example.com",
            port = "443",
            id = "11111111-2222-4333-8444-555555555555",
            aid = "0",
            scy = "auto",
            net = "ws",
            type = "none",
            host = "example.com",
            path = "/vmess",
            tls = "tls",
            sni = "example.com",
            dnstt_ns = "ns.example.com",
            dnstt_pubkey = "a".repeat(64),
            dnstt_resolver = "1.1.1.1:53",
            dnstt_record_type = "null",
        )
        val link = "vmess://" + Utils.encode(JsonUtil.toJson(qrCode))

        val parsed = VmessFmt.parse(link)

        assertDnsttRestored(parsed)
        assertEquals("vmess dns", parsed?.remarks)
    }

    @Test
    fun importFromQrOrFile_vmessDnsttStdUriRestoresDnsttSettings() {
        val link = "vmess://11111111-2222-4333-8444-555555555555@example.com:443" +
            "?security=tls&type=ws&host=example.com&path=%2Fvmess&sni=example.com" +
            "&dnstt_ns=ns.example.com" +
            "&dnstt_pubkey=" + "a".repeat(64) +
            "&dnstt_resolver=1.1.1.1%3A53" +
            "&dnstt_record_type=null" +
            "#vmess%20dns"

        val parsed = VmessFmt.parse(link)

        assertDnsttRestored(parsed)
        assertEquals("vmess dns", parsed?.remarks)
    }

    @Test
    fun toUri_plainVmessExportsWithoutDnsttKeys() {
        val profile = vmessDnsttProfile().apply {
            dnsttEnabled = false
            dnsttNS = null
            dnsttPubkey = null
            dnsttResolver = null
            dnsttRecordType = null
        }

        val json = Utils.decode(VmessFmt.toUri(profile))

        assertFalse(json.contains("dnstt_"), "plain VMess export must not carry DNSTT keys: $json")
    }

    @Test
    fun parse_plainVmessLinkBackwardCompatible() {
        val plain = vmessDnsttProfile().apply {
            dnsttEnabled = false
            dnsttNS = null
            dnsttPubkey = null
            dnsttResolver = null
            dnsttRecordType = null
        }
        val uri = "vmess://" + VmessFmt.toUri(plain)

        val parsed = VmessFmt.parse(uri)

        assertEquals(EConfigType.VMESS, parsed?.configType)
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
    fun parse_plainVmessStdUriBackwardCompatible() {
        val link = "vmess://11111111-2222-4333-8444-555555555555@example.com:443" +
            "?security=tls&type=ws&host=example.com&path=%2Fvmess&sni=example.com#Plain"

        val parsed = VmessFmt.parse(link)

        assertEquals(EConfigType.VMESS, parsed?.configType)
        assertEquals("example.com", parsed?.server)
        assertEquals("443", parsed?.serverPort)
        assertNull(parsed?.dnsttEnabled)
        assertNull(parsed?.dnsttNS)
        assertFalse(parsed?.isDnsttEnabled() == true)
    }

    private fun vmessOneringProfile() = ProfileItem(
        configType = EConfigType.VMESS,
        remarks = "vmess onering",
        server = "support.zoom.us",
        serverPort = "443",
        password = "11111111-2222-4333-8444-555555555555",
        method = "auto",
        network = "ws",
        headerType = "none",
        host = "leaseweb4.svrkencang.web.id",
        path = "/vmess",
        security = "tls",
        sni = "leaseweb4.svrkencang.web.id",
        oneringEnabled = true,
        oneringBug = "chat.sociomile.com",
    )

    @Test
    fun roundTrip_vmessOneringLegacyLink() {
        val uri = "vmess://" + VmessFmt.toUri(vmessOneringProfile())

        val parsed = VmessFmt.parse(uri)

        assertEquals(EConfigType.VMESS, parsed?.configType)
        assertEquals("support.zoom.us", parsed?.server)
        assertEquals("443", parsed?.serverPort)
        assertEquals("ws", parsed?.network)
        assertEquals("tls", parsed?.security)
        // The link carries the combined SNI; the profile keeps the
        // real SNI plus the Onering toggle + bug domain.
        assertEquals("leaseweb4.svrkencang.web.id", parsed?.sni)
        assertEquals(true, parsed?.oneringEnabled)
        assertEquals("chat.sociomile.com", parsed?.oneringBug)
        // Re-exporting the parsed profile and parsing again keeps
        // the same Onering fields (the link is legacy base64-JSON, so
        // the combined SNI travels inside the JSON, not the URI).
        val reParsed = VmessFmt.parse("vmess://" + VmessFmt.toUri(parsed!!))
        assertEquals("leaseweb4.svrkencang.web.id", reParsed?.sni)
        assertEquals(true, reParsed?.oneringEnabled)
        assertEquals("chat.sociomile.com", reParsed?.oneringBug)
    }

    @Test
    fun parse_vmessOneringSniSplitsRealAndBug() {
        // A literal link as it would arrive from TB/TC (hand-built, not
        // via the exporter) so the format itself is the test subject.
        val link = "vmess://11111111-2222-4333-8444-555555555555@support.zoom.us:443" +
            "?security=tls&type=ws&host=leaseweb4.svrkencang.web.id&path=%2Fvmess" +
            "&sni=onering%3Aleaseweb4.svrkencang.web.id%3Achat.sociomile.com#Onering"

        val parsed = VmessFmt.parse(link)

        assertEquals("leaseweb4.svrkencang.web.id", parsed?.sni)
        assertEquals(true, parsed?.oneringEnabled)
        assertEquals("chat.sociomile.com", parsed?.oneringBug)
    }

    @Test
    fun parse_vmessPlainSniDoesNotEnableOnering() {
        val link = "vmess://11111111-2222-4333-8444-555555555555@example.com:443" +
            "?security=tls&type=ws&host=example.com&path=%2Fvmess&sni=example.com#Plain"

        val parsed = VmessFmt.parse(link)

        assertEquals("example.com", parsed?.sni)
        assertNull(parsed?.oneringEnabled)
        assertNull(parsed?.oneringBug)
    }

    @Test
    fun importOneFTunnel_vmessSlowdnsJson() {
        // A 1FTunnel VMess JSON link: the NS + pubkey ride as
        // "slowdns"/"slowdnskey", not slowdns_ns/slowdns_pubkey.
        // Built as a raw JSON string (not via the VmessQRCode
        // constructor) so the test compiles on code without the
        // fields and proves the parse reads them.
        val json = """{"v":"2","ps":"vmess dns","add":"example.com","port":"443","id":"11111111-2222-4333-8444-555555555555","aid":"0","scy":"auto","net":"ws","type":"none","host":"example.com","path":"/vmess","tls":"tls","sni":"example.com","slowdns":"ns.example.com","slowdnskey":"${"a".repeat(64)}"}"""
        val link = "vmess://" + Utils.encode(json)

        val parsed = VmessFmt.parse(link)

        assertEquals(true, parsed?.dnsttEnabled)
        assertEquals("ns.example.com", parsed?.dnsttNS)
        assertEquals("a".repeat(64), parsed?.dnsttPubkey)
        assertTrue(parsed?.isDnsttEnabled() == true)
        assertEquals("vmess dns", parsed?.remarks)
    }

    @Test
    fun importOneFTunnel_vmessExplicitSlowdnsNsWins() {
        // Both the Tapp names and the 1FTunnel names present in
        // the JSON: the explicit slowdns_ns/slowdns_pubkey win.
        val json = """{"v":"2","ps":"vmess dns","add":"example.com","port":"443","id":"11111111-2222-4333-8444-555555555555","aid":"0","scy":"auto","net":"ws","type":"none","host":"example.com","path":"/vmess","tls":"tls","sni":"example.com","slowdns_ns":"ns-explicit.example.com","slowdns_pubkey":"${"b".repeat(64)}","slowdns":"ns.example.com","slowdnskey":"${"a".repeat(64)}"}"""
        val link = "vmess://" + Utils.encode(json)

        val parsed = VmessFmt.parse(link)

        assertEquals("ns-explicit.example.com", parsed?.dnsttNS)
        assertEquals("b".repeat(64), parsed?.dnsttPubkey)
        assertTrue(parsed?.isDnsttEnabled() == true)
    }
}
