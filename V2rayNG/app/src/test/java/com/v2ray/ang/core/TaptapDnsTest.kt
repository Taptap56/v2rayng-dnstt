package com.v2ray.ang.core

import com.v2ray.ang.AppConfig
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.util.JsonUtil
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * Native TaptapDNS outbound (protocol "taptapdns" in the
 * forked core), replacing the MasterDnsVPN entry in place. Only pure builders are tested here: convert()
 * reads MMKV and cannot run on plain JVM tests, so the builder
 * is internal for tests.
 */
class TaptapDnsTest {

    private fun taptapDnsProfile(
        domain: String? = "mdns.example.com",
        key: String? = "0123456789abcdef0123456789abcdef",
        method: Int? = 2,
        resolvers: String? = "1.1.1.1,1.0.0.1",
        relay: String? = null,
        recordType: Int? = null,
        tuning: String? = null,
    ) = ProfileItem(
        configType = EConfigType.TAPTAPDNS,
        server = domain,
        serverPort = "53",
        mdnsDomain = domain,
        mdnsKey = key,
        mdnsMethod = method,
        mdnsResolvers = resolvers,
        mdnsRelay = relay,
        mdnsRecordType = recordType,
        mdnsTuning = tuning,
    )

    @Test
    fun taptapDnsValidWhenDomainAndKeyPresent() {
        assertTrue(taptapDnsProfile().isTaptapDnsValid())
        assertTrue(taptapDnsProfile(method = null).isTaptapDnsValid())
        assertTrue(taptapDnsProfile(method = 0).isTaptapDnsValid())
        assertTrue(taptapDnsProfile(method = 1).isTaptapDnsValid())
        assertTrue(taptapDnsProfile(method = 5).isTaptapDnsValid())
        // NONE needs no key; the legacy null method (ChaCha20
        // default) still does.
        assertTrue(taptapDnsProfile(method = 0, key = null).isTaptapDnsValid())
        assertTrue(taptapDnsProfile(method = 0, key = "").isTaptapDnsValid())
        assertFalse(taptapDnsProfile(method = null, key = null).isTaptapDnsValid())
        // Record type: null (pre-fix24) and 16/64/65 are valid.
        assertTrue(taptapDnsProfile(recordType = null).isTaptapDnsValid())
        assertTrue(taptapDnsProfile(recordType = 16).isTaptapDnsValid())
        assertTrue(taptapDnsProfile(recordType = 64).isTaptapDnsValid())
        assertTrue(taptapDnsProfile(recordType = 65).isTaptapDnsValid())
    }

    @Test
    fun taptapDnsInvalidWhenDomainOrKeyMissingOrMethodOutOfRange() {
        assertFalse(taptapDnsProfile(domain = null).isTaptapDnsValid())
        assertFalse(taptapDnsProfile(domain = "  ").isTaptapDnsValid())
        assertFalse(taptapDnsProfile(key = null).isTaptapDnsValid())
        assertFalse(taptapDnsProfile(key = "").isTaptapDnsValid())
        assertFalse(taptapDnsProfile(method = 6).isTaptapDnsValid())
        assertFalse(taptapDnsProfile(method = -1).isTaptapDnsValid())
        assertFalse(taptapDnsProfile(recordType = 1).isTaptapDnsValid())
        assertFalse(taptapDnsProfile(recordType = 0).isTaptapDnsValid())
        assertFalse(taptapDnsProfile().copy(configType = EConfigType.VMESS).isTaptapDnsValid())
    }

    @Test
    fun taptapDnsFieldsNullByDefault() {
        val profile = ProfileItem(configType = EConfigType.TAPTAPDNS)
        assertNull(profile.mdnsDomain)
        assertNull(profile.mdnsKey)
        assertNull(profile.mdnsMethod)
        assertNull(profile.mdnsResolvers)
        assertNull(profile.mdnsRecordType)
        assertNull(profile.mdnsTuning)
        assertFalse(profile.isTaptapDnsValid())
    }

    @Test
    fun taptapDnsOutboundMatchesCoreContract() {
        val outbound = CoreOutboundBuilder.toOutboundTaptapDns(taptapDnsProfile())!!

        assertEquals(AppConfig.TAPTAPDNS, outbound.protocol)
        assertEquals("mdns.example.com", outbound.settings?.domain)
        assertEquals("0123456789abcdef0123456789abcdef", outbound.settings?.key)
        assertEquals(2, outbound.settings?.method)
        assertEquals(listOf("1.1.1.1", "1.0.0.1"), outbound.settings?.resolvers)
        assertNull(outbound.streamSettings)

        // The core contract wants method as a JSON number and
        // resolvers as a JSON array.
        val json = JsonUtil.toJson(outbound).orEmpty()
        assertTrue(json.contains("\"protocol\":\"taptapdns\""), json)
        assertTrue(json.contains("\"domain\":\"mdns.example.com\""), json)
        assertTrue(json.contains("\"method\":2"), json)
        assertTrue(json.contains("\"resolvers\":[\"1.1.1.1\",\"1.0.0.1\"]"), json)
        // fix24: no record type stored -> HTTPS/1FT2 (65) is
        // sent explicitly under the core's snake_case key.
        assertEquals(65, outbound.settings?.recordType)
        assertTrue(json.contains("\"record_type\":65"), json)
    }

    @Test
    fun taptapDnsRecordTypeValuesAndDefaults() {
        assertEquals(16, AppConfig.TAPTAPDNS_RECORD_TXT)
        assertEquals(64, AppConfig.TAPTAPDNS_RECORD_SVCB)
        assertEquals(65, AppConfig.TAPTAPDNS_RECORD_HTTPS)
        assertEquals(65, AppConfig.TAPTAPDNS_DEFAULT_RECORD_TYPE)
        for (recordType in listOf(16, 64, 65)) {
            val outbound = CoreOutboundBuilder.toOutboundTaptapDns(
                taptapDnsProfile(recordType = recordType)
            )!!
            assertEquals(recordType, outbound.settings?.recordType)
            val json = JsonUtil.toJson(outbound).orEmpty()
            assertTrue(json.contains("\"record_type\":$recordType"), json)
        }
        // Unset/invalid (incl. pre-fix24 entries) -> 65, never
        // the core-rejected values.
        for (recordType in listOf(null, 0, 1, 63, -1)) {
            val outbound = CoreOutboundBuilder.toOutboundTaptapDns(
                taptapDnsProfile(recordType = recordType)
            )!!
            assertEquals(65, outbound.settings?.recordType)
        }
    }

    @Test
    fun recordTypeAbsentFromOtherOutbounds() {
        // Only the TaptapDNS builder sets recordType; Gson omits
        // the null, so it never leaks into other outbounds.
        val outbound = CoreOutboundBuilder.createInitOutbound(EConfigType.VMESS)!!
        assertNull(outbound.settings?.recordType)
        val json = JsonUtil.toJson(outbound).orEmpty()
        assertFalse(json.contains("record_type"), json)
    }

    @Test
    fun taptapDnsMethodValuesAreEncryptionMethodIds() {
        assertEquals(0, AppConfig.TAPTAPDNS_METHOD_NONE)
        assertEquals(1, AppConfig.TAPTAPDNS_METHOD_XOR)
        assertEquals(2, AppConfig.TAPTAPDNS_METHOD_CHACHA20)
        assertEquals(3, AppConfig.TAPTAPDNS_METHOD_AES128_GCM)
        assertEquals(4, AppConfig.TAPTAPDNS_METHOD_AES192_GCM)
        assertEquals(5, AppConfig.TAPTAPDNS_METHOD_AES256_GCM)
        assertEquals(2, AppConfig.TAPTAPDNS_DEFAULT_METHOD)
        for (method in 0..5) {
            val outbound = CoreOutboundBuilder.toOutboundTaptapDns(
                taptapDnsProfile(method = method)
            )!!
            assertEquals(method, outbound.settings?.method)
        }
    }

    @Test
    fun taptapDnsMethodDefaultsToChaCha20WhenUnsetOrOutOfRange() {
        // Explicit 0 is NONE and stays 0; only unset/out-of-range
        // falls back to ChaCha20.
        val none = CoreOutboundBuilder.toOutboundTaptapDns(
            taptapDnsProfile(method = 0, key = null)
        )!!
        assertEquals(0, none.settings?.method)
        for (method in listOf(null, 6, -1)) {
            val outbound = CoreOutboundBuilder.toOutboundTaptapDns(
                taptapDnsProfile(method = method)
            )!!
            assertEquals(2, outbound.settings?.method)
        }
    }

    @Test
    fun taptapDnsResolversSplitTrimAndDefault() {
        assertEquals(
            listOf("1.1.1.1", "1.0.0.1"),
            CoreOutboundBuilder.taptapDnsResolversFor(
                taptapDnsProfile(resolvers = " 1.1.1.1 , 1.0.0.1 ,")
            )
        )
        assertEquals(
            listOf("8.8.8.8"),
            CoreOutboundBuilder.taptapDnsResolversFor(
                taptapDnsProfile(resolvers = "8.8.8.8,8.8.8.8")
            )
        )
        for (resolvers in listOf(null, "", "  ", ",")) {
            assertEquals(
                listOf("1.1.1.1", "1.0.0.1", "8.8.8.8"),
                CoreOutboundBuilder.taptapDnsResolversFor(
                    taptapDnsProfile(resolvers = resolvers)
                )
            )
        }
    }

    @Test
    fun taptapDnsDomainFallsBackToMirroredServer() {
        val profile = taptapDnsProfile(domain = null).apply {
            server = "mdns.example.com"
        }
        val outbound = CoreOutboundBuilder.toOutboundTaptapDns(profile)!!
        assertEquals("mdns.example.com", outbound.settings?.domain)
    }

    @Test
    fun taptapDnsRelayPassedThroughWhenSet() {
        val outbound = CoreOutboundBuilder.toOutboundTaptapDns(
            taptapDnsProfile(relay = " 203.0.113.7 ")
        )!!
        // Bare host/IP gets the default relay port 7300 (fix40).
        assertEquals("203.0.113.7:7300", outbound.settings?.relay)
        val json = JsonUtil.toJson(outbound).orEmpty()
        assertTrue(json.contains("\"relay\":\"203.0.113.7:7300\""), json)
        // An explicit port is kept as entered.
        val explicit = CoreOutboundBuilder.toOutboundTaptapDns(
            taptapDnsProfile(relay = "203.0.113.7:7301")
        )!!
        assertEquals("203.0.113.7:7301", explicit.settings?.relay)
        // Unset relay stays absent so the core derives it.
        val noRelay = CoreOutboundBuilder.toOutboundTaptapDns(taptapDnsProfile())!!
        assertNull(noRelay.settings?.relay)
    }

    @Test
    fun taptapDnsTuningPassedThroughWhenSet() {
        val outbound = CoreOutboundBuilder.toOutboundTaptapDns(
            taptapDnsProfile(tuning = "workers=6;fecparity=4;window=4096 ")
        )!!
        assertEquals("workers=6;fecparity=4;window=4096", outbound.settings?.tuning)
        val json = JsonUtil.toJson(outbound).orEmpty()
        // Gson HTML-escapes '=' as \u003d in the JSON text;
        // the core's JSON parser decodes it back.
        assertTrue(json.contains("\"tuning\":\"workers"), json)
        assertTrue(json.contains("window"), json)
        // Blank/unset tuning stays absent so the core's
        // defaults apply; other outbounds never carry it.
        for (tuning in listOf(null, "", "   ")) {
            val plain = CoreOutboundBuilder.toOutboundTaptapDns(
                taptapDnsProfile(tuning = tuning)
            )!!
            assertNull(plain.settings?.tuning)
            assertFalse(JsonUtil.toJson(plain).orEmpty().contains("tuning"))
        }
        val vmess = CoreOutboundBuilder.createInitOutbound(EConfigType.VMESS)!!
        assertNull(vmess.settings?.tuning)
    }

    @Test
    fun shadowsocksMethodStaysAJsonString() {
        // OutSettingsBean.method is Any so TaptapDNS can send a
        // number; Shadowsocks must keep sending its cipher name.
        val outbound = CoreOutboundBuilder.createInitOutbound(EConfigType.SHADOWSOCKS)!!
        outbound.settings?.method = "aes-128-gcm"
        val json = JsonUtil.toJson(outbound).orEmpty()
        assertTrue(json.contains("\"method\":\"aes-128-gcm\""), json)
    }

    @Test
    fun legacyMasterDnsStoredProfileMigratesUntouched() {
        // Exactly what an older build stored in MMKV: Gson JSON
        // with the enum NAME "MASTERDNS" and mdns* field keys.
        val stored = """
            {"configVersion":4,"configType":"MASTERDNS",
             "remarks":"legacy entry","server":"mdns.example.com",
             "serverPort":"53","mdnsDomain":"mdns.example.com",
             "mdnsKey":"0123456789abcdef0123456789abcdef",
             "mdnsMethod":3,"mdnsResolvers":"1.1.1.1,8.8.8.8",
             "mdnsRelay":"203.0.113.7","mdnsRecordType":64,
             "mdnsTuning":"batch=1;dup=1;setupdup=2;maxdown=1200;mindown=100;maxup=150;workers=6;ping=0.05;nackdelay=0.03;nackrep=0.4;strategy=9;microburst=0","mdnsBlockQuic":false}
        """.trimIndent()
        // The decode path (MmkvManager.decodeServerConfig)
        // detects the legacy enum name and migrates tuning.
        assertTrue(AppConfig.isLegacyTaptapDnsStoredJson(stored))
        val profile = JsonUtil.fromJson(stored, ProfileItem::class.java)!!
        profile.migrateLegacyTaptapDnsTuning()

        assertEquals(EConfigType.TAPTAPDNS, profile.configType)
        assertEquals(11, profile.configType.value)
        assertEquals("taptapdns://", profile.configType.protocolScheme)
        assertEquals("legacy entry", profile.remarks)
        assertEquals("mdns.example.com", profile.mdnsDomain)
        assertEquals("0123456789abcdef0123456789abcdef", profile.mdnsKey)
        assertEquals(3, profile.mdnsMethod)
        assertEquals("1.1.1.1,8.8.8.8", profile.mdnsResolvers)
        assertEquals("203.0.113.7", profile.mdnsRelay)
        assertEquals(64, profile.mdnsRecordType)
        // Every legacy tuning key is stripped (incl. workers=6,
        // which the new core would honor at its old small value
        // instead of its default 32): tuning ends up empty.
        assertNull(profile.mdnsTuning)
        assertEquals(false, profile.mdnsBlockQuic)
        assertFalse(profile.isTaptapDnsBlockQuic())
        assertTrue(profile.isTaptapDnsValid())

        // The migrated entry builds the taptapdns outbound with
        // the same settings fields as the old masterdns one.
        val outbound = CoreOutboundBuilder.toOutboundTaptapDns(profile)!!
        assertEquals("taptapdns", outbound.protocol)
        assertEquals("mdns.example.com", outbound.settings?.domain)
        assertEquals(3, outbound.settings?.method)
        assertEquals(64, outbound.settings?.recordType)
        assertNull(outbound.settings?.tuning)

        // Re-saving writes the new enum name but keeps the mdns*
        // keys, so the stored shape stays stable.
        val resaved = JsonUtil.toJson(profile).orEmpty()
        assertTrue(resaved.contains("\"configType\":\"TAPTAPDNS\""), resaved)
        assertTrue(resaved.contains("\"mdnsDomain\":\"mdns.example.com\""), resaved)
        assertTrue(resaved.contains("\"mdnsBlockQuic\":false"), resaved)
    }

    @Test
    fun legacyMasterDnsStoredProfileWithDefaultsMigrates() {
        // Minimal legacy entry: no record type, no tuning, no
        // Block QUIC flag (all predate those fields).
        val stored = """
            {"configType":"MASTERDNS","remarks":"old",
             "server":"mdns.example.com","serverPort":"53",
             "mdnsDomain":"mdns.example.com","mdnsKey":"abc",
             "mdnsMethod":2,"mdnsResolvers":"1.1.1.1"}
        """.trimIndent()
        // The decode path (MmkvManager.decodeServerConfig)
        // detects the legacy enum name and migrates tuning.
        assertTrue(AppConfig.isLegacyTaptapDnsStoredJson(stored))
        val profile = JsonUtil.fromJson(stored, ProfileItem::class.java)!!
        profile.migrateLegacyTaptapDnsTuning()

        assertEquals(EConfigType.TAPTAPDNS, profile.configType)
        assertNull(profile.mdnsRecordType)
        assertNull(profile.mdnsTuning)
        assertNull(profile.mdnsBlockQuic)
        // Block QUIC defaults on, record type defaults to 1FT2.
        assertTrue(profile.isTaptapDnsBlockQuic())
        val outbound = CoreOutboundBuilder.toOutboundTaptapDns(profile)!!
        assertEquals(65, outbound.settings?.recordType)
        assertNull(outbound.settings?.tuning)
    }

    @Test
    fun legacyTuningSanitizerDropsOldKeysKeepsNewOnes() {
        // Mixed string: legacy keys go, new/unknown keys stay.
        assertEquals(
            "fecparity=4;window=4096;hold=250",
            AppConfig.taptapDnsSanitizeLegacyTuning(
                "batch=1;fecparity=4;workers=6;window=4096;nackrep=0.4;hold=250"
            )
        )
        // Case/space tolerant; all-legacy or blank -> null.
        assertNull(AppConfig.taptapDnsSanitizeLegacyTuning(" Workers = 6 ; DUP=1 "))
        assertNull(AppConfig.taptapDnsSanitizeLegacyTuning(""))
        assertNull(AppConfig.taptapDnsSanitizeLegacyTuning(null))
        // The sanitizer only ever runs on legacy tuning, where
        // workers is a legacy key and always goes; a deliberate
        // new workers= in a taptapdns:// link or the editor is
        // never sanitized (see TaptapDnsFmtTest).
        assertEquals(
            "fecdata=16;balanced=1;blockquic=1",
            AppConfig.taptapDnsSanitizeLegacyTuning(
                "workers=32;fecdata=16;balanced=1;blockquic=1"
            )
        )
        // Legacy detection: compact + pretty stored JSON only.
        assertTrue(
            AppConfig.isLegacyTaptapDnsStoredJson(
                "{\"configType\": \"MASTERDNS\"}"
            )
        )
        assertFalse(
            AppConfig.isLegacyTaptapDnsStoredJson(
                "{\"configType\":\"TAPTAPDNS\"}"
            )
        )
    }
}
