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
 * Native MasterDnsVPN outbound (protocol "masterdns" in the
 * forked core). Only pure builders are tested here: convert()
 * reads MMKV and cannot run on plain JVM tests, so the builder
 * is internal for tests.
 */
class MasterDnsTest {

    private fun masterDnsProfile(
        domain: String? = "mdns.example.com",
        key: String? = "0123456789abcdef0123456789abcdef",
        method: Int? = 2,
        resolvers: String? = "1.1.1.1,1.0.0.1",
        relay: String? = null,
        recordType: Int? = null,
        tuning: String? = null,
    ) = ProfileItem(
        configType = EConfigType.MASTERDNS,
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
    fun masterDnsValidWhenDomainAndKeyPresent() {
        assertTrue(masterDnsProfile().isMasterDnsValid())
        assertTrue(masterDnsProfile(method = null).isMasterDnsValid())
        assertTrue(masterDnsProfile(method = 1).isMasterDnsValid())
        assertTrue(masterDnsProfile(method = 5).isMasterDnsValid())
        // Record type: null (pre-fix24) and 16/64/65 are valid.
        assertTrue(masterDnsProfile(recordType = null).isMasterDnsValid())
        assertTrue(masterDnsProfile(recordType = 16).isMasterDnsValid())
        assertTrue(masterDnsProfile(recordType = 64).isMasterDnsValid())
        assertTrue(masterDnsProfile(recordType = 65).isMasterDnsValid())
    }

    @Test
    fun masterDnsInvalidWhenDomainOrKeyMissingOrMethodOutOfRange() {
        assertFalse(masterDnsProfile(domain = null).isMasterDnsValid())
        assertFalse(masterDnsProfile(domain = "  ").isMasterDnsValid())
        assertFalse(masterDnsProfile(key = null).isMasterDnsValid())
        assertFalse(masterDnsProfile(key = "").isMasterDnsValid())
        assertFalse(masterDnsProfile(method = 0).isMasterDnsValid())
        assertFalse(masterDnsProfile(method = 6).isMasterDnsValid())
        assertFalse(masterDnsProfile(recordType = 1).isMasterDnsValid())
        assertFalse(masterDnsProfile(recordType = 0).isMasterDnsValid())
        assertFalse(masterDnsProfile().copy(configType = EConfigType.VMESS).isMasterDnsValid())
    }

    @Test
    fun masterDnsFieldsNullByDefault() {
        val profile = ProfileItem(configType = EConfigType.MASTERDNS)
        assertNull(profile.mdnsDomain)
        assertNull(profile.mdnsKey)
        assertNull(profile.mdnsMethod)
        assertNull(profile.mdnsResolvers)
        assertNull(profile.mdnsRecordType)
        assertNull(profile.mdnsTuning)
        assertFalse(profile.isMasterDnsValid())
    }

    @Test
    fun masterDnsOutboundMatchesCoreContract() {
        val outbound = CoreOutboundBuilder.toOutboundMasterDns(masterDnsProfile())!!

        assertEquals(AppConfig.MASTERDNS, outbound.protocol)
        assertEquals("mdns.example.com", outbound.settings?.domain)
        assertEquals("0123456789abcdef0123456789abcdef", outbound.settings?.key)
        assertEquals(2, outbound.settings?.method)
        assertEquals(listOf("1.1.1.1", "1.0.0.1"), outbound.settings?.resolvers)
        assertNull(outbound.streamSettings)

        // The core contract wants method as a JSON number and
        // resolvers as a JSON array.
        val json = JsonUtil.toJson(outbound).orEmpty()
        assertTrue(json.contains("\"protocol\":\"masterdns\""), json)
        assertTrue(json.contains("\"domain\":\"mdns.example.com\""), json)
        assertTrue(json.contains("\"method\":2"), json)
        assertTrue(json.contains("\"resolvers\":[\"1.1.1.1\",\"1.0.0.1\"]"), json)
        // fix24: no record type stored -> HTTPS/1FT2 (65) is
        // sent explicitly under the core's snake_case key.
        assertEquals(65, outbound.settings?.recordType)
        assertTrue(json.contains("\"record_type\":65"), json)
    }

    @Test
    fun masterDnsRecordTypeValuesAndDefaults() {
        assertEquals(16, AppConfig.MASTERDNS_RECORD_TXT)
        assertEquals(64, AppConfig.MASTERDNS_RECORD_SVCB)
        assertEquals(65, AppConfig.MASTERDNS_RECORD_HTTPS)
        assertEquals(65, AppConfig.MASTERDNS_DEFAULT_RECORD_TYPE)
        for (recordType in listOf(16, 64, 65)) {
            val outbound = CoreOutboundBuilder.toOutboundMasterDns(
                masterDnsProfile(recordType = recordType)
            )!!
            assertEquals(recordType, outbound.settings?.recordType)
            val json = JsonUtil.toJson(outbound).orEmpty()
            assertTrue(json.contains("\"record_type\":$recordType"), json)
        }
        // Unset/invalid (incl. pre-fix24 entries) -> 65, never
        // the core-rejected values.
        for (recordType in listOf(null, 0, 1, 63, -1)) {
            val outbound = CoreOutboundBuilder.toOutboundMasterDns(
                masterDnsProfile(recordType = recordType)
            )!!
            assertEquals(65, outbound.settings?.recordType)
        }
    }

    @Test
    fun recordTypeAbsentFromOtherOutbounds() {
        // Only the masterdns builder sets recordType; Gson omits
        // the null, so it never leaks into other outbounds.
        val outbound = CoreOutboundBuilder.createInitOutbound(EConfigType.VMESS)!!
        assertNull(outbound.settings?.recordType)
        val json = JsonUtil.toJson(outbound).orEmpty()
        assertFalse(json.contains("record_type"), json)
    }

    @Test
    fun masterDnsMethodValuesAreDataEncryptionMethodIds() {
        // internal/security EncryptionMethodName in MasterDnsVPN.
        assertEquals(1, AppConfig.MASTERDNS_METHOD_XOR)
        assertEquals(2, AppConfig.MASTERDNS_METHOD_CHACHA20)
        assertEquals(3, AppConfig.MASTERDNS_METHOD_AES128_GCM)
        assertEquals(4, AppConfig.MASTERDNS_METHOD_AES192_GCM)
        assertEquals(5, AppConfig.MASTERDNS_METHOD_AES256_GCM)
        assertEquals(2, AppConfig.MASTERDNS_DEFAULT_METHOD)
        for (method in 1..5) {
            val outbound = CoreOutboundBuilder.toOutboundMasterDns(
                masterDnsProfile(method = method)
            )!!
            assertEquals(method, outbound.settings?.method)
        }
    }

    @Test
    fun masterDnsMethodDefaultsToChaCha20WhenUnsetOrOutOfRange() {
        for (method in listOf(null, 0, 6, -1)) {
            val outbound = CoreOutboundBuilder.toOutboundMasterDns(
                masterDnsProfile(method = method)
            )!!
            assertEquals(2, outbound.settings?.method)
        }
    }

    @Test
    fun masterDnsResolversSplitTrimAndDefault() {
        assertEquals(
            listOf("1.1.1.1", "1.0.0.1"),
            CoreOutboundBuilder.masterDnsResolversFor(
                masterDnsProfile(resolvers = " 1.1.1.1 , 1.0.0.1 ,")
            )
        )
        assertEquals(
            listOf("8.8.8.8"),
            CoreOutboundBuilder.masterDnsResolversFor(
                masterDnsProfile(resolvers = "8.8.8.8,8.8.8.8")
            )
        )
        for (resolvers in listOf(null, "", "  ", ",")) {
            assertEquals(
                listOf("1.1.1.1", "1.0.0.1", "8.8.8.8"),
                CoreOutboundBuilder.masterDnsResolversFor(
                    masterDnsProfile(resolvers = resolvers)
                )
            )
        }
    }

    @Test
    fun masterDnsDomainFallsBackToMirroredServer() {
        val profile = masterDnsProfile(domain = null).apply {
            server = "mdns.example.com"
        }
        val outbound = CoreOutboundBuilder.toOutboundMasterDns(profile)!!
        assertEquals("mdns.example.com", outbound.settings?.domain)
    }

    @Test
    fun masterDnsRelayPassedThroughWhenSet() {
        val outbound = CoreOutboundBuilder.toOutboundMasterDns(
            masterDnsProfile(relay = " 203.0.113.7 ")
        )!!
        assertEquals("203.0.113.7", outbound.settings?.relay)
        val json = JsonUtil.toJson(outbound).orEmpty()
        assertTrue(json.contains("\"relay\":\"203.0.113.7\""), json)
        // Unset relay stays absent so the core derives it.
        val noRelay = CoreOutboundBuilder.toOutboundMasterDns(masterDnsProfile())!!
        assertNull(noRelay.settings?.relay)
    }

    @Test
    fun masterDnsTuningPassedThroughWhenSet() {
        val outbound = CoreOutboundBuilder.toOutboundMasterDns(
            masterDnsProfile(tuning = " batch=2;dup=2;maxdown=900 ")
        )!!
        assertEquals("batch=2;dup=2;maxdown=900", outbound.settings?.tuning)
        val json = JsonUtil.toJson(outbound).orEmpty()
        // Gson HTML-escapes '=' as \u003d in the JSON text;
        // the core's JSON parser decodes it back.
        assertTrue(json.contains("\"tuning\":\"batch"), json)
        assertTrue(json.contains("maxdown"), json)
        // Blank/unset tuning stays absent so the core's fix25
        // defaults apply; other outbounds never carry it.
        for (tuning in listOf(null, "", "   ")) {
            val plain = CoreOutboundBuilder.toOutboundMasterDns(
                masterDnsProfile(tuning = tuning)
            )!!
            assertNull(plain.settings?.tuning)
            assertFalse(JsonUtil.toJson(plain).orEmpty().contains("tuning"))
        }
        val vmess = CoreOutboundBuilder.createInitOutbound(EConfigType.VMESS)!!
        assertNull(vmess.settings?.tuning)
    }

    @Test
    fun shadowsocksMethodStaysAJsonString() {
        // OutSettingsBean.method is Any so MasterDnsVPN can send a
        // number; Shadowsocks must keep sending its cipher name.
        val outbound = CoreOutboundBuilder.createInitOutbound(EConfigType.SHADOWSOCKS)!!
        outbound.settings?.method = "aes-128-gcm"
        val json = JsonUtil.toJson(outbound).orEmpty()
        assertTrue(json.contains("\"method\":\"aes-128-gcm\""), json)
    }
}
