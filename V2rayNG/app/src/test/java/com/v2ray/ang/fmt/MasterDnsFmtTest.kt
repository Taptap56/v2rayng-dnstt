package com.v2ray.ang.fmt

import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class MasterDnsFmtTest {

    private fun masterDnsProfile() = ProfileItem(
        configType = EConfigType.MASTERDNS,
        remarks = "My MasterDns",
        server = "mdns.example.com",
        serverPort = "53",
        mdnsDomain = "mdns.example.com",
        mdnsKey = "0123456789abcdef0123456789abcdef",
        mdnsMethod = 2,
        mdnsResolvers = "1.1.1.1,1.0.0.1",
        mdnsRecordType = 64,
        mdnsTuning = "batch=2;dup=2;maxdown=900",
    )

    @Test
    fun parseMasterDnsLink() {
        val parsed = MasterDnsFmt.parse(
            "masterdns://mdns.example.com?key=0123456789abcdef0123456789abcdef" +
                "&method=2&resolver=1.1.1.1,1.0.0.1#My%20MasterDns"
        )

        assertEquals(EConfigType.MASTERDNS, parsed?.configType)
        assertEquals("mdns.example.com", parsed?.mdnsDomain)
        assertEquals("mdns.example.com", parsed?.server)
        assertEquals("53", parsed?.serverPort)
        assertEquals("0123456789abcdef0123456789abcdef", parsed?.mdnsKey)
        assertEquals(2, parsed?.mdnsMethod)
        assertEquals("1.1.1.1,1.0.0.1", parsed?.mdnsResolvers)
        // No rtype in the link -> HTTPS/1FT2 default.
        assertEquals(65, parsed?.mdnsRecordType)
        // No tuning in the link -> null (core defaults).
        assertNull(parsed?.mdnsTuning)
        assertEquals("My MasterDns", parsed?.remarks)
        assertTrue(parsed!!.isMasterDnsValid())
    }

    @Test
    fun toUriRoundTripsThroughParse() {
        val uri = "masterdns://" + MasterDnsFmt.toUri(masterDnsProfile())

        // The resolver comma stays a literal comma in the link.
        assertTrue(uri.contains("resolver=1.1.1.1,1.0.0.1"), uri)
        assertTrue(uri.contains("method=2"), uri)
        assertTrue(uri.contains("rtype=64"), uri)
        // Tuning rides URL-encoded (';'/'=' must not split the
        // query) and round-trips back to the raw string.
        assertTrue(uri.contains("tuning=batch%3D2%3Bdup%3D2%3Bmaxdown%3D900"), uri)

        val parsed = MasterDnsFmt.parse(uri)
        assertEquals(EConfigType.MASTERDNS, parsed?.configType)
        assertEquals("mdns.example.com", parsed?.mdnsDomain)
        assertEquals("0123456789abcdef0123456789abcdef", parsed?.mdnsKey)
        assertEquals(2, parsed?.mdnsMethod)
        assertEquals("1.1.1.1,1.0.0.1", parsed?.mdnsResolvers)
        assertEquals(64, parsed?.mdnsRecordType)
        assertEquals("batch=2;dup=2;maxdown=900", parsed?.mdnsTuning)
        assertEquals("My MasterDns", parsed?.remarks)
    }

    @Test
    fun parseRecordTypeValuesAndDefaults() {
        for ((rtype, expected) in listOf(
            "65" to 65, "64" to 64, "16" to 16,
            "0" to 65, "1" to 65, "abc" to 65,
        )) {
            val parsed = MasterDnsFmt.parse(
                "masterdns://mdns.example.com?key=abc&rtype=$rtype#Plain"
            )
            assertEquals(expected, parsed?.mdnsRecordType, "rtype=$rtype")
        }
        val noQuery = MasterDnsFmt.parse("masterdns://mdns.example.com#Plain")
        assertEquals(65, noQuery?.mdnsRecordType)
    }

    @Test
    fun keyAndRemarksAreUrlEncoded() {
        val profile = masterDnsProfile().apply {
            remarks = "a b&c#d"
            mdnsKey = "k+y/=z"
        }
        val uri = "masterdns://" + MasterDnsFmt.toUri(profile)
        val parsed = MasterDnsFmt.parse(uri)

        assertEquals("k+y/=z", parsed?.mdnsKey)
        assertEquals("a b&c#d", parsed?.remarks)
    }

    @Test
    fun parseDefaultsMethodAndResolversAlias() {
        val parsed = MasterDnsFmt.parse(
            "masterdns://mdns.example.com?key=abc&resolvers=8.8.8.8,%208.8.4.4#Plain"
        )
        assertEquals(2, parsed?.mdnsMethod)
        assertEquals("8.8.8.8,8.8.4.4", parsed?.mdnsResolvers)

        val noQuery = MasterDnsFmt.parse("masterdns://mdns.example.com#Plain")
        assertEquals(2, noQuery?.mdnsMethod)
        assertNull(noQuery?.mdnsKey)
        assertNull(noQuery?.mdnsResolvers)
    }

    @Test
    fun parseOutOfRangeMethodBecomesChaCha20() {
        for (method in listOf("0", "6", "abc")) {
            val parsed = MasterDnsFmt.parse(
                "masterdns://mdns.example.com?key=abc&method=$method#Plain"
            )
            assertEquals(2, parsed?.mdnsMethod)
        }
        val xor = MasterDnsFmt.parse("masterdns://mdns.example.com?key=abc&method=1#Plain")
        assertEquals(1, xor?.mdnsMethod)
        val aes = MasterDnsFmt.parse("masterdns://mdns.example.com?key=abc&method=5#Plain")
        assertEquals(5, aes?.mdnsMethod)
    }

    @Test
    fun parseRejectsBareScheme() {
        assertNull(MasterDnsFmt.parse("masterdns://"))
    }

    @Test
    fun toUriDefaultsResolverAndMethod() {
        val profile = masterDnsProfile().apply {
            mdnsMethod = null
            mdnsResolvers = null
        }
        profile.mdnsRecordType = null
        val uri = MasterDnsFmt.toUri(profile)
        assertTrue(uri.contains("method=2"), uri)
        assertTrue(uri.contains("resolver=1.1.1.1"), uri)
        // Unset record type shares as the 65 default.
        assertTrue(uri.contains("rtype=65"), uri)
        // Unset tuning is not written at all (pre-fix25 link).
        profile.mdnsTuning = null
        assertTrue(!MasterDnsFmt.toUri(profile).contains("tuning="))
    }
}
