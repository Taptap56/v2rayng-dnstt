package com.v2ray.ang.fmt

import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class TaptapDnsFmtTest {

    private fun taptapDnsProfile() = ProfileItem(
        configType = EConfigType.TAPTAPDNS,
        remarks = "My TaptapDns",
        server = "mdns.example.com",
        serverPort = "53",
        mdnsDomain = "mdns.example.com",
        mdnsKey = "0123456789abcdef0123456789abcdef",
        mdnsMethod = 2,
        mdnsResolvers = "1.1.1.1,1.0.0.1",
        mdnsRecordType = 64,
        mdnsTuning = "workers=6;fecparity=4;window=4096",
    )

    @Test
    fun parseTaptapDnsLink() {
        val parsed = TaptapDnsFmt.parse(
            "taptapdns://mdns.example.com?key=0123456789abcdef0123456789abcdef" +
                "&method=2&resolver=1.1.1.1,1.0.0.1#My%20TaptapDns"
        )

        assertEquals(EConfigType.TAPTAPDNS, parsed?.configType)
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
        assertEquals("My TaptapDns", parsed?.remarks)
        assertTrue(parsed!!.isTaptapDnsValid())
    }

    @Test
    fun toUriRoundTripsThroughParse() {
        val uri = "taptapdns://" + TaptapDnsFmt.toUri(taptapDnsProfile())

        // The resolver comma stays a literal comma in the link.
        assertTrue(uri.contains("resolver=1.1.1.1,1.0.0.1"), uri)
        assertTrue(uri.contains("method=2"), uri)
        assertTrue(uri.contains("rtype=64"), uri)
        // Tuning rides URL-encoded (';'/'=' must not split the
        // query) and round-trips back to the raw string.
        assertTrue(uri.contains("tuning=workers%3D6%3Bfecparity%3D4%3Bwindow%3D4096"), uri)

        val parsed = TaptapDnsFmt.parse(uri)
        assertEquals(EConfigType.TAPTAPDNS, parsed?.configType)
        assertEquals("mdns.example.com", parsed?.mdnsDomain)
        assertEquals("0123456789abcdef0123456789abcdef", parsed?.mdnsKey)
        assertEquals(2, parsed?.mdnsMethod)
        assertEquals("1.1.1.1,1.0.0.1", parsed?.mdnsResolvers)
        assertEquals(64, parsed?.mdnsRecordType)
        assertEquals("workers=6;fecparity=4;window=4096", parsed?.mdnsTuning)
        assertEquals("My TaptapDns", parsed?.remarks)
    }

    @Test
    fun parseRecordTypeValuesAndDefaults() {
        for ((rtype, expected) in listOf(
            "65" to 65, "64" to 64, "16" to 16,
            "0" to 65, "1" to 65, "abc" to 65,
        )) {
            val parsed = TaptapDnsFmt.parse(
                "taptapdns://mdns.example.com?key=abc&rtype=$rtype#Plain"
            )
            assertEquals(expected, parsed?.mdnsRecordType, "rtype=$rtype")
        }
        val noQuery = TaptapDnsFmt.parse("taptapdns://mdns.example.com#Plain")
        assertEquals(65, noQuery?.mdnsRecordType)
    }

    @Test
    fun keyAndRemarksAreUrlEncoded() {
        val profile = taptapDnsProfile().apply {
            remarks = "a b&c#d"
            mdnsKey = "k+y/=z"
        }
        val uri = "taptapdns://" + TaptapDnsFmt.toUri(profile)
        val parsed = TaptapDnsFmt.parse(uri)

        assertEquals("k+y/=z", parsed?.mdnsKey)
        assertEquals("a b&c#d", parsed?.remarks)
    }

    @Test
    fun parseDefaultsMethodAndResolversAlias() {
        val parsed = TaptapDnsFmt.parse(
            "taptapdns://mdns.example.com?key=abc&resolvers=8.8.8.8,%208.8.4.4#Plain"
        )
        assertEquals(2, parsed?.mdnsMethod)
        assertEquals("8.8.8.8,8.8.4.4", parsed?.mdnsResolvers)

        val noQuery = TaptapDnsFmt.parse("taptapdns://mdns.example.com#Plain")
        assertEquals(2, noQuery?.mdnsMethod)
        assertNull(noQuery?.mdnsKey)
        assertNull(noQuery?.mdnsResolvers)
    }

    @Test
    fun parseOutOfRangeMethodBecomesChaCha20() {
        for (method in listOf("6", "-1", "abc")) {
            val parsed = TaptapDnsFmt.parse(
                "taptapdns://mdns.example.com?key=abc&method=$method#Plain"
            )
            assertEquals(2, parsed?.mdnsMethod)
        }
        val xor = TaptapDnsFmt.parse("taptapdns://mdns.example.com?key=abc&method=1#Plain")
        assertEquals(1, xor?.mdnsMethod)
        val aes = TaptapDnsFmt.parse("taptapdns://mdns.example.com?key=abc&method=5#Plain")
        assertEquals(5, aes?.mdnsMethod)
        // Explicit method=0 is NONE now, and needs no key.
        val none = TaptapDnsFmt.parse("taptapdns://mdns.example.com?method=0#Plain")
        assertEquals(0, none?.mdnsMethod)
        assertNull(none?.mdnsKey)
        assertTrue(none!!.isTaptapDnsValid())
    }

    @Test
    fun legacyMasterDnsLinkImportsAsSameTaptapDnsEntry() {
        val legacy = TaptapDnsFmt.parse(
            "masterdns://mdns.example.com?key=0123456789abcdef0123456789abcdef" +
                "&method=3&resolver=1.1.1.1,8.8.8.8&relay=203.0.113.7" +
                "&rtype=64&tuning=batch%3D1%3Bworkers%3D6%3Bwindow%3D4096#Legacy"
        )
        val current = TaptapDnsFmt.parse(
            "taptapdns://mdns.example.com?key=0123456789abcdef0123456789abcdef" +
                "&method=3&resolver=1.1.1.1,8.8.8.8&relay=203.0.113.7" +
                "&rtype=64&tuning=batch%3D1%3Bworkers%3D6%3Bwindow%3D4096#Legacy"
        )

        assertEquals(EConfigType.TAPTAPDNS, legacy?.configType)
        assertEquals(current?.configType, legacy?.configType)
        assertEquals(current?.remarks, legacy?.remarks)
        assertEquals(current?.server, legacy?.server)
        assertEquals(current?.serverPort, legacy?.serverPort)
        assertEquals(current?.mdnsDomain, legacy?.mdnsDomain)
        assertEquals(current?.mdnsKey, legacy?.mdnsKey)
        assertEquals(current?.mdnsMethod, legacy?.mdnsMethod)
        assertEquals(current?.mdnsResolvers, legacy?.mdnsResolvers)
        assertEquals(current?.mdnsRelay, legacy?.mdnsRelay)
        assertEquals(current?.mdnsRecordType, legacy?.mdnsRecordType)
        // Tuning differs on purpose: the legacy link's old keys
        // (batch, workers=6) are stripped, new keys kept; the
        // taptapdns:// link's tuning passes through untouched.
        assertEquals("window=4096", legacy?.mdnsTuning)
        assertEquals("batch=1;workers=6;window=4096", current?.mdnsTuning)
        assertTrue(legacy!!.isTaptapDnsValid())
        // Sharing the imported legacy entry writes taptapdns://.
        assertEquals("taptapdns://", legacy.configType.protocolScheme)
        assertTrue(
            (legacy.configType.protocolScheme + TaptapDnsFmt.toUri(legacy))
                .startsWith("taptapdns://mdns.example.com?")
        )
    }

    @Test
    fun parseRejectsBareScheme() {
        assertNull(TaptapDnsFmt.parse("taptapdns://"))
        assertNull(TaptapDnsFmt.parse("masterdns://"))
    }

    @Test
    fun toUriDefaultsResolverAndMethod() {
        val profile = taptapDnsProfile().apply {
            mdnsMethod = null
            mdnsResolvers = null
        }
        profile.mdnsRecordType = null
        val uri = TaptapDnsFmt.toUri(profile)
        assertTrue(uri.contains("method=2"), uri)
        assertTrue(uri.contains("resolver=1.1.1.1"), uri)
        // Unset record type shares as the 65 default.
        assertTrue(uri.contains("rtype=65"), uri)
        // Unset tuning is not written at all.
        profile.mdnsTuning = null
        assertTrue(!TaptapDnsFmt.toUri(profile).contains("tuning="))
    }
}
