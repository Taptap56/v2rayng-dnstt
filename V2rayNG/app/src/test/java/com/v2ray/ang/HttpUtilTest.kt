package com.v2ray.ang

import com.v2ray.ang.util.HttpUtil
import java.io.ByteArrayOutputStream
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class HttpUtilTest {

    // --- per-entry Resolver (v7, port TB v1.0.117) ---

    @Test
    fun parseResolver_plainIp() {
        assertEquals("1.1.1.1" to 53, HttpUtil.parseResolver("1.1.1.1"))
        assertEquals("8.8.8.8" to 53, HttpUtil.parseResolver("  8.8.8.8  "))
        assertEquals("2001:db8::1" to 53, HttpUtil.parseResolver("2001:db8::1"))
    }

    @Test
    fun parseResolver_ipPort() {
        assertEquals("1.1.1.1" to 5353, HttpUtil.parseResolver("1.1.1.1:5353"))
        assertEquals("127.0.0.1" to 15353, HttpUtil.parseResolver("127.0.0.1:15353"))
        assertEquals("2001:db8::1" to 5353, HttpUtil.parseResolver("[2001:db8::1]:5353"))
        assertEquals("2001:db8::1" to 53, HttpUtil.parseResolver("[2001:db8::1]"))
    }

    @Test
    fun parseResolver_invalid() {
        assertNull(HttpUtil.parseResolver(null))
        assertNull(HttpUtil.parseResolver(""))
        assertNull(HttpUtil.parseResolver("   "))
        assertNull(HttpUtil.parseResolver("example.com"))
        assertNull(HttpUtil.parseResolver("1.1.1.1:0"))
        assertNull(HttpUtil.parseResolver("1.1.1.1:99999"))
        assertNull(HttpUtil.parseResolver("1.1.1.1:abc"))
        assertNull(HttpUtil.parseResolver("999.999.999.999"))
        assertNull(HttpUtil.parseResolver("[2001:db8::1"))
        assertNull(HttpUtil.parseResolver("1.1.1.1:53:80"))
    }

    /** Builds a minimal DNS response for "example.com" with the given answer records. */
    private fun buildResponse(id: Int, answers: List<Pair<Int, ByteArray>>): ByteArray {
        val out = ByteArrayOutputStream()
        fun u16(v: Int) {
            out.write(v shr 8)
            out.write(v and 0xFF)
        }
        fun u32(v: Long) {
            out.write((v shr 24).toInt())
            out.write((v shr 16).toInt())
            out.write((v shr 8).toInt())
            out.write(v.toInt())
        }
        u16(id)
        u16(0x8180) // flags: response, recursion available
        u16(1) // QDCOUNT
        u16(answers.size) // ANCOUNT
        u16(0)
        u16(0)
        // Question: example.com, A, IN.
        out.write(7)
        out.write("example".toByteArray(Charsets.US_ASCII))
        out.write(3)
        out.write("com".toByteArray(Charsets.US_ASCII))
        out.write(0)
        u16(1)
        u16(1)
        // Answers: name = compression pointer to offset 12 (0xC00C).
        for ((type, rdata) in answers) {
            out.write(0xC0)
            out.write(0x0C)
            u16(type)
            u16(1) // CLASS IN
            u32(60) // TTL
            u16(rdata.size)
            out.write(rdata)
        }
        return out.toByteArray()
    }

    private fun cnameRdata(target: String): ByteArray {
        val out = ByteArrayOutputStream()
        for (label in target.split(".")) {
            val bytes = label.toByteArray(Charsets.US_ASCII)
            out.write(bytes.size)
            out.write(bytes)
        }
        out.write(0)
        return out.toByteArray()
    }

    @Test
    fun buildDnsQuery_shape() {
        val q = HttpUtil.buildDnsQuery(0x1234, "example.com", 1)
        // Header: ID 0x1234, flags 0x0100 (RD), QDCOUNT 1.
        assertEquals(0x12, q[0].toInt() and 0xFF)
        assertEquals(0x34, q[1].toInt() and 0xFF)
        assertEquals(0x01, q[2].toInt() and 0xFF)
        assertEquals(0x00, q[3].toInt() and 0xFF)
        assertEquals(0x00, q[4].toInt() and 0xFF)
        assertEquals(0x01, q[5].toInt() and 0xFF)
        // Question: [7]example[3]com[0], QTYPE 1, QCLASS 1.
        assertEquals(7, q[12].toInt() and 0xFF)
        assertEquals("example".toByteArray(Charsets.US_ASCII).toList(), q.copyOfRange(13, 20).toList())
        assertEquals(1, ((q[q.size - 4].toInt() and 0xFF) shl 8) or (q[q.size - 3].toInt() and 0xFF))
        assertEquals(1, ((q[q.size - 2].toInt() and 0xFF) shl 8) or (q[q.size - 1].toInt() and 0xFF))
    }

    @Test
    fun parseDnsResponse_aRecord() {
        val resp = buildResponse(0x1234, listOf(1 to byteArrayOf(1, 2, 3, 4)))
        val (ips, cname) = HttpUtil.parseDnsResponse(resp, 0x1234)
        assertEquals(listOf("1.2.3.4"), ips)
        assertNull(cname)
    }

    @Test
    fun parseDnsResponse_aaaaRecord() {
        val v6 = byteArrayOf(
            0x20, 0x01, 0x0d, 0xb8.toByte(), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
        )
        val resp = buildResponse(0x1234, listOf(28 to v6))
        val (ips, cname) = HttpUtil.parseDnsResponse(resp, 0x1234)
        // InetAddress.getHostAddress() returns the UNCOMPRESSED
        // form (no "::") — the same form resolveHostToIP already
        // produces, so the production code is left as-is.
        assertEquals(listOf("2001:db8:0:0:0:0:0:1"), ips)
        assertNull(cname)
    }

    @Test
    fun parseDnsResponse_cnameOnly() {
        val resp = buildResponse(0x1234, listOf(5 to cnameRdata("alias.example.com")))
        val (ips, cname) = HttpUtil.parseDnsResponse(resp, 0x1234)
        assertTrue(ips.isEmpty())
        assertEquals("alias.example.com", cname)
    }

    @Test
    fun parseDnsResponse_wrongIdAndTruncated() {
        val resp = buildResponse(0x1234, listOf(1 to byteArrayOf(1, 2, 3, 4)))
        // Wrong query ID: the reply belongs to another query.
        assertTrue(HttpUtil.parseDnsResponse(resp, 0x5678).first.isEmpty())
        // Truncated packet: no header to read.
        assertTrue(HttpUtil.parseDnsResponse(byteArrayOf(1, 2, 3, 4, 5), 0x1234).first.isEmpty())
        // No answers at all.
        assertTrue(HttpUtil.parseDnsResponse(buildResponse(0x1234, emptyList()), 0x1234).first.isEmpty())
    }

    @Test
    fun testIdnToASCII() {
        // Regular URL remains unchanged
        val regularUrl = "https://example.com/path"
        assertEquals(regularUrl, HttpUtil.toIdnUrl(regularUrl))

        // Non-ASCII URL converts to ASCII (Punycode)
        val nonAsciiUrl = "https://例子.测试/path"
        val expectedNonAscii = "https://xn--fsqu00a.xn--0zwm56d/path"
        assertEquals(expectedNonAscii, HttpUtil.toIdnUrl(nonAsciiUrl))

        // Mixed URL only converts the host part
        val mixedUrl = "https://例子.com/测试"
        val expectedMixed = "https://xn--fsqu00a.com/测试"
        assertEquals(expectedMixed, HttpUtil.toIdnUrl(mixedUrl))

        // URL with Basic Authentication using regular domain
        val basicAuthUrl = "https://user:password@example.com/path"
        assertEquals(basicAuthUrl, HttpUtil.toIdnUrl(basicAuthUrl))

        // URL with Basic Authentication using non-ASCII domain
        val basicAuthNonAscii = "https://user:password@例子.测试/path"
        val expectedBasicAuthNonAscii = "https://user:password@xn--fsqu00a.xn--0zwm56d/path"
        assertEquals(expectedBasicAuthNonAscii, HttpUtil.toIdnUrl(basicAuthNonAscii))

        // URL with non-ASCII username and password
        val nonAsciiAuth = "https://用户:密码@example.com/path"
        // Basic auth credentials should remain unchanged as they're percent-encoded separately
        assertEquals(nonAsciiAuth, HttpUtil.toIdnUrl(nonAsciiAuth))
    }


}