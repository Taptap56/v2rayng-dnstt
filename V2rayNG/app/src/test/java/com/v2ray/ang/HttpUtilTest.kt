package com.v2ray.ang

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.util.Log
import com.tencent.mmkv.MMKV
import com.v2ray.ang.handler.MmkvManager
import com.v2ray.ang.util.HttpUtil
import java.io.ByteArrayOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.MockedStatic
import org.mockito.Mockito
import org.mockito.Mockito.mockStatic
import org.mockito.kotlin.any
import org.mockito.kotlin.mock
import org.mockito.kotlin.whenever

class HttpUtilTest {

    private lateinit var mockLog: MockedStatic<Log>

    companion object {
        private val settings: MMKV = mock()

        @BeforeAll
        @JvmStatic
        fun initializeStorageHandles() {
            // LogUtil reads the log level from MMKV on its first
            // call; force the lazy settings storage to this mock
            // while MMKV is statically mocked (same pattern as
            // SubscriptionIndexTest). The mock answers every
            // decodeString with its default, so the level is
            // "warning" and INFO logs are skipped.
            mockStatic(MMKV::class.java).use {
                it.`when`<MMKV> { MMKV.mmkvWithID("SETTING", MMKV.MULTI_PROCESS_MODE) }.thenReturn(settings)
                whenever(settings.decodeString(any<String>(), any<String>())).thenAnswer { invocation ->
                    invocation.getArgument<String?>(1)
                }
                MmkvManager.decodeSettingsString("test-initialize")
            }
        }
    }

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

    // --- operator-DNS pre-resolve (like Tapp) ---

    @BeforeEach
    fun resetOperatorDnsDeadCache() {
        HttpUtil.operatorDnsDeadUntilMs = 0L
        // The resolve paths log via android.util.Log (a stub that
        // throws in unit tests); return defaults instead, same
        // pattern as VmessFmtTest.
        mockLog = mockStatic(Log::class.java, Mockito.RETURNS_DEFAULTS)
    }

    @AfterEach
    fun tearDown() {
        mockLog.close()
    }

    /** Minimal fake UDP DNS server on loopback, answering every query with the given records. */
    private inner class FakeDnsServer(private val answers: List<Pair<Int, ByteArray>>) : AutoCloseable {
        private val socket = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
        val port: Int get() = socket.localPort
        private val thread = Thread {
            val buf = ByteArray(4096)
            while (!socket.isClosed) {
                try {
                    val packet = DatagramPacket(buf, buf.size)
                    socket.receive(packet)
                    val id = ((packet.data[0].toInt() and 0xFF) shl 8) or (packet.data[1].toInt() and 0xFF)
                    val resp = buildResponse(id, answers)
                    socket.send(DatagramPacket(resp, resp.size, packet.address, packet.port))
                } catch (_: Exception) {
                    break
                }
            }
        }.also { it.isDaemon = true; it.start() }

        override fun close() {
            try {
                socket.close()
            } catch (_: Exception) {
            }
        }
    }

    @Test
    fun resolveHostViaDnsServers_firstServerAnswers() {
        FakeDnsServer(listOf(1 to byteArrayOf(93, 184.toByte(), 216.toByte(), 34))).use { server ->
            val ips = HttpUtil.resolveHostViaDnsServers("example.com", listOf("127.0.0.1" to server.port))
            assertEquals(listOf("93.184.216.34"), ips)
        }
    }

    @Test
    fun resolveHostViaDnsServers_fallsBackToSecondServer() {
        FakeDnsServer(emptyList()).use { silent ->
            FakeDnsServer(listOf(1 to byteArrayOf(93, 184.toByte(), 216.toByte(), 34))).use { answering ->
                val ips = HttpUtil.resolveHostViaDnsServers(
                    "example.com",
                    listOf("127.0.0.1" to silent.port, "127.0.0.1" to answering.port)
                )
                assertEquals(listOf("93.184.216.34"), ips)
            }
        }
    }

    @Test
    fun resolveHostViaDnsServers_allFailMarksDeadThenRecovers() {
        FakeDnsServer(emptyList()).use { silent ->
            val servers = listOf("127.0.0.1" to silent.port)
            assertNull(HttpUtil.resolveHostViaDnsServers("example.com", servers))
            // Dead-cache: a server that would answer is not even tried.
            FakeDnsServer(listOf(1 to byteArrayOf(93, 184.toByte(), 216.toByte(), 34))).use { answering ->
                assertNull(
                    HttpUtil.resolveHostViaDnsServers(
                        "example.com", listOf("127.0.0.1" to answering.port)
                    )
                )
            }
            // After reset, the same call succeeds.
            HttpUtil.operatorDnsDeadUntilMs = 0L
            FakeDnsServer(listOf(1 to byteArrayOf(93, 184.toByte(), 216.toByte(), 34))).use { answering ->
                assertEquals(
                    listOf("93.184.216.34"),
                    HttpUtil.resolveHostViaDnsServers(
                        "example.com", listOf("127.0.0.1" to answering.port)
                    )
                )
            }
        }
    }

    @Test
    fun resolveHostViaDnsServers_emptyListReturnsNull() {
        assertNull(HttpUtil.resolveHostViaDnsServers("example.com", emptyList()))
    }

    @Test
    fun operatorDnsServers_activeNetwork() {
        val context = mock<Context>()
        val cm = mock<ConnectivityManager>()
        val network = mock<Network>()
        val props = mock<LinkProperties>()
        whenever(context.getSystemService(Context.CONNECTIVITY_SERVICE)).thenReturn(cm)
        whenever(cm.activeNetwork).thenReturn(network)
        whenever(cm.allNetworks).thenReturn(arrayOf(network))
        whenever(cm.getNetworkCapabilities(network)).thenReturn(null)
        whenever(cm.getLinkProperties(network)).thenReturn(props)
        whenever(props.dnsServers).thenReturn(
            listOf(
                InetAddress.getByName("112.215.198.248"),
                InetAddress.getByName("1.1.1.1"),
                InetAddress.getByName("1.1.1.1"),
            )
        )
        assertEquals(
            listOf("112.215.198.248" to 53, "1.1.1.1" to 53),
            HttpUtil.operatorDnsServers(context)
        )
    }

    @Test
    fun operatorDnsServers_prefersCellularOverActiveVpn() {
        val context = mock<Context>()
        val cm = mock<ConnectivityManager>()
        val vpnNetwork = mock<Network>()
        val cellularNetwork = mock<Network>()
        val vpnProps = mock<LinkProperties>()
        val cellularProps = mock<LinkProperties>()
        val caps = mock<NetworkCapabilities>()
        whenever(context.getSystemService(Context.CONNECTIVITY_SERVICE)).thenReturn(cm)
        whenever(cm.activeNetwork).thenReturn(vpnNetwork)
        whenever(cm.allNetworks).thenReturn(arrayOf(vpnNetwork, cellularNetwork))
        whenever(cm.getNetworkCapabilities(vpnNetwork)).thenReturn(null)
        whenever(cm.getNetworkCapabilities(cellularNetwork)).thenReturn(caps)
        whenever(caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)).thenReturn(true)
        whenever(cm.getLinkProperties(vpnNetwork)).thenReturn(vpnProps)
        whenever(cm.getLinkProperties(cellularNetwork)).thenReturn(cellularProps)
        whenever(vpnProps.dnsServers).thenReturn(listOf(InetAddress.getByName("10.8.0.1")))
        whenever(cellularProps.dnsServers).thenReturn(listOf(InetAddress.getByName("112.215.198.248")))
        assertEquals(
            listOf("112.215.198.248" to 53, "10.8.0.1" to 53),
            HttpUtil.operatorDnsServers(context)
        )
    }

    @Test
    fun operatorDnsServers_noConnectivityManagerReturnsEmpty() {
        val context = mock<Context>()
        whenever(context.getSystemService(Context.CONNECTIVITY_SERVICE)).thenReturn(null)
        assertTrue(HttpUtil.operatorDnsServers(context).isEmpty())
    }

    @Test
    fun operatorDnsServers_noNetworksReturnsEmpty() {
        val context = mock<Context>()
        val cm = mock<ConnectivityManager>()
        whenever(context.getSystemService(Context.CONNECTIVITY_SERVICE)).thenReturn(cm)
        whenever(cm.activeNetwork).thenReturn(null)
        whenever(cm.allNetworks).thenReturn(emptyArray())
        assertTrue(HttpUtil.operatorDnsServers(context).isEmpty())
    }

}
