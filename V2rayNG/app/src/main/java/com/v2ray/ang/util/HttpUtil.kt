package com.v2ray.ang.util

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import com.v2ray.ang.AppConfig
import com.v2ray.ang.AppConfig.LOOPBACK
import com.v2ray.ang.BuildConfig
import com.v2ray.ang.dto.UrlContentRequest
import okhttp3.Credentials
import okhttp3.Headers
import okhttp3.OkHttpClient
import okhttp3.Request
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.IDN
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.MalformedURLException
import java.net.Proxy
import java.net.URI
import java.net.URL
import java.util.concurrent.TimeUnit

object HttpUtil {

    /**
     * Converts the domain part of a URL string to its IDN (Punycode, ASCII Compatible Encoding) format.
     *
     * For example, a URL like "https://例子.中国/path" will be converted to "https://xn--fsqu00a.xn--fiqs8s/path".
     *
     * @param str The URL string to convert (can contain non-ASCII characters in the domain).
     * @return The URL string with the domain part converted to ASCII-compatible (Punycode) format.
     */
    fun toIdnUrl(str: String): String {
        val url = URL(str)
        val host = url.host
        val asciiHost = IDN.toASCII(url.host, IDN.ALLOW_UNASSIGNED)
        if (host != asciiHost) {
            return str.replace(host, asciiHost)
        } else {
            return str
        }
    }

    /**
     * Converts a Unicode domain name to its IDN (Punycode, ASCII Compatible Encoding) format.
     * If the input is an IP address or already an ASCII domain, returns the original string.
     *
     * @param domain The domain string to convert (can include non-ASCII internationalized characters).
     * @return The domain in ASCII-compatible (Punycode) format, or the original string if input is an IP or already ASCII.
     */
    fun toIdnDomain(domain: String): String {
        // Return as is if it's a pure IP address (IPv4 or IPv6)
        if (Utils.isPureIpAddress(domain)) {
            return domain
        }

        // Return as is if already ASCII (English domain or already punycode)
        if (domain.all { it.code < 128 }) {
            return domain
        }

        // Otherwise, convert to ASCII using IDN
        return IDN.toASCII(domain, IDN.ALLOW_UNASSIGNED)
    }

    /**
     * Resolves a hostname to an IP address, returns original input if it's already an IP
     *
     * @param host The hostname or IP address to resolve
     * @param ipv6Preferred Whether to prefer IPv6 addresses, defaults to false
     * @return The resolved IP address or the original input (if it's already an IP or resolution fails)
     */
    fun resolveHostToIP(host: String, ipv6Preferred: Boolean = false): List<String>? {
        try {
            // If it's already an IP address, return it as a list
            if (Utils.isPureIpAddress(host)) {
                return null
            }

            // Get all IP addresses
            val addresses = InetAddress.getAllByName(host)
            if (addresses.isEmpty()) {
                return null
            }

            // Sort addresses based on preference
            val sortedAddresses = if (ipv6Preferred) {
                addresses.sortedWith(compareByDescending { it is Inet6Address })
            } else {
                addresses.sortedWith(compareBy { it is Inet6Address })
            }

            val ipList = sortedAddresses.mapNotNull { it.hostAddress }

            LogUtil.i(AppConfig.TAG, "Resolved IPs for $host: ${ipList.joinToString()}")

            return ipList
        } catch (e: Exception) {
            LogUtil.e(AppConfig.TAG, "Failed to resolve host to IP", e)
            return null
        }
    }


    /**
     * Parses a per-entry resolver value (port TB v1.0.117): a plain
     * IP ("1.1.1.1") or "IP:port" ("127.0.0.1:5353",
     * "[2001:db8::1]:53"). Returns (host, port) with port
     * defaulting to 53, or null when blank or invalid — the caller
     * then falls back to the system DNS.
     */
    fun parseResolver(raw: String?): Pair<String, Int>? {
        val s = raw?.trim().orEmpty()
        if (s.isEmpty()) return null
        // Bracketed IPv6: "[2001:db8::1]" or "[2001:db8::1]:53".
        if (s.startsWith("[")) {
            val close = s.indexOf(']')
            if (close < 0) return null
            val host = s.substring(1, close)
            if (!Utils.isPureIpAddress(host)) return null
            val rest = s.substring(close + 1)
            if (rest.isEmpty()) return host to 53
            if (!rest.startsWith(":")) return null
            val port = rest.substring(1).trim().toIntOrNull() ?: return null
            if (port < 1 || port > 65535) return null
            return host to port
        }
        // "IP:port" — split on the LAST colon. A bare IPv6 also
        // contains colons, so a failed "IP:port" parse falls
        // through to the plain-IP check below.
        val lastColon = s.lastIndexOf(':')
        if (lastColon > 0) {
            val host = s.substring(0, lastColon).trim()
            val port = s.substring(lastColon + 1).trim().toIntOrNull()
            if (port != null && port in 1..65535 && Utils.isPureIpAddress(host)) {
                return host to port
            }
        }
        return if (Utils.isPureIpAddress(s)) s to 53 else null
    }

    /** DNS query timeout for one resolver query (ms). */
    private const val RESOLVER_QUERY_TIMEOUT_MS = 3000

    /**
     * Resolves a hostname via a specific DNS server (UDP, port TB
     * v1.0.117 per-entry resolver): queries the preferred record
     * type first (A, or AAAA when IPv6 is preferred), then the
     * other type when the first returns nothing. Returns the IPs
     * sorted by preference, or null on any failure (timeout, bad
     * reply, no answer) — the caller falls back to the domain.
     */
    fun resolveHostViaDnsServer(
        host: String,
        resolverHost: String,
        resolverPort: Int,
        preferIpv6: Boolean = false,
        timeoutMs: Int = RESOLVER_QUERY_TIMEOUT_MS,
    ): List<String>? {
        val types = if (preferIpv6) listOf(28, 1) else listOf(1, 28)
        val found = mutableListOf<String>()
        for (qtype in types) {
            val ips = try {
                queryDnsServer(host, resolverHost, resolverPort, qtype, timeoutMs)
            } catch (e: Exception) {
                LogUtil.w(AppConfig.TAG, "Resolver $resolverHost:$resolverPort query failed for $host", e)
                null
            }
            if (!ips.isNullOrEmpty()) {
                found.addAll(ips)
                break
            }
        }
        if (found.isEmpty()) return null
        // Sort by preference (IPv4 first unless IPv6 is preferred),
        // keeping the resolver's answer order within each family.
        val sorted = if (preferIpv6) {
            found.sortedWith(compareByDescending { it.contains(":") })
        } else {
            found.sortedWith(compareBy { it.contains(":") })
        }
        LogUtil.i(AppConfig.TAG, "Resolved IPs for $host via $resolverHost:$resolverPort: ${sorted.joinToString()}")
        return sorted
    }

    /** Total budget (ms) for one operator-DNS pre-resolve, shared by
     * all servers tried — mirrors Tapp's operatorResolveBudget
     * (5 s). A soft bound: one in-flight query may overrun it, the
     * same way Tapp's per-server query runs inside the shared
     * budget. */
    private const val OPERATOR_RESOLVE_BUDGET_MS = 5000

    /** How long a totally failed operator-DNS attempt stays "dead":
     * one config build must not burn the full budget once per
     * outbound when the operator DNS is down. */
    private const val OPERATOR_DNS_DEAD_MS = 10_000L

    /** Until when (epoch ms) the operator DNS is treated as dead.
     * Module-visible so tests can reset it without waiting. */
    internal var operatorDnsDeadUntilMs = 0L

    /**
     * Discovers the operator DNS servers of the current networks
     * (port of Tapp's operator discovery: on the rooted daemon it
     * reads props/lease/dumpsys; an app reads them from
     * ConnectivityManager instead). The active network comes
     * first; when a VPN is the active network, the cellular
     * network's servers are preferred so the query still reaches
     * the operator DNS. Returns (IP, port) pairs, port always 53
     * — or an empty list when nothing usable is found. Never
     * throws.
     */
    fun operatorDnsServers(context: Context): List<Pair<String, Int>> {
        try {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
                ?: return emptyList()
            val networks = ArrayList<Network>()
            cm.activeNetwork?.let { networks.add(it) }
            try {
                for (network in cm.allNetworks) {
                    if (network !in networks) networks.add(network)
                }
            } catch (_: Exception) {
                // allNetworks unavailable: the active network alone is enough.
            }
            // Cellular first (the operator DNS lives there), then any
            // other network's servers, in discovery order (stable sort
            // keeps the active network first within its class).
            val sorted = networks.sortedBy { network ->
                val caps = try { cm.getNetworkCapabilities(network) } catch (_: Exception) { null }
                if (caps?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true) 0 else 1
            }
            val seen = LinkedHashSet<String>()
            val ordered = ArrayList<Pair<String, Int>>()
            for (network in sorted) {
                val props = try { cm.getLinkProperties(network) } catch (_: Exception) { null } ?: continue
                for (dns in props.dnsServers) {
                    val host = dns.hostAddress ?: continue
                    if (!Utils.isPureIpAddress(host)) continue
                    if (seen.add(host)) ordered.add(host to 53)
                }
            }
            return ordered
        } catch (_: Exception) {
            return emptyList()
        }
    }

    /**
     * Resolves a hostname via the given DNS servers in order,
     * first success wins — the Tapp operator-pre-resolve shape
     * (operatorResolveWithServers): sequential, one shared budget.
     * Returns the IPs sorted by preference, or null when no server
     * answered within the budget. A totally failed attempt marks
     * the operator DNS dead for a short window (see
     * OPERATOR_DNS_DEAD_MS) so one config build does not burn the
     * budget once per outbound.
     */
    fun resolveHostViaDnsServers(
        host: String,
        servers: List<Pair<String, Int>>,
        preferIpv6: Boolean = false,
        totalBudgetMs: Int = OPERATOR_RESOLVE_BUDGET_MS,
    ): List<String>? {
        if (servers.isEmpty()) return null
        if (System.currentTimeMillis() < operatorDnsDeadUntilMs) return null
        val deadline = System.currentTimeMillis() + totalBudgetMs.coerceAtLeast(0)
        var triedAny = false
        for ((serverHost, serverPort) in servers) {
            val remaining = (deadline - System.currentTimeMillis()).toInt()
            if (remaining <= 0) break
            triedAny = true
            val ips = resolveHostViaDnsServer(
                host, serverHost, serverPort, preferIpv6,
                timeoutMs = minOf(RESOLVER_QUERY_TIMEOUT_MS, remaining),
            )
            if (!ips.isNullOrEmpty()) return ips
            LogUtil.w(AppConfig.TAG, "Operator DNS $serverHost:$serverPort did not answer for $host")
        }
        if (triedAny) {
            operatorDnsDeadUntilMs = System.currentTimeMillis() + OPERATOR_DNS_DEAD_MS
        }
        return null
    }

    /**
     * One DNS query (UDP) for [qtype] (1 = A, 28 = AAAA) against
     * [resolverHost]:[resolverPort]. Follows a single CNAME hop
     * when the answer carries only a CNAME. Returns the answer
     * IPs (possibly empty); throws on socket/timeout errors.
     */
    private fun queryDnsServer(
        host: String,
        resolverHost: String,
        resolverPort: Int,
        qtype: Int,
        timeoutMs: Int,
    ): List<String> {
        var target = host
        repeat(2) {
            val id = (Math.random() * 0xFFFF).toInt()
            val query = buildDnsQuery(id, target, qtype)
            val response = sendDnsQuery(query, resolverHost, resolverPort, timeoutMs) ?: return emptyList()
            val (ips, cname) = parseDnsResponse(response, id)
            if (ips.isNotEmpty()) return ips
            if (cname != null) {
                target = cname
            } else {
                return emptyList()
            }
        }
        return emptyList()
    }

    /** Builds a minimal DNS query packet (header + one question). */
    internal fun buildDnsQuery(id: Int, host: String, qtype: Int): ByteArray {
        val out = ByteArrayOutputStream()
        // Header: ID, flags (RD=1), QDCOUNT=1, AN/NS/AR=0.
        out.write(id shr 8)
        out.write(id and 0xFF)
        out.write(0x01)
        out.write(0x00)
        out.write(0x00)
        out.write(0x01)
        out.write(0x00)
        out.write(0x00)
        out.write(0x00)
        out.write(0x00)
        out.write(0x00)
        out.write(0x00)
        // Question: QNAME labels, QTYPE, QCLASS=IN.
        for (label in host.trimEnd('.').split(".")) {
            val bytes = label.toByteArray(Charsets.US_ASCII)
            out.write(bytes.size)
            out.write(bytes)
        }
        out.write(0)
        out.write(qtype shr 8)
        out.write(qtype and 0xFF)
        out.write(0x00)
        out.write(0x01)
        return out.toByteArray()
    }

    /** Sends one DNS query packet over UDP and returns the raw reply, or null on timeout/error. */
    private fun sendDnsQuery(query: ByteArray, resolverHost: String, resolverPort: Int, timeoutMs: Int): ByteArray? {
        val socket = DatagramSocket()
        try {
            socket.soTimeout = timeoutMs
            // resolverHost is a validated IP literal, so getByName
            // parses it without a DNS lookup.
            val address = InetAddress.getByName(resolverHost)
            socket.send(DatagramPacket(query, query.size, address, resolverPort))
            val buf = ByteArray(4096)
            val packet = DatagramPacket(buf, buf.size)
            socket.receive(packet)
            return packet.data.copyOf(packet.length)
        } catch (_: Exception) {
            return null
        } finally {
            try {
                socket.close()
            } catch (_: Exception) {
            }
        }
    }

    /**
     * Parses a DNS response packet for the given query ID.
     * Returns the answer IPs plus the first CNAME target (or
     * null). Name compression pointers (0xC0xx) are followed.
     * Anything malformed yields what was collected (possibly
     * empty) and never throws.
     */
    internal fun parseDnsResponse(data: ByteArray, queryId: Int): Pair<List<String>, String?> {
        val ips = mutableListOf<String>()
        var cname: String? = null
        try {
            if (data.size < 12) return ips to null
            val id = ((data[0].toInt() and 0xFF) shl 8) or (data[1].toInt() and 0xFF)
            if (id != queryId) return ips to null
            val qdCount = ((data[4].toInt() and 0xFF) shl 8) or (data[5].toInt() and 0xFF)
            val anCount = ((data[6].toInt() and 0xFF) shl 8) or (data[7].toInt() and 0xFF)
            var pos = 12
            // Skip the question section.
            repeat(qdCount) {
                pos = skipDnsName(data, pos)
                if (pos < 0 || pos + 4 > data.size) return ips to null
                pos += 4 // QTYPE + QCLASS
            }
            // Read the answer records.
            repeat(anCount) {
                pos = skipDnsName(data, pos)
                if (pos < 0 || pos + 10 > data.size) return ips to null
                val type = ((data[pos].toInt() and 0xFF) shl 8) or (data[pos + 1].toInt() and 0xFF)
                val rdLength = ((data[pos + 8].toInt() and 0xFF) shl 8) or (data[pos + 9].toInt() and 0xFF)
                val rdataStart = pos + 10
                if (rdataStart + rdLength > data.size) return ips to null
                when (type) {
                    1 -> if (rdLength == 4) {
                        InetAddress.getByAddress(data.copyOfRange(rdataStart, rdataStart + 4)).hostAddress?.let {
                            if (it.isNotEmpty()) ips.add(it)
                        }
                    }
                    28 -> if (rdLength == 16) {
                        InetAddress.getByAddress(data.copyOfRange(rdataStart, rdataStart + 16)).hostAddress?.let {
                            if (it.isNotEmpty()) ips.add(it)
                        }
                    }
                    5 -> if (cname == null) {
                        cname = readDnsName(data, rdataStart)
                    }
                }
                pos = rdataStart + rdLength
            }
        } catch (_: Exception) {
            // Malformed reply: return what was collected (possibly empty).
        }
        return ips to cname
    }

    /** Skips a DNS name at [pos] (labels and/or compression pointers); returns the position after it, or -1. */
    private fun skipDnsName(data: ByteArray, pos: Int): Int {
        var p = pos
        while (p < data.size) {
            val len = data[p].toInt() and 0xFF
            if (len == 0) return p + 1
            if (len and 0xC0 == 0xC0) {
                // Compression pointer: the name ends after these 2 bytes.
                return if (p + 1 < data.size) p + 2 else -1
            }
            if (len and 0xC0 != 0) return -1 // Reserved label type.
            p += 1 + len
            if (p > data.size) return -1
        }
        return -1
    }

    /** Reads a DNS name at [pos] (following compression pointers) into a dotted string, or null. */
    private fun readDnsName(data: ByteArray, pos: Int): String? {
        val labels = mutableListOf<String>()
        var p = pos
        var jumps = 0
        while (p < data.size) {
            val len = data[p].toInt() and 0xFF
            if (len == 0) break
            if (len and 0xC0 == 0xC0) {
                if (p + 1 >= data.size) return null
                if (++jumps > 8) return null // Pointer loop guard.
                p = ((len and 0x3F) shl 8) or (data[p + 1].toInt() and 0xFF)
                continue
            }
            if (len and 0xC0 != 0) return null
            if (p + 1 + len > data.size) return null
            labels.add(String(data, p + 1, len, Charsets.US_ASCII))
            p += 1 + len
        }
        return labels.joinToString(".").ifEmpty { null }
    }


    /**
     * Retrieves the content of a URL as a string.
     *
     * @param url The URL to fetch content from.
     * @param timeout The timeout value in milliseconds.
     * @param httpPort The HTTP port to use.
     * @return The content of the URL as a string.
     */
    fun getUrlContent(request: UrlContentRequest): String? {
        val url = request.url ?: return null
        val client = buildOkHttpClient(request.timeout, request.httpPort, request.proxyUsername, request.proxyPassword, followRedirects = true)
        val requestBuilder = Request.Builder()
            .url(url)
            .get()
            .header("Connection", "close")
        if (request.httpPort != 0 && !request.proxyUsername.isNullOrBlank() && !request.proxyPassword.isNullOrBlank()) {
            requestBuilder.header("Proxy-Authorization", Credentials.basic(request.proxyUsername, request.proxyPassword))
        }
        try {
            client.newCall(requestBuilder.build()).execute().use { response ->
                if (!response.isSuccessful) {
                    LogUtil.w(AppConfig.TAG, "Failed to get URL content, code=${response.code}")
                    return null
                }
                return response.body?.string()
            }
        } catch (e: Exception) {
            LogUtil.e(AppConfig.TAG, "Failed to get URL content", e)
        }
        return null
    }

    /**
     * Retrieves the content of a URL as a string with a custom User-Agent header.
     *
     * @param url The URL to fetch content from.
     * @param timeout The timeout value in milliseconds.
     * @param httpPort The HTTP port to use.
     * @param onResponseHeaders Receives the headers of the successful response that produced the returned content.
     * @return The content of the URL as a string.
     * @throws IOException If an I/O error occurs.
     */
    @Throws(IOException::class)
    fun getUrlContentWithUserAgent(
        request: UrlContentRequest,
        onResponseHeaders: ((Headers) -> Unit)? = null
    ): String {
        var currentUrl = request.url
        var redirects = 0
        val maxRedirects = 3

        while (redirects++ < maxRedirects) {
            if (currentUrl == null) continue
            val client = buildOkHttpClient(request.timeout, request.httpPort, request.proxyUsername, request.proxyPassword, followRedirects = false)
            val finalUserAgent = if (request.userAgent.isNullOrBlank()) {
                "v2rayNG/${BuildConfig.VERSION_NAME}"
            } else {
                request.userAgent
            }
            val requestBuilder = Request.Builder()
                .url(currentUrl)
                .get()
                .header("User-agent", finalUserAgent)
                .header("Connection", "close")

            applyEmbeddedBasicAuthHeader(currentUrl, requestBuilder)


            val headersMap = JsonUtil.parseHeadersToMap(request.requestHeaders)
            for ((key, value) in headersMap) {
                LogUtil.d(AppConfig.TAG, "Adding custom header: $key = $value")
                try {
                    requestBuilder.header(key, value)
                } catch (_: IllegalArgumentException) {
                }
            }

            if (request.httpPort != 0 && !request.proxyUsername.isNullOrBlank() && !request.proxyPassword.isNullOrBlank()) {
                requestBuilder.header("Proxy-Authorization", Credentials.basic(request.proxyUsername, request.proxyPassword))
            }

            client.newCall(requestBuilder.build()).execute().use { response ->
                when {
                    response.isRedirect -> {
                        val location = response.header("Location")
                        if (location.isNullOrEmpty()) {
                            throw IOException("Redirect location not found")
                        }
                        currentUrl = resolveLocation(currentUrl, location)
                        if (currentUrl.isNullOrEmpty()) {
                            throw IOException("Failed to resolve redirect location")
                        }
                        continue
                    }

                    response.isSuccessful -> {
                        onResponseHeaders?.invoke(response.headers)
                        return response.body?.string() ?: ""
                    }

                    else -> {
                        throw IOException("Request failed with status code ${response.code}")
                    }
                }
            }
        }
        throw IOException("Too many redirects")
    }

    private fun applyEmbeddedBasicAuthHeader(rawUrl: String, requestBuilder: Request.Builder) {
        val parsed = runCatching { URL(rawUrl) }.getOrNull() ?: return
        parsed.userInfo?.let { userInfo ->
            val colon = userInfo.indexOf(':')
            val user = runCatching {
                Utils.decodeURIComponent(if (colon >= 0) userInfo.substring(0, colon) else userInfo)
            }.getOrDefault(if (colon >= 0) userInfo.substring(0, colon) else userInfo)
            val pass = runCatching {
                Utils.decodeURIComponent(if (colon >= 0) userInfo.substring(colon + 1) else "")
            }.getOrDefault(if (colon >= 0) userInfo.substring(colon + 1) else "")
            requestBuilder.header("Authorization", Credentials.basic(user, pass))
        }
    }

    private fun buildOkHttpClient(
        timeout: Int,
        httpPort: Int,
        proxyUsername: String?,
        proxyPassword: String?,
        followRedirects: Boolean
    ): OkHttpClient {
        val builder = OkHttpClient.Builder()
            .connectTimeout(timeout.toLong(), TimeUnit.MILLISECONDS)
            .readTimeout(timeout.toLong(), TimeUnit.MILLISECONDS)
            .followRedirects(followRedirects)
            .followSslRedirects(followRedirects)

        if (httpPort != 0) {
            builder.proxy(Proxy(Proxy.Type.HTTP, InetSocketAddress(LOOPBACK, httpPort)))
            if (!proxyUsername.isNullOrBlank() && !proxyPassword.isNullOrBlank()) {
                builder.proxyAuthenticator { _, response ->
                    if (response.request.header("Proxy-Authorization") != null) {
                        null
                    } else {
                        response.request.newBuilder()
                            .header("Proxy-Authorization", Credentials.basic(proxyUsername, proxyPassword))
                            .build()
                    }
                }
            }
        }

        return builder.build()
    }

    private fun resolveLocation(baseUrl: String, raw: String): String? {
        return try {
            val locUri = URI(raw)
            val baseUri = URI(baseUrl)
            val resolved = if (locUri.isAbsolute) locUri else baseUri.resolve(locUri)
            resolved.toURL().toString()
        } catch (_: Exception) {
            try {
                URL(raw).toString()
            } catch (_: MalformedURLException) {
                try {
                    URL(URL(baseUrl), raw).toString()
                } catch (_: MalformedURLException) {
                    null
                }
            }
        }
    }

    fun downloadToFile(
        request: UrlContentRequest,
        targetFile: File
    ): Boolean {
        val url = request.url ?: return false
        val client = buildOkHttpClient(request.timeout, request.httpPort, request.proxyUsername, request.proxyPassword, followRedirects = true)
        val requestBuilder = Request.Builder()
            .url(url)
            .get()
            .header("Connection", "close")
        if (request.httpPort != 0 && !request.proxyUsername.isNullOrBlank() && !request.proxyPassword.isNullOrBlank()) {
            requestBuilder.header("Proxy-Authorization", Credentials.basic(request.proxyUsername, request.proxyPassword))
        }

        return try {
            client.newCall(requestBuilder.build()).execute().use { response ->
                if (!response.isSuccessful) {
                    LogUtil.w(AppConfig.TAG, "Failed to download file, code=${response.code}, url=$url")
                    return false
                }
                val body = response.body ?: return false
                body.byteStream().use { input ->
                    targetFile.outputStream().use { output ->
                        input.copyTo(output)
                    }
                }
                true
            }
        } catch (e: Exception) {
            LogUtil.e(AppConfig.TAG, "Failed to download file: $url", e)
            false
        }
    }
}
