package com.v2ray.ang.fmt

import com.v2ray.ang.AppConfig
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.extension.idnHost
import com.v2ray.ang.extension.nullIfBlank
import com.v2ray.ang.util.HttpUtil
import com.v2ray.ang.util.Utils
import java.net.URI
import java.net.URISyntaxException

object MasterDnsFmt : FmtBase() {

    /**
     * Parses a MasterDnsVPN URL into a ProfileItem:
     * masterdns://domain?key=...&method=2&resolver=1.1.1.1,1.0.0.1&relay=203.0.113.7&rtype=65&tuning=batch%3D1%3Bdup%3D1#remarks
     * method is the DATA_ENCRYPTION_METHOD id (1=XOR, 2=ChaCha20,
     * 3/4/5=AES-128/192/256-GCM; missing or out of range becomes
     * the ChaCha20 default). rtype is the tunnel query record
     * type (65=HTTPS/1FT2 default, 64=SVCB/1F, 16=TXT; missing
     * or invalid becomes 65, so pre-fix24 links switch off TXT).
     * tuning is the fix25 per-entry tuning string
     * ("key=value;...", URL-encoded in the link; missing =
     * core defaults). "resolvers" is accepted as an alias
     * of "resolver". The domain is mirrored into server with port
     * 53, like the editor saves it.
     *
     * @param str the MasterDnsVPN URL string to parse
     * @return the parsed ProfileItem object, or null if parsing fails
     */
    fun parse(str: String): ProfileItem? {
        val config = ProfileItem.create(EConfigType.MASTERDNS)

        // "masterdns://" has no authority, so java.net.URI rejects
        // it; a bare scheme is not a server, so it parses as null.
        val uri = try {
            URI(Utils.fixIllegalUrl(str))
        } catch (e: URISyntaxException) {
            return null
        }
        val domain = uri.idnHost
        if (domain.isBlank()) return null

        config.mdnsDomain = domain
        config.server = domain
        config.serverPort = "53"
        config.remarks = Utils.decodeURIComponent(uri.fragment.orEmpty()).let { it.ifEmpty { "none" } }
        config.mdnsMethod = AppConfig.MASTERDNS_DEFAULT_METHOD
        config.mdnsRecordType = AppConfig.MASTERDNS_DEFAULT_RECORD_TYPE

        if (!uri.rawQuery.isNullOrEmpty()) {
            val queryParam = parseQuery(uri.rawQuery)
            config.mdnsKey = queryParam["key"]?.trim()?.nullIfBlank()
            config.mdnsMethod = AppConfig.masterDnsMethodOrDefault(
                queryParam["method"]?.trim()?.toIntOrNull()
            )
            val resolvers = (queryParam["resolver"] ?: queryParam["resolvers"])
                ?.split(",")
                ?.map { it.trim() }
                ?.filter { it.isNotEmpty() }
                ?.distinct()
                .orEmpty()
            config.mdnsResolvers = resolvers.joinToString(",").nullIfBlank()
            config.mdnsRelay = queryParam["relay"]?.trim()?.nullIfBlank()
            config.mdnsRecordType = AppConfig.masterDnsRecordTypeOrDefault(
                queryParam["rtype"]?.trim()?.toIntOrNull()
            )
            config.mdnsTuning = queryParam["tuning"]?.trim()?.nullIfBlank()
        }

        return config
    }

    /**
     * Converts a ProfileItem object to a MasterDnsVPN URI string
     * (without the "masterdns://" scheme prefix; shareConfig
     * prepends it). The key and remarks are URL-encoded; each
     * resolver is encoded separately so the comma separator stays
     * a literal comma, as in the link format above.
     *
     * @param config the ProfileItem object to convert
     * @return the converted URI string
     */
    fun toUri(config: ProfileItem): String {
        val domain = config.mdnsDomain.nullIfBlank() ?: config.server.orEmpty()
        val method = AppConfig.masterDnsMethodOrDefault(config.mdnsMethod)
        val resolvers = config.mdnsResolvers.orEmpty()
            .split(",")
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .distinct()
            .ifEmpty { AppConfig.MASTERDNS_DEFAULT_RESOLVERS.split(",") }

        val query = buildList {
            config.mdnsKey?.trim()?.nullIfBlank()?.let {
                add("key=" + Utils.encodeURIComponent(it))
            }
            add("method=$method")
            add("resolver=" + resolvers.joinToString(",") { Utils.encodeURIComponent(it) })
            config.mdnsRelay?.trim()?.nullIfBlank()?.let {
                add("relay=" + Utils.encodeURIComponent(it))
            }
            // Always written (like method), so a shared link
            // never silently changes transport on import.
            add(
                "rtype=" + AppConfig.masterDnsRecordTypeOrDefault(
                    config.mdnsRecordType
                )
            )
            // Only when set, so default entries share the same
            // link as before fix25. Encoded whole: the ';' and
            // '=' inside must not split the query.
            config.mdnsTuning?.trim()?.nullIfBlank()?.let {
                add("tuning=" + Utils.encodeURIComponent(it))
            }
        }.joinToString("&")

        return "${HttpUtil.toIdnDomain(domain)}?$query#${Utils.encodeURIComponent(config.remarks)}"
    }

    /** Query parameters split on the first '=' of each pair, so a
     * value may itself contain '=' (an encoded key never does,
     * but a hand-written link might). */
    private fun parseQuery(rawQuery: String): Map<String, String> =
        rawQuery.split("&")
            .filter { it.isNotEmpty() }
            .associate { pair ->
                val idx = pair.indexOf('=')
                if (idx >= 0) {
                    pair.substring(0, idx) to Utils.decodeURIComponent(pair.substring(idx + 1))
                } else {
                    pair to ""
                }
            }
}
