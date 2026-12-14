package com.v2ray.ang.fmt

import com.v2ray.ang.AppConfig
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.NetworkType
import com.v2ray.ang.extension.nullIfBlank
import com.v2ray.ang.util.HttpUtil
import com.v2ray.ang.util.Utils
import java.net.URI

open class FmtBase {
    /**
     * Converts a ProfileItem object to a URI string.
     *
     * @param config the ProfileItem object to convert
     * @param userInfo the user information to include in the URI
     * @param dicQuery the query parameters to include in the URI
     * @return the converted URI string
     */
    fun toUri(config: ProfileItem, userInfo: String?, dicQuery: HashMap<String, String>?): String {
        val query = if (dicQuery != null)
            "?" + dicQuery.toList().joinToString(
                separator = "&",
                transform = { it.first + "=" + Utils.encodeURIComponent(it.second) })
        else ""

        val url = String.format(
            "%s@%s:%s",
            Utils.encodeURIComponent(userInfo ?: ""),
            Utils.getIpv6Address(HttpUtil.toIdnDomain(config.server.orEmpty())),
            config.serverPort
        )

        return "${url}${query}#${Utils.encodeURIComponent(config.remarks)}"
    }

    /**
     * Extracts query parameters from a URI.
     *
     * @param uri the URI to extract query parameters from
     * @return a map of query parameters
     */
    fun getQueryParam(uri: URI): Map<String, String> {
        return uri.rawQuery.split("&")
            .associate { it.split("=").let { (k, v) -> k to Utils.decodeURIComponent(v) } }
    }

    /**
     * Populates a ProfileItem object with values from query parameters.
     *
     * @param config the ProfileItem object to populate
     * @param queryParam the query parameters to use for populating the ProfileItem
     */
    /** SlowDNS + Pemicu link parameters, shared by the Xray
     * query-based formats (VLESS/Trojan/SS) and SSH.
     *
     * Names follow TaptapApp-Go (v1.0.97+ pemicu, v1.0.102 SSH):
     * pemicu keys are "pemicu" (=="1" when on), "pemicu_domain",
     * "pemicu_port", "pemicu_interval"; SlowDNS keys are
     * "slowdns_enabled" (=="1" when on), "slowdns_type",
     * "slowdns_resolver", "slowdns_ns", "slowdns_pubkey",
     * "slowdns_kcp_window", "slowdns_tuning" — the fork's own
     * legacy "dnstt_*" keys are read as a fallback (v2/v5 links)
     * but never written, so a v6 link imports into Tapp without
     * loss and a Tapp link imports here. KCP window + tuning
     * travel in the link since fix36-ts-th copy-link edit; a
     * link without them imports with both null (defaults).
     *
     * 1FTunnel links carry the NS + pubkey as bare "slowdns" /
     * "slowdnskey" instead — read as the lowest-priority
     * fallback (explicit slowdns_* / dnstt_* keys always win),
     * mirroring TaptapApp-Go v1.0.30. Export keeps writing the
     * Tapp names only (see putSlowdnsQuery).
     * markEnabled: when false, the DNSTT fields are read but
     * dnsttEnabled is left alone — SSH keeps dnsttEnabled off
     * (ProfileItem.isSshSlowDns: type + NS + pubkey + layers). */
    fun getSlowdnsPemicuFromQuery(
        config: ProfileItem,
        queryParam: Map<String, String>,
        markEnabled: Boolean = true,
    ) {
        // Pemicu (Tapp keys).
        if (queryParam["pemicu"] == "1" || queryParam["pemicu"] == "true") {
            config.pemicuEnabled = true
        }
        queryParam["pemicu_domain"]?.takeIf { it.isNotBlank() }?.let { config.pemicuDomain = it }
        queryParam["pemicu_port"]?.toIntOrNull()?.let { config.pemicuPort = it }
        queryParam["pemicu_interval"]?.toIntOrNull()?.let { config.pemicuInterval = it }

        // SlowDNS (Tapp keys win over the fork's legacy dnstt_* keys).
        val enabled = queryParam["slowdns_enabled"] ?: queryParam["dnstt_enabled"]
        if (markEnabled && (enabled == "1" || enabled == "true")) {
            config.dnsttEnabled = true
        }
        val ns = queryParam["slowdns_ns"] ?: queryParam["dnstt_ns"] ?: queryParam["slowdns"]
        if (!ns.isNullOrBlank()) {
            config.dnsttNS = ns
            if (markEnabled) config.dnsttEnabled = true
        }
        val pubkey = queryParam["slowdns_pubkey"] ?: queryParam["dnstt_pubkey"] ?: queryParam["slowdnskey"]
        if (!pubkey.isNullOrBlank()) {
            config.dnsttPubkey = pubkey
            if (markEnabled) config.dnsttEnabled = true
        }
        val resolver = queryParam["slowdns_resolver"] ?: queryParam["dnstt_resolver"]
        if (!resolver.isNullOrBlank()) {
            config.dnsttResolver = resolver
        }
        val recordType = queryParam["slowdns_type"] ?: queryParam["dnstt_record_type"]
        if (!recordType.isNullOrBlank()) {
            config.dnsttRecordType = AppConfig.normalizeDnsttRecordType(recordType)
        }
        // KCP window + tuning lanjutan: preserved exactly as
        // entered (the outbound builder clamps the window);
        // absent in old links = null = defaults.
        val kcpWindow = queryParam["slowdns_kcp_window"] ?: queryParam["dnstt_kcp_window"]
        kcpWindow?.trim()?.toIntOrNull()?.let { config.dnsttKcpWindow = it }
        val tuning = queryParam["slowdns_tuning"] ?: queryParam["dnstt_tuning"]
        if (!tuning.isNullOrBlank()) {
            config.dnsttTuning = tuning
        }
        // Block QUIC toggle (fix37): absent = null = ON (the
        // default); only an explicit 0/false opts out.
        val blockQuic = queryParam["slowdns_block_quic"] ?: queryParam["dnstt_block_quic"]
        when (blockQuic) {
            "0", "false" -> config.dnsttBlockQuic = false
            "1", "true" -> config.dnsttBlockQuic = true
        }
    }

    /** Write the SlowDNS link parameters into a query map,
     * with the Tapp names (see getSlowdnsPemicuFromQuery).
     * The record type is written in link form ("ts"/"th"/
     * "otomatis"/"txt"/"null", AppConfig.dnsttRecordTypeForLink);
     * import also accepts the old 1f/1ft2/svcb/https. */
    fun putSlowdnsQuery(dicQuery: MutableMap<String, String>, config: ProfileItem) {
        if (config.isDnsttEnabled()) {
            dicQuery["slowdns_enabled"] = "1"
            dicQuery["slowdns_ns"] = config.dnsttNS.orEmpty()
            dicQuery["slowdns_pubkey"] = config.dnsttPubkey.orEmpty()
            val resolver = config.dnsttResolver
            if (!resolver.isNullOrBlank()) {
                dicQuery["slowdns_resolver"] = resolver
            }
            dicQuery["slowdns_type"] = AppConfig.dnsttRecordTypeForLink(config.dnsttRecordType)
            config.dnsttKcpWindow?.let { dicQuery["slowdns_kcp_window"] = it.toString() }
            config.dnsttTuning?.nullIfBlank()?.let { dicQuery["slowdns_tuning"] = it }
            // Written only when opted out, so a default entry's
            // link is unchanged.
            if (config.dnsttBlockQuic == false) dicQuery["slowdns_block_quic"] = "0"
        }
    }

    /** Write the Pemicu link parameters into a query map,
     * with the Tapp names (see getSlowdnsPemicuFromQuery). */
    fun putPemicuQuery(dicQuery: MutableMap<String, String>, config: ProfileItem) {
        if (config.pemicuEnabled == true) {
            dicQuery["pemicu"] = "1"
            val pemicuDomain = config.pemicuDomain
            if (!pemicuDomain.isNullOrBlank()) {
                dicQuery["pemicu_domain"] = pemicuDomain
            }
            config.pemicuPort?.let { dicQuery["pemicu_port"] = it.toString() }
            config.pemicuInterval?.let { dicQuery["pemicu_interval"] = it.toString() }
        }
    }

    /** Write both SlowDNS and Pemicu link parameters (Xray
     * query formats: VLESS/Trojan/SS). */
    fun putSlowdnsPemicuQuery(dicQuery: MutableMap<String, String>, config: ProfileItem) {
        putSlowdnsQuery(dicQuery, config)
        putPemicuQuery(dicQuery, config)
    }

    fun getItemFormQuery(config: ProfileItem, queryParam: Map<String, String>) {
        config.network = queryParam["type"] ?: NetworkType.TCP.type
        config.headerType = queryParam["headerType"]
        config.host = queryParam["host"]
        config.path = queryParam["path"]

        config.seed = queryParam["seed"]
        config.kcpMtu = queryParam["mtu"]?.toIntOrNull()
        config.kcpTti = queryParam["tti"]?.toIntOrNull()
        config.quicSecurity = queryParam["quicSecurity"]
        config.quicKey = queryParam["key"]
        config.mode = queryParam["mode"]
        config.serviceName = queryParam["serviceName"]
        config.authority = queryParam["authority"]
        config.xhttpMode = queryParam["mode"]
        config.xhttpExtra = queryParam["extra"]
        config.finalMask = queryParam["fm"]

        config.security = queryParam["security"]
        if (config.security != AppConfig.TLS && config.security != AppConfig.REALITY) {
            config.security = null
        }
        // Support multiple possible query keys for allowInsecure like the C# implementation
        val allowInsecureKeys = arrayOf("insecure", "allowInsecure", "allow_insecure")
        config.insecure = when {
            allowInsecureKeys.any { queryParam[it] == "1" } -> true
            allowInsecureKeys.any { queryParam[it] == "0" } -> false
            else -> false
        }
        // Onering: a link SNI "onering:<real>:<bug>" splits into the
        // real SNI + Onering on + bug domain; a plain SNI stays as-is.
        AppConfig.parseOneringSni(queryParam["sni"])?.let { (real, bug) ->
            config.sni = real
            config.oneringEnabled = true
            config.oneringBug = bug
        } ?: run { config.sni = queryParam["sni"] }
        config.fingerPrint = queryParam["fp"]
        config.alpn = queryParam["alpn"]
        config.echConfigList = queryParam["ech"]
        config.verifyPeerCertByName = queryParam["vcn"]
        config.pinnedCA256 = queryParam["pcs"]
        config.publicKey = queryParam["pbk"]
        config.shortId = queryParam["sid"]
        config.spiderX = queryParam["spx"]
        config.mldsa65Verify = queryParam["pqv"]
        config.flow = queryParam["flow"]

        // DNSTT (SlowDNS) + Pemicu settings carried in the share
        // link (Tapp names, dnstt_* fallback — see
        // getSlowdnsPemicuFromQuery). A link without them imports
        // exactly as before; a link with NS + pubkey is a SlowDNS
        // server.
        getSlowdnsPemicuFromQuery(config, queryParam)
    }

    /**
     * Creates a map of query parameters from a ProfileItem object.
     *
     * @param config the ProfileItem object to create query parameters from
     * @return a map of query parameters
     */
    fun getQueryDic(config: ProfileItem): HashMap<String, String> {
        val dicQuery = HashMap<String, String>()
        dicQuery["security"] = config.security?.ifEmpty { "none" }.orEmpty()
        // Onering: export the combined "onering:<real>:<bug>" SNI so
        // the link copies back to TB/TC unchanged.
        (AppConfig.effectiveSni(config) ?: config.sni)?.nullIfBlank()?.let { dicQuery["sni"] = it }
        config.alpn?.nullIfBlank()?.let { dicQuery["alpn"] = it }
        config.echConfigList?.nullIfBlank()?.let { dicQuery["ech"] = it }
        config.verifyPeerCertByName?.nullIfBlank()?.let { dicQuery["vcn"] = it }
        config.pinnedCA256?.nullIfBlank()?.let { dicQuery["pcs"] = it }
        config.fingerPrint?.nullIfBlank()?.let { dicQuery["fp"] = it }
        config.publicKey?.nullIfBlank()?.let { dicQuery["pbk"] = it }
        config.shortId?.nullIfBlank()?.let { dicQuery["sid"] = it }
        config.spiderX?.nullIfBlank()?.let { dicQuery["spx"] = it }
        config.mldsa65Verify?.nullIfBlank()?.let { dicQuery["pqv"] = it }
        config.flow?.nullIfBlank()?.let { dicQuery["flow"] = it }
        config.finalMask?.nullIfBlank()?.let { dicQuery["fm"] = it }
        config.kcpMtu?.let { dicQuery["mtu"] = it.toString() }
        config.kcpTti?.let { dicQuery["tti"] = it.toString() }
        // Add two keys for compatibility: "insecure" and "allowInsecure"
        if (config.security == AppConfig.TLS) {
            val insecureFlag = if (config.insecure == true) "1" else "0"
            dicQuery["insecure"] = insecureFlag
            dicQuery["allowInsecure"] = insecureFlag
        }

        val networkType = NetworkType.fromString(config.network)
        dicQuery["type"] = networkType.type

        // DNSTT (SlowDNS) + Pemicu: only when set, so exporting
        // a plain server is byte-identical to before. Written
        // with the Tapp names (see putSlowdnsPemicuQuery).
        putSlowdnsPemicuQuery(dicQuery, config)

        when (networkType) {
            NetworkType.TCP -> {
                dicQuery["headerType"] = config.headerType?.ifEmpty { "none" }.orEmpty()
                config.host?.nullIfBlank()?.let { dicQuery["host"] = it }
            }

            NetworkType.KCP -> {
                dicQuery["headerType"] = config.headerType?.ifEmpty { "none" }.orEmpty()
                config.seed?.nullIfBlank()?.let { dicQuery["seed"] = it }
            }

            NetworkType.WS, NetworkType.HTTP_UPGRADE -> {
                config.host?.nullIfBlank()?.let { dicQuery["host"] = it }
                config.path?.nullIfBlank()?.let { dicQuery["path"] = it }
            }

            NetworkType.XHTTP -> {
                config.host?.nullIfBlank()?.let { dicQuery["host"] = it }
                config.path?.nullIfBlank()?.let { dicQuery["path"] = it }
                config.xhttpMode?.nullIfBlank()?.let { dicQuery["mode"] = it }
                config.xhttpExtra?.nullIfBlank()?.let { dicQuery["extra"] = it }
            }

            NetworkType.HTTP, NetworkType.H2 -> {
                dicQuery["type"] = "http"
                config.host?.nullIfBlank()?.let { dicQuery["host"] = it }
                config.path?.nullIfBlank()?.let { dicQuery["path"] = it }
            }

//            NetworkType.QUIC -> {
//                dicQuery["headerType"] = config.headerType?.ifEmpty { "none" }.orEmpty()
//                config.quicSecurity?.nullIfBlank()?.let { dicQuery["quicSecurity"] = it }
//                config.quicKey?.nullIfBlank()?.let { dicQuery["key"] = it }
//            }

            NetworkType.GRPC -> {
                config.mode?.nullIfBlank()?.let { dicQuery["mode"] = it }
                config.authority?.nullIfBlank()?.let { dicQuery["authority"] = it }
                config.serviceName?.nullIfBlank()?.let { dicQuery["serviceName"] = it }
            }

            else -> {}
        }

        return dicQuery
    }
}
