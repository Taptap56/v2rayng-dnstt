package com.v2ray.ang.fmt

import com.v2ray.ang.AppConfig
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.enums.NetworkType
import com.v2ray.ang.extension.idnHost
import com.v2ray.ang.extension.isNotNullEmpty
import com.v2ray.ang.extension.nullIfBlank
import com.v2ray.ang.util.Utils
import java.net.URI

object Hysteria2Fmt : FmtBase() {
    /**
     * Parses a Hysteria2 URI string into a ProfileItem object.
     *
     * @param str the Hysteria2 URI string to parse
     * @return the parsed ProfileItem object, or null if parsing fails
     */
    fun parse(str: String): ProfileItem {
        val config = ProfileItem.create(EConfigType.HYSTERIA2)

        val uri = URI(Utils.fixIllegalUrl(str))
        config.remarks = Utils.decodeURIComponent(uri.fragment.orEmpty()).let { it.ifEmpty { "none" } }
        config.server = uri.idnHost
        config.serverPort = (if (uri.port == -1) AppConfig.DEFAULT_PORT else uri.port).toString()
        config.password = uri.userInfo
        config.security = AppConfig.TLS
        config.network = NetworkType.HYSTERIA.type

        if (!uri.rawQuery.isNullOrEmpty()) {
            val queryParam = getQueryParam(uri)

            // Reads sni/insecure/alpn plus the slowdns_* DNSTT
            // section (absent in a plain hy2 link = DNSTT off,
            // exactly as before). No relay keys: DNSTT goes
            // directly to this Hysteria2 server.
            getItemFormQuery(config, queryParam)

            config.security = AppConfig.TLS
            config.network = NetworkType.HYSTERIA.type
            config.obfsPassword = queryParam["obfs-password"]
            config.portHopping = queryParam["mport"]
            config.portHoppingInterval =
                queryParam["hop-interval"] ?: queryParam["hopInterval"]
            config.bandwidthUp = queryParam["up"]
            config.bandwidthDown = queryParam["down"]
            config.pinnedCA256 = queryParam["pinSHA256"] ?: queryParam["pcs"]
            // A pinned fingerprint replaces allowInsecure
            // (removed in Xray 26.2.6+): drop insecure so
            // neither the core nor the launcher warning sees it.
            if (!config.pinnedCA256.isNullOrBlank()) {
                config.insecure = false
            }

        }

        return config
    }

    /**
     * Converts a ProfileItem object to a URI string.
     *
     * @param config the ProfileItem object to convert
     * @return the converted URI string
     */
    fun toUri(config: ProfileItem): String {
        val dicQuery = HashMap<String, String>()

        config.sni?.nullIfBlank()?.let { dicQuery["sni"] = it }
        config.alpn?.nullIfBlank()?.let { dicQuery["alpn"] = it }
        if (config.pinnedCA256.isNullOrBlank()) {
            config.insecure.let { dicQuery["insecure"] = if (it == true) "1" else "0" }
        }

        if (config.obfsPassword.isNotNullEmpty()) {
            dicQuery["obfs"] = "salamander"
            dicQuery["obfs-password"] = config.obfsPassword.orEmpty()
        }
        if (config.portHopping.isNotNullEmpty()) {
            dicQuery["mport"] = config.portHopping.orEmpty()
        }
        config.portHoppingInterval?.nullIfBlank()?.let { dicQuery["hop-interval"] = it }
        config.bandwidthUp?.nullIfBlank()?.let { dicQuery["up"] = it }
        config.bandwidthDown?.nullIfBlank()?.let { dicQuery["down"] = it }
        if (config.pinnedCA256.isNotNullEmpty()) {
            dicQuery["pinSHA256"] = config.pinnedCA256.orEmpty()
        }
        // DNSTT section: written only when on (putSlowdnsQuery
        // gates on isDnsttEnabled), so a plain Hysteria2 link
        // carries no slowdns_* keys. Type is written th/ts.
        putSlowdnsQuery(dicQuery, config)

        return toUri(config, config.password, dicQuery)
    }
}