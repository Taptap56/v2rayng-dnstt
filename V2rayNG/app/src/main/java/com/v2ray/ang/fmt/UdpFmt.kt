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

/**
 * Udp entry link: udp://<uuid-or-password>@host:port?engine=...#remarks
 *
 * One standalone entry, engine picked inside it:
 * - engine=mkcp: VLESS over mKCP (UDP Custom style). userinfo is
 *   the VLESS UUID; seed/mtu/tti/headerType are the mKCP settings
 *   (same keys the VLESS kcp link uses). No TLS.
 * - engine=hysteria: Hysteria2. userinfo is the auth password;
 *   sni/insecure/obfs-password/mport like the hysteria2:// link,
 *   plus hop-interval and up/down (Mbps) which the hysteria2://
 *   format does not carry.
 * - engine=zivpn: ZiVPN-style Hysteria2 (salamander obfs +
 *   port-hopping range). ZiVPN is a Hysteria2 derivative, so the
 *   wire is the same hysteria outbound; only the label and the
 *   editor defaults differ.
 *
 * Every non-blank field is written regardless of engine, so
 * switching engine in the editor and copying the link loses
 * nothing; import reads them all back.
 */
object UdpFmt : FmtBase() {

    fun parse(str: String): ProfileItem {
        val config = ProfileItem.create(EConfigType.UDP)

        val uri = URI(Utils.fixIllegalUrl(str))
        config.remarks = Utils.decodeURIComponent(uri.fragment.orEmpty()).let { it.ifEmpty { "none" } }
        config.server = uri.idnHost
        config.serverPort = (if (uri.port == -1) AppConfig.DEFAULT_PORT else uri.port).toString()
        config.password = uri.userInfo?.let { Utils.decodeURIComponent(it) }

        val queryParam = if (!uri.rawQuery.isNullOrEmpty()) getQueryParam(uri) else emptyMap()

        config.udpEngine = AppConfig.udpEngineOrDefault(queryParam["engine"])

        // mKCP settings (same keys as the VLESS kcp link).
        config.seed = queryParam["seed"].nullIfBlank()
        config.kcpMtu = queryParam["mtu"]?.toIntOrNull()
        config.kcpTti = queryParam["tti"]?.toIntOrNull()
        config.headerType = queryParam["headerType"].nullIfBlank()

        // Hysteria2 / ZiVPN settings (hysteria2:// keys, plus
        // hop-interval and up/down Mbps).
        config.sni = queryParam["sni"].nullIfBlank()
        config.insecure = when (queryParam["insecure"] ?: queryParam["allowInsecure"]) {
            "1", "true" -> true
            "0", "false" -> false
            else -> null
        }
        config.obfsPassword = (queryParam["obfs-password"] ?: queryParam["obfsPassword"]).nullIfBlank()
        config.portHopping = queryParam["mport"].nullIfBlank()
        config.portHoppingInterval = (queryParam["hop-interval"] ?: queryParam["hopInterval"]).nullIfBlank()
        config.bandwidthUp = queryParam["up"].nullIfBlank()
        config.bandwidthDown = queryParam["down"].nullIfBlank()
        config.pinnedCA256 = queryParam["pinSHA256"].nullIfBlank()

        applyEngineTransport(config)
        return config
    }

    /** Network/security follow the engine: mKCP is plain UDP
     * (no TLS), Hysteria/ZiVPN are hysteria + TLS. */
    fun applyEngineTransport(config: ProfileItem) {
        if (config.udpEngineOrDefault() == AppConfig.UDP_ENGINE_MKCP) {
            config.network = NetworkType.KCP.type
            config.security = ""
        } else {
            config.network = NetworkType.HYSTERIA.type
            config.security = AppConfig.TLS
        }
    }

    fun toUri(config: ProfileItem): String {
        val dicQuery = LinkedHashMap<String, String>()
        dicQuery["engine"] = config.udpEngineOrDefault()

        config.seed?.nullIfBlank()?.let { dicQuery["seed"] = it }
        config.kcpMtu?.let { dicQuery["mtu"] = it.toString() }
        config.kcpTti?.let { dicQuery["tti"] = it.toString() }
        config.headerType?.nullIfBlank()?.takeIf { it != "none" }?.let {
            dicQuery["headerType"] = it
        }

        config.sni?.nullIfBlank()?.let { dicQuery["sni"] = it }
        config.insecure?.let { dicQuery["insecure"] = if (it) "1" else "0" }
        if (config.obfsPassword.isNotNullEmpty()) {
            dicQuery["obfs"] = "salamander"
            dicQuery["obfs-password"] = config.obfsPassword.orEmpty()
        }
        config.portHopping?.nullIfBlank()?.let { dicQuery["mport"] = it }
        config.portHoppingInterval?.nullIfBlank()?.let { dicQuery["hop-interval"] = it }
        config.bandwidthUp?.nullIfBlank()?.let { dicQuery["up"] = it }
        config.bandwidthDown?.nullIfBlank()?.let { dicQuery["down"] = it }
        config.pinnedCA256?.nullIfBlank()?.let { dicQuery["pinSHA256"] = it }

        return toUri(config, config.password, dicQuery)
    }
}
