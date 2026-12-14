package com.v2ray.ang.fmt

import android.text.TextUtils
import com.v2ray.ang.AppConfig
import com.v2ray.ang.dto.VmessQRCode
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.enums.NetworkType
import com.v2ray.ang.extension.idnHost
import com.v2ray.ang.extension.nullIfBlank
import com.v2ray.ang.util.JsonUtil
import com.v2ray.ang.util.LogUtil
import com.v2ray.ang.util.Utils
import java.net.URI

object VmessFmt : FmtBase() {
    /**
     * Parses a Vmess string into a ProfileItem object.
     *
     * @param str the Vmess string to parse
     * @return the parsed ProfileItem object, or null if parsing fails
     */
    fun parse(str: String): ProfileItem? {
        if (str.indexOf('?') > 0 && str.indexOf('&') > 0) {
            return parseVmessStd(str)
        }

        val config = ProfileItem.create(EConfigType.VMESS)

        var result = str.replace(EConfigType.VMESS.protocolScheme, "")
        result = Utils.decode(result)
        if (TextUtils.isEmpty(result)) {
            LogUtil.w(AppConfig.TAG, "Toast decoding failed")
            return null
        }
        val vmessQRCode = JsonUtil.fromJson(result, VmessQRCode::class.java) ?: return null
        // Although VmessQRCode fields are non null, looks like Gson may still create null fields
        if (TextUtils.isEmpty(vmessQRCode.add)
            || TextUtils.isEmpty(vmessQRCode.port)
            || TextUtils.isEmpty(vmessQRCode.id)
            || TextUtils.isEmpty(vmessQRCode.net)
        ) {
            LogUtil.w(AppConfig.TAG, "Toast incorrect protocol")
            return null
        }

        config.remarks = vmessQRCode.ps
        config.server = vmessQRCode.add
        config.serverPort = vmessQRCode.port
        config.password = vmessQRCode.id
        config.method =
            if (TextUtils.isEmpty(vmessQRCode.scy)) AppConfig.DEFAULT_SECURITY else vmessQRCode.scy

        config.network = vmessQRCode.net
        if (config.network.isNullOrEmpty()) {
            config.network = NetworkType.TCP.type
        }
        config.headerType = vmessQRCode.type
        config.host = vmessQRCode.host
        config.path = vmessQRCode.path

        when (NetworkType.fromString(config.network)) {
            NetworkType.KCP -> {
                config.seed = vmessQRCode.path
            }

//            NetworkType.QUIC -> {
//                config.quicSecurity = vmessQRCode.host
//                config.quicKey = vmessQRCode.path
//            }

            NetworkType.GRPC -> {
                config.mode = vmessQRCode.type
                config.serviceName = vmessQRCode.path
                config.authority = vmessQRCode.host
            }

            else -> {}
        }

        config.security = vmessQRCode.tls
        // Onering: a link SNI "onering:<real>:<bug>" splits into the
        // real SNI + Onering on + bug domain; a plain SNI stays as-is.
        AppConfig.parseOneringSni(vmessQRCode.sni)?.let { (real, bug) ->
            config.sni = real
            config.oneringEnabled = true
            config.oneringBug = bug
        } ?: run { config.sni = vmessQRCode.sni }
        config.fingerPrint = vmessQRCode.fp
        config.alpn = vmessQRCode.alpn
        config.insecure = when (vmessQRCode.insecure) {
            "1" -> true
            "0" -> false
            else -> false
        }
        config.verifyPeerCertByName = vmessQRCode.vcn
        config.pinnedCA256 = vmessQRCode.pcs

        // DNSTT (SlowDNS) + Pemicu settings carried in the share
        // JSON (Tapp names slowdns_*/pemicu*, fork legacy dnstt_*
        // as fallback). A link without them imports exactly as
        // before.
        if (vmessQRCode.pemicu == "1" || vmessQRCode.pemicu == "true") {
            config.pemicuEnabled = true
        }
        config.pemicuDomain = vmessQRCode.pemicu_domain?.nullIfBlank()
        config.pemicuPort = vmessQRCode.pemicu_port?.toIntOrNull()
        config.pemicuInterval = vmessQRCode.pemicu_interval?.toIntOrNull()
        val slowdnsEnabled = vmessQRCode.slowdns_enabled
        if (slowdnsEnabled == "1" || slowdnsEnabled == "true") {
            config.dnsttEnabled = true
        }
        val ns = vmessQRCode.slowdns_ns ?: vmessQRCode.dnstt_ns ?: vmessQRCode.slowdns
        config.dnsttNS = ns?.nullIfBlank()
        val pubkey = vmessQRCode.slowdns_pubkey ?: vmessQRCode.dnstt_pubkey ?: vmessQRCode.slowdnskey
        config.dnsttPubkey = pubkey?.nullIfBlank()
        val resolver = vmessQRCode.slowdns_resolver ?: vmessQRCode.dnstt_resolver
        config.dnsttResolver = resolver?.nullIfBlank()
        val recordType = vmessQRCode.slowdns_type ?: vmessQRCode.dnstt_record_type
        if (!recordType.isNullOrBlank()) {
            config.dnsttRecordType = AppConfig.normalizeDnsttRecordType(recordType)
        }
        // KCP window + tuning lanjutan (absent in old links =
        // null = defaults; window preserved as entered, the
        // outbound builder clamps it).
        val kcpWindow = vmessQRCode.slowdns_kcp_window ?: vmessQRCode.dnstt_kcp_window
        config.dnsttKcpWindow = kcpWindow?.trim()?.toIntOrNull()
        val tuning = vmessQRCode.slowdns_tuning ?: vmessQRCode.dnstt_tuning
        config.dnsttTuning = tuning?.nullIfBlank()
        // Block QUIC toggle (fix37): absent = null = ON.
        when (vmessQRCode.slowdns_block_quic ?: vmessQRCode.dnstt_block_quic) {
            "0", "false" -> config.dnsttBlockQuic = false
            "1", "true" -> config.dnsttBlockQuic = true
        }
        if (!config.dnsttNS.isNullOrBlank() && !config.dnsttPubkey.isNullOrBlank()) {
            config.dnsttEnabled = true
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
        val vmessQRCode = VmessQRCode()

        vmessQRCode.v = "2"
        vmessQRCode.ps = config.remarks
        vmessQRCode.add = config.server.orEmpty()
        vmessQRCode.port = config.serverPort.orEmpty()
        vmessQRCode.id = config.password.orEmpty()
        vmessQRCode.scy = config.method.orEmpty()
        vmessQRCode.aid = "0"

        vmessQRCode.net = config.network.orEmpty()
        vmessQRCode.type = config.headerType.orEmpty()
        when (NetworkType.fromString(config.network)) {
            NetworkType.KCP -> {
                vmessQRCode.path = config.seed.orEmpty()
            }

//            NetworkType.QUIC -> {
//                vmessQRCode.host = config.quicSecurity.orEmpty()
//                vmessQRCode.path = config.quicKey.orEmpty()
//            }

            NetworkType.GRPC -> {
                vmessQRCode.type = config.mode.orEmpty()
                vmessQRCode.path = config.serviceName.orEmpty()
                vmessQRCode.host = config.authority.orEmpty()
            }

            else -> {}
        }

        config.host?.nullIfBlank()?.let { vmessQRCode.host = it }
        config.path?.nullIfBlank()?.let { vmessQRCode.path = it }

        vmessQRCode.tls = config.security.orEmpty()
        // Onering: export the combined "onering:<real>:<bug>" SNI so
        // the link copies back to TB/TC unchanged.
        vmessQRCode.sni = (AppConfig.effectiveSni(config) ?: config.sni).orEmpty()
        vmessQRCode.fp = config.fingerPrint.orEmpty()
        vmessQRCode.alpn = config.alpn.orEmpty()
        vmessQRCode.insecure = when (config.insecure) {
            true -> "1"
            false -> "0"
            else -> ""
        }
        vmessQRCode.vcn = config.verifyPeerCertByName.orEmpty()
        vmessQRCode.pcs = config.pinnedCA256.orEmpty()

        // DNSTT (SlowDNS) + Pemicu: only when set; null fields
        // are omitted by Gson, so a plain server exports
        // byte-identical to before. Written with the Tapp names
        // (slowdns_*/pemicu*).
        if (config.isDnsttEnabled()) {
            vmessQRCode.slowdns_enabled = "1"
            vmessQRCode.slowdns_ns = config.dnsttNS?.nullIfBlank()
            vmessQRCode.slowdns_pubkey = config.dnsttPubkey?.nullIfBlank()
            vmessQRCode.slowdns_resolver = config.dnsttResolver?.nullIfBlank()
            vmessQRCode.slowdns_type =
                AppConfig.dnsttRecordTypeForLink(config.dnsttRecordType)
            vmessQRCode.slowdns_kcp_window = config.dnsttKcpWindow?.toString()
            vmessQRCode.slowdns_tuning = config.dnsttTuning?.nullIfBlank()
            // Written only when opted out (default ON = absent).
            if (config.dnsttBlockQuic == false) vmessQRCode.slowdns_block_quic = "0"
        }
        if (config.pemicuEnabled == true) {
            vmessQRCode.pemicu = "1"
            vmessQRCode.pemicu_domain = config.pemicuDomain?.nullIfBlank()
            vmessQRCode.pemicu_port = config.pemicuPort?.toString()
            vmessQRCode.pemicu_interval = config.pemicuInterval?.toString()
        }

        val json = JsonUtil.toJson(vmessQRCode)
        return Utils.encode(json)
    }

    /**
     * Parses a standard Vmess URI string into a ProfileItem object.
     *
     * @param str the standard Vmess URI string to parse
     * @return the parsed ProfileItem object, or null if parsing fails
     */
    fun parseVmessStd(str: String): ProfileItem? {
        val config = ProfileItem.create(EConfigType.VMESS)

        val uri = URI(Utils.fixIllegalUrl(str))
        if (uri.rawQuery.isNullOrEmpty()) return null
        val queryParam = getQueryParam(uri)

        config.remarks = Utils.decodeURIComponent(uri.fragment.orEmpty()).let { it.ifEmpty { "none" } }
        config.server = uri.idnHost
        config.serverPort = uri.port.toString()
        config.password = uri.userInfo
        config.method = AppConfig.DEFAULT_SECURITY

        getItemFormQuery(config, queryParam)

        return config
    }


}