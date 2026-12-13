package com.v2ray.ang.ui.server

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.Saver
import androidx.compose.runtime.setValue
import com.v2ray.ang.AppConfig
import com.v2ray.ang.AppConfig.DEFAULT_PORT
import com.v2ray.ang.AppConfig.DNSTT_DEFAULT_RECORD_TYPE
import com.v2ray.ang.AppConfig.TAPTAPDNS_DEFAULT_METHOD
import com.v2ray.ang.AppConfig.TAPTAPDNS_DEFAULT_RECORD_TYPE
import com.v2ray.ang.AppConfig.TAPTAPDNS_DEFAULT_RESOLVERS
import com.v2ray.ang.AppConfig.PEMICU_DEFAULT_INTERVAL
import com.v2ray.ang.AppConfig.PEMICU_DEFAULT_PORT
import com.v2ray.ang.AppConfig.REALITY
import com.v2ray.ang.AppConfig.SSH_DEFAULT_SNI_VERSION
import com.v2ray.ang.AppConfig.WIREGUARD_LOCAL_ADDRESS_V4
import com.v2ray.ang.AppConfig.WIREGUARD_LOCAL_MTU
import com.v2ray.ang.AppConfig.WIREGUARD_LOCAL_REMOTE_DNS
import com.v2ray.ang.AppConfig.taptapDnsMethodOrDefault
import com.v2ray.ang.AppConfig.taptapDnsRecordTypeOrDefault
import com.v2ray.ang.AppConfig.normalizeDnsttRecordType
import com.v2ray.ang.AppConfig.sanitizeDnsttTuning
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.enums.NetworkType
import com.v2ray.ang.extension.nullIfBlank
import com.v2ray.ang.util.JsonUtil

class ServerUiState(
    configType: EConfigType,
    remarks: String = "",
    address: String = "",
    port: String = DEFAULT_PORT.toString(),
    password: String = "",
    method: String = "",
    flow: String = "",
    encryption: String = "",
    username: String = "",
    secretKey: String = "",
    publicKey: String = "",
    preSharedKey: String = "",
    reserved: String = "0,0,0",
    localAddress: String = WIREGUARD_LOCAL_ADDRESS_V4,
    mtu: String = WIREGUARD_LOCAL_MTU,
    remoteDNS: String = WIREGUARD_LOCAL_REMOTE_DNS,
    obfsPassword: String = "",
    portHopping: String = "",
    portHoppingInterval: String = "",
    bandwidthDown: String = "",
    bandwidthUp: String = "",
    network: String = NetworkType.TCP.type,
    headerType: String = "none",
    mode: String = "",
    xhttpMode: String = "",
    serviceName: String = "",
    authority: String = "",
    host: String = "",
    path: String = "",
    xhttpExtra: String = "",
    finalMask: String = "",
    seed: String = "",
    kcpMtu: String = "",
    kcpTti: String = "",
    browserDialerMode: String = "",
    streamSecurity: String = "",
    sni: String = "",
    allowInsecure: Boolean = false,
    fingerPrint: String = "",
    alpn: String = "",
    publicKeyReality: String = "",
    shortId: String = "",
    spiderX: String = "",
    mldsa65Verify: String = "",
    echConfigList: String = "",
    verifyPeerCertByName: String = "",
    pinnedCA256: String = "",
    dnsttEnabled: Boolean = false,
    dnsttNS: String = "",
    dnsttPubkey: String = "",
    dnsttResolver: String = "",
    dnsttRecordType: String = DNSTT_DEFAULT_RECORD_TYPE,
    dnsttKcpWindow: String = "",
    dnsttTuning: String = "",
    oneringEnabled: Boolean = false,
    oneringBug: String = "",
    pemicuEnabled: Boolean = false,
    pemicuDomain: String = "",
    pemicuInterval: String = PEMICU_DEFAULT_INTERVAL.toString(),
    pemicuPort: String = PEMICU_DEFAULT_PORT.toString(),
    sshPrivateKey: String = "",
    sshUsePayload: Boolean = false,
    sshUseEnhanced: Boolean = false,
    sshUseTls: Boolean = false,
    sshUseSlowdns: Boolean = false,
    sshRemoteProxy: String = "",
    sshPayload: String = "",
    sshSni: String = "",
    sshSniVersion: String = SSH_DEFAULT_SNI_VERSION,
    sshInsecure: Boolean = false,
    mdnsDomain: String = "",
    mdnsKey: String = "",
    mdnsMethod: Int = TAPTAPDNS_DEFAULT_METHOD,
    mdnsResolvers: String = TAPTAPDNS_DEFAULT_RESOLVERS,
    mdnsRelay: String = "",
    mdnsRecordType: Int = TAPTAPDNS_DEFAULT_RECORD_TYPE,
    mdnsTuning: String = "",
    // Separate form fields for the common tuning keys; they are
    // parsed from / merged back into mdnsTuning (see companion
    // helpers), so storage and taptapdns:// links keep the one
    // tuning string. Blank = core default.
    mdnsKcpWindow: String = "",
    mdnsKcpInterval: String = "",
    mdnsKcpResend: String = "",
    mdnsDownMtu: String = "",
    mdnsUpMtu: String = "",
    mdnsWorkers: String = "",
    mdnsBlockQuic: Boolean = true,
    isFetchingCert: Boolean = false
) {
    var configType by mutableStateOf(configType)
    var remarks by mutableStateOf(remarks)
    var address by mutableStateOf(address)
    var port by mutableStateOf(port)
    var password by mutableStateOf(password)
    var method by mutableStateOf(method)
    var flow by mutableStateOf(flow)
    var encryption by mutableStateOf(encryption)
    var username by mutableStateOf(username)
    var secretKey by mutableStateOf(secretKey)
    var publicKey by mutableStateOf(publicKey)
    var preSharedKey by mutableStateOf(preSharedKey)
    var reserved by mutableStateOf(reserved)
    var localAddress by mutableStateOf(localAddress)
    var mtu by mutableStateOf(mtu)
    var remoteDNS by mutableStateOf(remoteDNS)
    var obfsPassword by mutableStateOf(obfsPassword)
    var portHopping by mutableStateOf(portHopping)
    var portHoppingInterval by mutableStateOf(portHoppingInterval)
    var bandwidthDown by mutableStateOf(bandwidthDown)
    var bandwidthUp by mutableStateOf(bandwidthUp)
    var network by mutableStateOf(network)
    var headerType by mutableStateOf(headerType)
    var mode by mutableStateOf(mode)
    var xhttpMode by mutableStateOf(xhttpMode)
    var serviceName by mutableStateOf(serviceName)
    var authority by mutableStateOf(authority)
    var host by mutableStateOf(host)
    var path by mutableStateOf(path)
    var xhttpExtra by mutableStateOf(xhttpExtra)
    var finalMask by mutableStateOf(finalMask)
    var seed by mutableStateOf(seed)
    var kcpMtu by mutableStateOf(kcpMtu)
    var kcpTti by mutableStateOf(kcpTti)
    var browserDialerMode by mutableStateOf(browserDialerMode)
    var streamSecurity by mutableStateOf(streamSecurity)
    var sni by mutableStateOf(sni)
    var allowInsecure by mutableStateOf(allowInsecure)
    var fingerPrint by mutableStateOf(fingerPrint)
    var alpn by mutableStateOf(alpn)
    var publicKeyReality by mutableStateOf(publicKeyReality)
    var shortId by mutableStateOf(shortId)
    var spiderX by mutableStateOf(spiderX)
    var mldsa65Verify by mutableStateOf(mldsa65Verify)
    var echConfigList by mutableStateOf(echConfigList)
    var verifyPeerCertByName by mutableStateOf(verifyPeerCertByName)
    var pinnedCA256 by mutableStateOf(pinnedCA256)
    var dnsttEnabled by mutableStateOf(dnsttEnabled)
    var dnsttNS by mutableStateOf(dnsttNS)
    var dnsttPubkey by mutableStateOf(dnsttPubkey)
    var dnsttResolver by mutableStateOf(dnsttResolver)
    var dnsttRecordType by mutableStateOf(dnsttRecordType)
    var dnsttKcpWindow by mutableStateOf(dnsttKcpWindow)
    var dnsttTuning by mutableStateOf(dnsttTuning)
    var oneringEnabled by mutableStateOf(oneringEnabled)
    var oneringBug by mutableStateOf(oneringBug)
    var pemicuEnabled by mutableStateOf(pemicuEnabled)
    var pemicuDomain by mutableStateOf(pemicuDomain)
    var pemicuInterval by mutableStateOf(pemicuInterval)
    var pemicuPort by mutableStateOf(pemicuPort)
    var sshPrivateKey by mutableStateOf(sshPrivateKey)
    var sshUsePayload by mutableStateOf(sshUsePayload)
    var sshUseEnhanced by mutableStateOf(sshUseEnhanced)
    var sshUseTls by mutableStateOf(sshUseTls)
    var sshUseSlowdns by mutableStateOf(sshUseSlowdns)
    var sshRemoteProxy by mutableStateOf(sshRemoteProxy)
    var sshPayload by mutableStateOf(sshPayload)
    var sshSni by mutableStateOf(sshSni)
    var sshSniVersion by mutableStateOf(sshSniVersion)
    var sshInsecure by mutableStateOf(sshInsecure)
    var mdnsDomain by mutableStateOf(mdnsDomain)
    var mdnsKey by mutableStateOf(mdnsKey)
    var mdnsMethod by mutableStateOf(mdnsMethod)
    var mdnsResolvers by mutableStateOf(mdnsResolvers)
    var mdnsRelay by mutableStateOf(mdnsRelay)
    var mdnsRecordType by mutableStateOf(mdnsRecordType)
    var mdnsTuning by mutableStateOf(mdnsTuning)
    var mdnsKcpWindow by mutableStateOf(mdnsKcpWindow)
    var mdnsKcpInterval by mutableStateOf(mdnsKcpInterval)
    var mdnsKcpResend by mutableStateOf(mdnsKcpResend)
    var mdnsDownMtu by mutableStateOf(mdnsDownMtu)
    var mdnsUpMtu by mutableStateOf(mdnsUpMtu)
    var mdnsWorkers by mutableStateOf(mdnsWorkers)
    var mdnsBlockQuic by mutableStateOf(mdnsBlockQuic)
    var isFetchingCert by mutableStateOf(isFetchingCert)

    var isRemarksError by mutableStateOf(false)
    var isAddressError by mutableStateOf(false)
    var isPortError by mutableStateOf(false)
    var isPasswordError by mutableStateOf(false)

    fun toProfileItem(initialConfig: ProfileItem): ProfileItem {
        val isVmess = configType == EConfigType.VMESS
        val isVless = configType == EConfigType.VLESS
        val isShadowsocks = configType == EConfigType.SHADOWSOCKS
        val isSocksOrHttp = configType == EConfigType.SOCKS || configType == EConfigType.HTTP
        val isSsh = configType == EConfigType.SSH
        val isTaptapDns = configType == EConfigType.TAPTAPDNS
        val isWireguard = configType == EConfigType.WIREGUARD
        val isHysteria2 = configType == EConfigType.HYSTERIA2

        return initialConfig.copy(
            configType = configType,
            remarks = remarks,
            // TaptapDNS has no address/port fields of its own:
            // the tunnel domain is mirrored into server with port
            // 53 so the server list, description and duplicate
            // detection stay meaningful.
            server = if (isTaptapDns) mdnsDomain.trim() else address,
            serverPort = if (isTaptapDns) "53" else port,
            password = if (isTaptapDns) null else password,
            method = when {
                isVmess || isShadowsocks -> method
                isVless -> encryption
                else -> null
            },
            flow = if (isVless) flow else null,
            username = if (isSocksOrHttp || isSsh) username else null,
            secretKey = if (isWireguard) secretKey else null,
            publicKey = when {
                isWireguard -> publicKey
                streamSecurity == REALITY -> publicKeyReality
                else -> null
            },
            preSharedKey = if (isWireguard) preSharedKey else null,
            reserved = if (isWireguard) reserved else null,
            localAddress = if (isWireguard) localAddress else null,
            mtu = if (isWireguard) mtu.toIntOrNull() else null,
            remoteDNS = if (isWireguard) remoteDNS else null,
            obfsPassword = if (isHysteria2) obfsPassword else null,
            portHopping = if (isHysteria2) portHopping else null,
            portHoppingInterval = if (isHysteria2) portHoppingInterval else null,
            bandwidthDown = if (isHysteria2) bandwidthDown else null,
            bandwidthUp = if (isHysteria2) bandwidthUp else null,
            network = network,
            headerType = headerType,
            mode = mode.nullIfBlank(),
            xhttpMode = xhttpMode.nullIfBlank(),
            serviceName = serviceName.nullIfBlank(),
            authority = authority.nullIfBlank(),
            host = host,
            path = path,
            xhttpExtra = xhttpExtra.nullIfBlank(),
            finalMask = finalMask.nullIfBlank(),
            seed = seed.nullIfBlank(),
            kcpMtu = kcpMtu.toIntOrNull(),
            kcpTti = kcpTti.toIntOrNull(),
            browserDialerMode = if (network in listOf(NetworkType.WS.type, NetworkType.XHTTP.type)) {
                browserDialerMode.nullIfBlank()
            } else {
                null
            },
            security = streamSecurity,
            sni = sni,
            insecure = allowInsecure,
            fingerPrint = fingerPrint,
            alpn = alpn,
            shortId = shortId,
            spiderX = spiderX,
            mldsa65Verify = mldsa65Verify,
            echConfigList = echConfigList,
            verifyPeerCertByName = verifyPeerCertByName,
            pinnedCA256 = pinnedCA256,
            dnsttEnabled = dnsttEnabled,
            dnsttNS = dnsttNS.nullIfBlank(),
            dnsttPubkey = dnsttPubkey.nullIfBlank(),
            dnsttResolver = dnsttResolver.nullIfBlank(),
            dnsttRecordType = dnsttRecordType.ifBlank { DNSTT_DEFAULT_RECORD_TYPE },
            // Stored raw (like kcpMtu/kcpTti/pemicuInterval): a
            // non-numeric edit becomes null (default 4096) and the
            // 16..8192 clamp happens when building the outbound.
            dnsttKcpWindow = dnsttKcpWindow.toIntOrNull(),
            dnsttTuning = sanitizeDnsttTuning(dnsttTuning).nullIfBlank(),
            oneringEnabled = oneringEnabled,
            oneringBug = oneringBug.nullIfBlank(),
            pemicuEnabled = pemicuEnabled,
            pemicuDomain = pemicuDomain.nullIfBlank(),
            pemicuInterval = pemicuInterval.toIntOrNull(),
            // A port equal to the default (443) is the same as no
            // port (the manager falls back to 443): when Pemicu is
            // off, the editor's default port text must not
            // materialize into a stored value on a legacy profile,
            // while a non-default port is real user data and is
            // kept even when off (same rule as the saved domain).
            pemicuPort = pemicuPort.toIntOrNull()?.takeIf {
                pemicuEnabled || it != PEMICU_DEFAULT_PORT
            },
            sshPrivateKey = if (isSsh) sshPrivateKey.nullIfBlank() else null,
            // The layers are the canonical form now; the legacy
            // single sshMethod is no longer written.
            sshMethod = null,
            sshUsePayload = if (isSsh) sshUsePayload else null,
            sshUseEnhanced = if (isSsh) sshUseEnhanced else null,
            sshUseTls = if (isSsh) sshUseTls else null,
            sshUseSlowdns = if (isSsh) sshUseSlowdns else null,
            sshRemoteProxy = if (isSsh) sshRemoteProxy.nullIfBlank() else null,
            sshPayload = if (isSsh) sshPayload.nullIfBlank() else null,
            sshSni = if (isSsh) sshSni.nullIfBlank() else null,
            sshSniVersion = if (isSsh) sshSniVersion.ifBlank { SSH_DEFAULT_SNI_VERSION } else null,
            sshInsecure = if (isSsh) sshInsecure else null,
            mdnsDomain = if (isTaptapDns) mdnsDomain.trim().nullIfBlank() else null,
            mdnsKey = if (isTaptapDns) mdnsKey.trim().nullIfBlank() else null,
            mdnsMethod = if (isTaptapDns) taptapDnsMethodOrDefault(mdnsMethod) else null,
            mdnsResolvers = if (isTaptapDns) mdnsResolvers.trim().nullIfBlank() else null,
            mdnsRelay = if (isTaptapDns) mdnsRelay.trim().nullIfBlank() else null,
            mdnsRecordType = if (isTaptapDns) {
                taptapDnsRecordTypeOrDefault(mdnsRecordType)
            } else {
                null
            },
            // The separate fields win over the same keys typed
            // in the tuning text; a blank field removes its key
            // and every other tuning key is kept as typed.
            mdnsTuning = if (isTaptapDns) {
                mergeTaptapDnsTuning(
                    mdnsTuning,
                    listOf(
                        "window" to mdnsKcpWindow,
                        "interval" to mdnsKcpInterval,
                        "resend" to mdnsKcpResend,
                        "downmtu" to mdnsDownMtu,
                        "upmtu" to mdnsUpMtu,
                        "workers" to mdnsWorkers
                    )
                ).nullIfBlank()
            } else {
                null
            },
            mdnsBlockQuic = if (isTaptapDns) mdnsBlockQuic else null
        )
    }

    companion object {
        fun fromProfileItem(
            initialConfig: ProfileItem
        ): ServerUiState =
            ServerUiState(
                configType = initialConfig.configType,
                remarks = initialConfig.remarks,
                address = initialConfig.server
                    ?: if (initialConfig.configType == EConfigType.TAPTAPDNS) {
                        initialConfig.mdnsDomain ?: ""
                    } else {
                        ""
                    },
                port = if (initialConfig.configType == EConfigType.TAPTAPDNS) {
                    "53"
                } else {
                    initialConfig.serverPort ?: DEFAULT_PORT.toString()
                },
                password = initialConfig.password ?: "",
                method = initialConfig.method ?: "",
                flow = initialConfig.flow ?: "",
                encryption = initialConfig.method ?: "",
                username = initialConfig.username ?: "",
                secretKey = initialConfig.secretKey ?: "",
                publicKey = initialConfig.publicKey ?: "",
                preSharedKey = initialConfig.preSharedKey ?: "",
                reserved = initialConfig.reserved ?: "0,0,0",
                localAddress = initialConfig.localAddress ?: WIREGUARD_LOCAL_ADDRESS_V4,
                mtu = initialConfig.mtu?.toString() ?: WIREGUARD_LOCAL_MTU,
                remoteDNS = initialConfig.remoteDNS ?: WIREGUARD_LOCAL_REMOTE_DNS,
                obfsPassword = initialConfig.obfsPassword ?: "",
                portHopping = initialConfig.portHopping ?: "",
                portHoppingInterval = initialConfig.portHoppingInterval ?: "",
                bandwidthDown = initialConfig.bandwidthDown ?: "",
                bandwidthUp = initialConfig.bandwidthUp ?: "",
                network = initialConfig.network ?: NetworkType.TCP.type,
                headerType = initialConfig.headerType ?: "none",
                mode = initialConfig.mode ?: "",
                xhttpMode = initialConfig.xhttpMode ?: "",
                serviceName = initialConfig.serviceName ?: "",
                authority = initialConfig.authority ?: "",
                host = initialConfig.host ?: "",
                path = initialConfig.path ?: "",
                xhttpExtra = initialConfig.xhttpExtra ?: "",
                finalMask = initialConfig.finalMask ?: "",
                seed = initialConfig.seed ?: "",
                kcpMtu = initialConfig.kcpMtu?.toString() ?: "",
                kcpTti = initialConfig.kcpTti?.toString() ?: "",
                browserDialerMode = initialConfig.browserDialerMode ?: "",
                streamSecurity = initialConfig.security ?: "",
                sni = initialConfig.sni ?: "",
                allowInsecure = initialConfig.insecure == true,
                fingerPrint = initialConfig.fingerPrint ?: "",
                alpn = initialConfig.alpn ?: "",
                publicKeyReality = initialConfig.publicKey ?: "",
                shortId = initialConfig.shortId ?: "",
                spiderX = initialConfig.spiderX ?: "",
                mldsa65Verify = initialConfig.mldsa65Verify ?: "",
                echConfigList = initialConfig.echConfigList ?: "",
                verifyPeerCertByName = initialConfig.verifyPeerCertByName ?: "",
                pinnedCA256 = initialConfig.pinnedCA256 ?: "",
                dnsttEnabled = initialConfig.dnsttEnabled == true,
                dnsttNS = initialConfig.dnsttNS ?: "",
                dnsttPubkey = initialConfig.dnsttPubkey ?: "",
                dnsttResolver = initialConfig.dnsttResolver ?: "",
                dnsttRecordType = normalizeDnsttRecordType(
                    initialConfig.dnsttRecordType?.takeIf { it.isNotBlank() }
                ),
                dnsttKcpWindow = initialConfig.dnsttKcpWindow?.toString() ?: "",
                dnsttTuning = initialConfig.dnsttTuning ?: "",
                oneringEnabled = initialConfig.oneringEnabled == true,
                oneringBug = initialConfig.oneringBug ?: "",
                pemicuEnabled = initialConfig.pemicuEnabled == true,
                pemicuDomain = initialConfig.pemicuDomain ?: "",
                pemicuInterval = initialConfig.pemicuInterval?.toString()
                    ?: PEMICU_DEFAULT_INTERVAL.toString(),
                pemicuPort = initialConfig.pemicuPort?.toString()
                    ?: PEMICU_DEFAULT_PORT.toString(),
                sshPrivateKey = initialConfig.sshPrivateKey ?: "",
                // Legacy single method migrates to the layer flags
                // (ProfileItem.sshEffectiveUse*): a layer flag
                // already set wins, otherwise the old method maps
                // to its layer; "ws"/"ws-tls" map to no layer
                // (direct), and older SlowDNS profiles (blank method
                // + DNSTT fields) show the SlowDNS layer on.
                sshUsePayload = initialConfig.sshEffectiveUsePayload(),
                sshUseEnhanced = initialConfig.sshEffectiveUseEnhanced(),
                sshUseTls = initialConfig.sshEffectiveUseTls(),
                sshUseSlowdns = initialConfig.sshEffectiveUseSlowdns(),
                sshRemoteProxy = initialConfig.sshRemoteProxy ?: "",
                sshPayload = initialConfig.sshPayload ?: "",
                sshSni = initialConfig.sshSni ?: "",
                sshSniVersion = initialConfig.sshSniVersion?.takeIf { it.isNotBlank() }
                    ?: SSH_DEFAULT_SNI_VERSION,
                sshInsecure = initialConfig.sshInsecure == true,
                // TaptapDNS fields only load for that type, so
                // opening another protocol never materializes them;
                // the domain falls back to the mirrored server.
                mdnsDomain = if (initialConfig.configType == EConfigType.TAPTAPDNS) {
                    initialConfig.mdnsDomain ?: initialConfig.server ?: ""
                } else {
                    ""
                },
                mdnsKey = if (initialConfig.configType == EConfigType.TAPTAPDNS) {
                    initialConfig.mdnsKey ?: ""
                } else {
                    ""
                },
                mdnsMethod = taptapDnsMethodOrDefault(initialConfig.mdnsMethod),
                mdnsResolvers = if (initialConfig.configType == EConfigType.TAPTAPDNS) {
                    initialConfig.mdnsResolvers?.takeIf { it.isNotBlank() }
                        ?: TAPTAPDNS_DEFAULT_RESOLVERS
                } else {
                    TAPTAPDNS_DEFAULT_RESOLVERS
                },
                mdnsRelay = if (initialConfig.configType == EConfigType.TAPTAPDNS) {
                    initialConfig.mdnsRelay ?: ""
                } else {
                    ""
                },
                // Pre-fix24 entries have no record type stored:
                // they open (and save) as the HTTPS/1FT2 default.
                mdnsRecordType = taptapDnsRecordTypeOrDefault(
                    initialConfig.mdnsRecordType
                ),
                mdnsTuning = if (initialConfig.configType == EConfigType.TAPTAPDNS) {
                    initialConfig.mdnsTuning ?: ""
                } else {
                    ""
                },
                // Separate fields open filled from the stored
                // tuning string; absent key = blank (default).
                mdnsKcpWindow = taptapDnsField(initialConfig, "window"),
                mdnsKcpInterval = taptapDnsField(initialConfig, "interval"),
                mdnsKcpResend = taptapDnsField(initialConfig, "resend"),
                mdnsDownMtu = taptapDnsField(initialConfig, "downmtu"),
                mdnsUpMtu = taptapDnsField(initialConfig, "upmtu"),
                mdnsWorkers = taptapDnsField(initialConfig, "workers"),
                // Null (pre-fix26 entry) opens as ON; only an
                // explicit opt-out shows off. Other types keep
                // the default and never materialize the field.
                mdnsBlockQuic = if (initialConfig.configType == EConfigType.TAPTAPDNS) {
                    initialConfig.isTaptapDnsBlockQuic()
                } else {
                    true
                }
            )

        fun from(
            initialConfig: ProfileItem
        ): ServerUiState = fromProfileItem(initialConfig)

        /**
         * Value of [key] in the entry's tuning string for the
         * separate form field, "" when absent or not TaptapDNS.
         * The last occurrence wins, matching a core that applies
         * key=value pairs in order.
         */
        private fun taptapDnsField(config: ProfileItem, key: String): String {
            if (config.configType != EConfigType.TAPTAPDNS) return ""
            return config.mdnsTuning
                ?.split(";")
                ?.map { it.trim() }
                ?.lastOrNull {
                    it.contains("=") &&
                        it.substringBefore("=").trim().lowercase() == key
                }
                ?.substringAfter("=")
                ?.trim()
                ?: ""
        }

        /**
         * Merge the separate form fields back into the tuning
         * text: a non-blank field overwrites its key in place
         * (duplicates dropped, key normalized to lowercase), a
         * blank field removes its key, keys not yet in the text
         * are appended in field order, and every other segment
         * is kept as typed.
         */
        private fun mergeTaptapDnsTuning(
            tuning: String,
            fields: List<Pair<String, String>>
        ): String {
            val values = fields.associate { (key, value) -> key to value.trim() }
            val seen = mutableSetOf<String>()
            val segments = mutableListOf<String>()
            for (raw in tuning.split(";")) {
                val segment = raw.trim()
                if (segment.isEmpty()) continue
                val key = segment.substringBefore("=").trim().lowercase()
                if (segment.contains("=") && key in values) {
                    if (!seen.add(key)) continue
                    values[key]?.takeIf { it.isNotEmpty() }
                        ?.let { segments += "$key=$it" }
                } else {
                    segments += segment
                }
            }
            for ((key, value) in fields) {
                if (key !in seen && value.trim().isNotEmpty()) {
                    segments += "$key=${value.trim()}"
                }
            }
            return segments.joinToString(";")
        }

        val Saver: Saver<ServerUiState, String> = Saver(
            save = { JsonUtil.toJson(it.toProfileItem(ProfileItem.create(it.configType))) },
            restore = { saved ->
                JsonUtil.fromJsonSafe(saved, ProfileItem::class.java)?.let {
                    // Saved state from a MasterDnsVPN-era build:
                    // same legacy tuning migration as storage.
                    if (AppConfig.isLegacyTaptapDnsStoredJson(saved)) {
                        it.migrateLegacyTaptapDnsTuning()
                    }
                    fromProfileItem(it)
                }
            }
        )
    }
}
