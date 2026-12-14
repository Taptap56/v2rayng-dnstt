package com.v2ray.ang.core

import com.google.gson.JsonArray
import com.google.gson.JsonObject
import com.v2ray.ang.AngApplication
import com.v2ray.ang.AppConfig
import com.v2ray.ang.dto.V2rayConfig.OutboundBean
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.enums.NetworkType
import com.v2ray.ang.extension.isNotNullEmpty
import com.v2ray.ang.extension.nullIfBlank
import com.v2ray.ang.handler.MmkvManager
import com.v2ray.ang.util.HttpUtil
import com.v2ray.ang.util.JsonUtil
import com.v2ray.ang.util.LogUtil
import com.v2ray.ang.util.Utils

/**
 * Centralizes ProfileItem -> OutboundBean conversion.
 * Most protocol builders mirror the previous *Fmt.toOutbound behavior.
 */
object CoreOutboundBuilder {

    /** Dispatches a profile to protocol-specific outbound builder. */
    fun convert(profileItem: ProfileItem): OutboundBean? {
        val outbound = when (profileItem.configType) {
            EConfigType.VMESS -> toOutboundVmess(profileItem)
            EConfigType.SHADOWSOCKS -> toOutboundShadowsocks(profileItem)
            EConfigType.SOCKS -> toOutboundSocks(profileItem)
            EConfigType.VLESS -> toOutboundVless(profileItem)
            EConfigType.TROJAN -> toOutboundTrojan(profileItem)
            EConfigType.WIREGUARD -> toOutboundWireguard(profileItem)
            EConfigType.HYSTERIA2 -> toOutboundHysteria2(profileItem)
            EConfigType.HTTP -> toOutboundHttp(profileItem)
            EConfigType.SSH -> toOutboundSsh(profileItem, operatorDnsForSshDnstt(profileItem))
            EConfigType.TAPTAPDNS -> toOutboundTaptapDns(profileItem)
            EConfigType.UDP -> toOutboundUdp(profileItem)
            else -> null
        }

        outbound ?: return null
        val ret = updateOutboundWithGlobalSettings(outbound)
        if (!ret) return null
        return outbound
    }

    /** Applies global outbound options (mux, protocol-specific tweaks, etc.). */
    private fun updateOutboundWithGlobalSettings(outbound: OutboundBean): Boolean {
        try {
            var muxEnabled = MmkvManager.decodeSettingsBool(AppConfig.PREF_MUX_ENABLED, false)
            val protocol = outbound.protocol
            if (protocol.equals(EConfigType.SHADOWSOCKS.name, true)
                || protocol.equals(EConfigType.SOCKS.name, true)
                || protocol.equals(EConfigType.HTTP.name, true)
                || protocol.equals(EConfigType.TROJAN.name, true)
                || protocol.equals(EConfigType.WIREGUARD.name, true)
                || protocol.equals(EConfigType.HYSTERIA2.name, true)
                || protocol.equals(EConfigType.HYSTERIA.name, true)
                || protocol.equals(EConfigType.SSH.name, true)
                || protocol.equals(AppConfig.TAPTAPDNS, true)
            ) {
                muxEnabled = false
            } else if (outbound.streamSettings?.network == NetworkType.XHTTP.type) {
                muxEnabled = false
            }

            if (muxEnabled) {
                outbound.mux?.enabled = true
                outbound.mux?.concurrency = MmkvManager.decodeSettingsString(AppConfig.PREF_MUX_CONCURRENCY, "8").orEmpty().toInt()
                outbound.mux?.xudpConcurrency = MmkvManager.decodeSettingsString(AppConfig.PREF_MUX_XUDP_CONCURRENCY, AppConfig.DEFAULT_MUX_XUDP_CONCURRENCY).orEmpty().toInt()
                outbound.mux?.xudpProxyUDP443 = MmkvManager.decodeSettingsString(AppConfig.PREF_MUX_XUDP_QUIC, "reject")
                if (protocol.equals(EConfigType.VLESS.name, true) && outbound.settings?.flow?.isNotEmpty() == true) {
                    outbound.mux?.concurrency = -1
                }
            } else {
                outbound.mux?.enabled = false
                outbound.mux?.concurrency = -1
            }

        } catch (e: Exception) {
            LogUtil.e(AppConfig.TAG, "Failed to update outbound with global settings", e)
            return false
        }
        return true
    }

    /** Creates an initial outbound template for a protocol type. */
    fun createInitOutbound(configType: EConfigType): OutboundBean? {
        return when (configType) {
            EConfigType.VMESS,
            EConfigType.VLESS,
            EConfigType.SHADOWSOCKS,
            EConfigType.SOCKS,
            EConfigType.HTTP,
            EConfigType.SSH,
            EConfigType.TAPTAPDNS,
            EConfigType.TROJAN -> OutboundBean(
                protocol = configType.name.lowercase(),
                settings = OutboundBean.OutSettingsBean(),
                streamSettings = OutboundBean.StreamSettingsBean()
            )

            EConfigType.WIREGUARD -> OutboundBean(
                protocol = configType.name.lowercase(),
                settings = OutboundBean.OutSettingsBean(
                    secretKey = "",
                    peers = listOf(OutboundBean.OutSettingsBean.WireGuardBean())
                )
            )

            EConfigType.HYSTERIA,
            EConfigType.HYSTERIA2 -> OutboundBean(
                protocol = EConfigType.HYSTERIA.name.lowercase(),
                settings = OutboundBean.OutSettingsBean(),
                streamSettings = OutboundBean.StreamSettingsBean()
            )

            else -> null
        }
    }

    /**
     * Builds the native DNSTT outbound (proxy/dnstt in the forked
     * core): the selected server's outbound dials through it via
     * streamSettings.sockopt.dialerProxy. The tunnel lives inside
     * the core — no bundled binary, no SOCKS hop. The NS domain,
     * server public key, resolver and record type come from the
     * profile's DNSTT settings; the KCP window is the app default.
     * Internal (not private) so the settings mapping is
     * unit-testable: convert() reads MMKV and cannot run on plain
     * JVM tests.
     */
    /**
     * Picks the DNSTT resolver string for the config (v7-fix8: an
     * empty DNSTT resolver means "operator DNS", like 1FTunnel;
     * v7-fix12: ALL discovered operator DNS, comma-separated,
     * like 1FTunnel's auto resolver — the core fans the query
     * out to every resolver and takes the first response).
     * The entry's own resolver wins as typed; when it is blank,
     * every discovered operator DNS server is used; when none
     * was discovered, null — the core then falls back to its
     * built-in default (1.1.1.1:53), so the entry can still
     * connect. Pure so the mapping stays unit-testable on plain
     * JVM tests; the operator discovery itself lives with the
     * callers.
     */
    internal fun dnsttResolverFor(
        profileItem: ProfileItem,
        operatorDns: List<Pair<String, Int>>,
    ): String? {
        profileItem.dnsttResolver.nullIfBlank()?.let { return it }
        if (operatorDns.isEmpty()) return null
        return operatorDns.joinToString(",") { (host, port) ->
            if (host.contains(':')) "[$host]:$port" else "$host:$port"
        }
    }

    /**
     * Effective DNSTT KCP window for the config (v7-fix11:
     * per-entry, editable in the SlowDNS section). The entry's
     * own window wins as typed; when it is null, zero, or
     * negative the default (4096) applies; a positive value
     * outside 16..8192 is clamped to that range. Pure so the
     * mapping stays unit-testable on plain JVM tests.
     */
    internal fun dnsttKcpWindowFor(profileItem: ProfileItem): Int {
        val stored = profileItem.dnsttKcpWindow ?: return AppConfig.DNSTT_DEFAULT_KCP_WINDOW
        if (stored <= 0) return AppConfig.DNSTT_DEFAULT_KCP_WINDOW
        return stored.coerceIn(AppConfig.DNSTT_KCP_WINDOW_MIN, AppConfig.DNSTT_KCP_WINDOW_MAX)
    }

    /**
     * Record type string handed to the core (v7-fix19): the entry's
     * record type, followed by ";key=value;..." when the entry has
     * DNSTT tuning. A tuning without a record type goes with "auto"
     * (the core's default probing). Null when both are empty, which
     * keeps entries without tuning byte-identical to fix18.
     */
    internal fun dnsttRecordTypeFor(profileItem: ProfileItem): String? {
        val base = profileItem.dnsttRecordType.nullIfBlank()
        val tuning = AppConfig.sanitizeDnsttTuning(profileItem.dnsttTuning)
        if (tuning.isEmpty()) return base
        return "${base ?: "auto"};$tuning"
    }

    internal fun createDnsttOutbound(
        profileItem: ProfileItem,
        operatorDns: List<Pair<String, Int>> = emptyList(),
    ): OutboundBean {
        return OutboundBean(
            tag = AppConfig.TAG_DNSTT,
            protocol = "dnstt",
            settings = OutboundBean.OutSettingsBean(
                dnsttNs = profileItem.dnsttNS.nullIfBlank(),
                dnsttPubkey = profileItem.dnsttPubkey.nullIfBlank(),
                dnsttResolver = dnsttResolverFor(profileItem, operatorDns),
                dnsttKcpWindow = dnsttKcpWindowFor(profileItem),
                dnsttRecordType = dnsttRecordTypeFor(profileItem)
            ),
            streamSettings = OutboundBean.StreamSettingsBean()
        )
    }

    /**
     * Builds the inner VLESS relay for a Udp Hysteria/ZiVPN
     * entry riding under DNSTT (fix37 udp-hysteria-dnstt).
     * DNSTT carries TCP streams only and Hysteria is UDP, so
     * the Hysteria outbound dials through this relay
     * (dialerProxy): the core turns the UDP destination into
     * XUDP-over-TCP (mux), this relay's own dialerProxy is
     * the DNSTT outbound, and the VLESS server at the far end
     * of the tunnel dispatches the packets as UDP to the
     * Hysteria server. Proven E2E from VPS1 2026-12-15
     * (generate_204 204, app UDP DNS answered). Relay address
     * blank = the entry's server, port null = 5656.
     * Internal so the mapping is unit-testable.
     */
    internal fun createUdpDnsttRelayOutbound(profileItem: ProfileItem): OutboundBean {
        return OutboundBean(
            tag = AppConfig.TAG_UDP_DNSTT_RELAY,
            protocol = EConfigType.VLESS.name.lowercase(),
            settings = OutboundBean.OutSettingsBean(
                address = profileItem.udpDnsttRelayAddress.nullIfBlank()
                    ?: getServerAddress(profileItem),
                port = profileItem.udpDnsttRelayPort
                    ?: AppConfig.UDP_DNSTT_RELAY_DEFAULT_PORT,
                id = profileItem.udpDnsttRelayUuid.orEmpty(),
                encryption = "none",
                level = AppConfig.DEFAULT_LEVEL
            ),
            streamSettings = OutboundBean.StreamSettingsBean(
                network = NetworkType.TCP.type,
                security = "none",
                sockopt = OutboundBean.StreamSettingsBean.SockoptBean(
                    dialerProxy = AppConfig.TAG_DNSTT
                )
            )
        )
    }

    // ── Per-protocol builders — implementations are identical to each *Fmt.toOutbound ──

    private fun toOutboundVmess(profileItem: ProfileItem): OutboundBean? {
        val outboundBean = createInitOutbound(EConfigType.VMESS)

        outboundBean?.settings?.let { settings ->
            settings.address = getServerAddress(profileItem)
            settings.port = profileItem.serverPort.orEmpty().toInt()
            settings.id = profileItem.password.orEmpty()
            settings.security = profileItem.method
            settings.level = AppConfig.DEFAULT_LEVEL
        }

        val sni = outboundBean?.streamSettings?.let {
            populateTransportSettings(it, profileItem)
        }

        outboundBean?.streamSettings?.let {
            populateTlsSettings(it, profileItem, sni)
        }

        return outboundBean
    }

    private fun toOutboundVless(profileItem: ProfileItem): OutboundBean? {
        val outboundBean = createInitOutbound(EConfigType.VLESS)

        outboundBean?.settings?.let { settings ->
            settings.address = getServerAddress(profileItem)
            settings.port = profileItem.serverPort.orEmpty().toInt()
            settings.id = profileItem.password.orEmpty()
            settings.encryption = profileItem.method
            settings.flow = profileItem.flow
            settings.level = AppConfig.DEFAULT_LEVEL
        }

        val sni = outboundBean?.streamSettings?.let {
            populateTransportSettings(it, profileItem)
        }

        outboundBean?.streamSettings?.let {
            populateTlsSettings(it, profileItem, sni)
        }

        return outboundBean
    }

    private fun toOutboundShadowsocks(profileItem: ProfileItem): OutboundBean? {
        val outboundBean = createInitOutbound(EConfigType.SHADOWSOCKS)

        outboundBean?.settings?.let { settings ->
            settings.address = getServerAddress(profileItem)
            settings.port = profileItem.serverPort.orEmpty().toInt()
            settings.password = profileItem.password
            settings.method = profileItem.method
            settings.level = AppConfig.DEFAULT_LEVEL
        }

        val sni = outboundBean?.streamSettings?.let {
            populateTransportSettings(it, profileItem)
        }

        outboundBean?.streamSettings?.let {
            populateTlsSettings(it, profileItem, sni)
        }

        return outboundBean
    }

    private fun toOutboundTrojan(profileItem: ProfileItem): OutboundBean? {
        val outboundBean = createInitOutbound(EConfigType.TROJAN)

        outboundBean?.settings?.let { settings ->
            settings.address = getServerAddress(profileItem)
            settings.port = profileItem.serverPort.orEmpty().toInt()
            settings.password = profileItem.password
            settings.flow = profileItem.flow
            settings.level = AppConfig.DEFAULT_LEVEL
        }

        val sni = outboundBean?.streamSettings?.let {
            populateTransportSettings(it, profileItem)
        }

        outboundBean?.streamSettings?.let {
            populateTlsSettings(it, profileItem, sni)
        }

        return outboundBean
    }

    private fun toOutboundSocks(profileItem: ProfileItem): OutboundBean? {
        val outboundBean = createInitOutbound(EConfigType.SOCKS)

        outboundBean?.settings?.let { settings ->
            settings.address = getServerAddress(profileItem)
            settings.port = profileItem.serverPort.orEmpty().toInt()
            settings.level = AppConfig.DEFAULT_LEVEL
            if (profileItem.username.isNotNullEmpty()) {
                settings.user = profileItem.username.orEmpty()
                settings.pass = profileItem.password.orEmpty()
            }
        }

        return outboundBean
    }

    private fun toOutboundHttp(profileItem: ProfileItem): OutboundBean? {
        val outboundBean = createInitOutbound(EConfigType.HTTP)

        outboundBean?.settings?.let { settings ->
            settings.address = getServerAddress(profileItem)
            settings.port = profileItem.serverPort.orEmpty().toInt()
            settings.level = AppConfig.DEFAULT_LEVEL
            if (profileItem.username.isNotNullEmpty()) {
                settings.user = profileItem.username.orEmpty()
                settings.pass = profileItem.password.orEmpty()
            }
        }

        return outboundBean
    }

    /**
     * Builds the native SSH outbound (proxy/ssh in the forked core):
     * protocol "ssh", no transport/TLS settings — the core opens a
     * direct-tcpip channel per connection on one persistent SSH client.
     * When the profile carries DNSTT settings, the core dials the SSH
     * server through the DNSTT tunnel in-process (no dialerProxy).
     * Internal (not private) so the settings mapping is unit-testable:
     * convert() reads MMKV and cannot run on plain JVM tests.
     */
    internal fun toOutboundSsh(
        profileItem: ProfileItem,
        operatorDns: List<Pair<String, Int>> = emptyList(),
    ): OutboundBean? {
        val outboundBean = createInitOutbound(EConfigType.SSH)

        outboundBean?.settings?.let { settings ->
            settings.address = getServerAddress(profileItem)
            settings.port = profileItem.serverPort.orEmpty().toInt()
            settings.username = profileItem.username
            settings.password = profileItem.password
            settings.privateKey = profileItem.sshPrivateKey.nullIfBlank()
            // The DNSTT fields are only sent when the server is
            // actually dialed through SlowDNS. The core implies
            // SlowDNS from a set dnsttNs when no layer is on (legacy
            // profiles), and proto3 bools cannot tell "explicitly
            // off" from "unset" — so sending stale DNSTT fields
            // with all layers off would wrongly re-enable SlowDNS
            // in the core even after the user turned it off.
            // isSshSlowDns() already applies the legacy implication
            // (and the explicit-off rule), so gating on it keeps
            // old profiles working and new explicit-off profiles
            // direct. The profile itself keeps the fields, so
            // turning SlowDNS back on needs no re-entry.
            if (profileItem.isSshSlowDns()) {
                settings.dnsttNs = profileItem.dnsttNS.nullIfBlank()
                settings.dnsttPubkey = profileItem.dnsttPubkey.nullIfBlank()
                settings.dnsttResolver = dnsttResolverFor(profileItem, operatorDns)
                settings.dnsttRecordType = dnsttRecordTypeFor(profileItem)
                settings.dnsttKcpWindow = dnsttKcpWindowFor(profileItem)
            }
            // HTTP Custom style transport layers (combinable; no
            // layer on = direct TCP). The effective flags migrate
            // the legacy single method, so a profile stored by the
            // previous release keeps its method even if it was
            // never re-opened in the editor. The legacy JSON
            // "method" key is no longer written.
            settings.usePayload = profileItem.sshEffectiveUsePayload()
            settings.useEnhanced = profileItem.sshEffectiveUseEnhanced()
            settings.useTls = profileItem.sshEffectiveUseTls()
            settings.useSlowdns = profileItem.sshEffectiveUseSlowdns()
            settings.remoteProxy = profileItem.sshRemoteProxy.nullIfBlank()
            settings.payload = profileItem.sshPayload.nullIfBlank()
            settings.sni = profileItem.sshSni.nullIfBlank()
            settings.sniVersion = profileItem.sshSniVersion.nullIfBlank()
            settings.insecure = profileItem.sshInsecure
        }

        return outboundBean
    }

    /**
     * Resolver list for the TaptapDNS outbound: the entry's
     * comma-separated text split, trimmed, blanks dropped,
     * duplicates removed (first wins); empty means the default
     * resolver. Pure so the mapping stays unit-testable.
     */
    internal fun taptapDnsResolversFor(profileItem: ProfileItem): List<String> {
        val parsed = profileItem.mdnsResolvers.orEmpty()
            .split(Regex("[,;\\s]+"))
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .distinct()
        return parsed.ifEmpty { AppConfig.TAPTAPDNS_DEFAULT_RESOLVERS.split(",") }
    }

    /**
     * Builds the native TaptapDNS outbound (protocol
     * "taptapdns" in the forked core). The settings contract is
     * {"domain","key","method","resolvers","relay",
     * "record_type", "tuning"}: method is
     * the DATA_ENCRYPTION_METHOD id as a JSON number (default
     * 2=ChaCha20), resolvers a list of resolver addresses,
     * record_type the tunnel query type (65=HTTPS/1FT2 default,
     * 64=SVCB/1F, 16=TXT; pre-fix24 entries have none stored
     * and get 65). No
     * transport/TLS stream settings — the tunnel is DNS queries
     * to the resolvers. Internal (not private) so the settings
     * mapping is unit-testable: convert() reads MMKV and cannot
     * run on plain JVM tests.
     */
    internal fun toOutboundTaptapDns(profileItem: ProfileItem): OutboundBean? {
        val outboundBean = createInitOutbound(EConfigType.TAPTAPDNS)

        outboundBean?.settings?.let { settings ->
            settings.domain = profileItem.mdnsDomain.nullIfBlank()
                ?: profileItem.server.nullIfBlank()
            settings.key = profileItem.mdnsKey?.trim().orEmpty()
            settings.method = AppConfig.taptapDnsMethodOrDefault(profileItem.mdnsMethod)
            settings.resolvers = taptapDnsResolversFor(profileItem)
            settings.relay = profileItem.mdnsRelay?.trim().nullIfBlank()
            settings.recordType =
                AppConfig.taptapDnsRecordTypeOrDefault(profileItem.mdnsRecordType)
            // fix25 tuning passes through untouched; the core
            // parses, clamps and ignores unknown keys. Blank
            // stays absent so the core defaults apply.
            settings.tuning = profileItem.mdnsTuning?.trim().nullIfBlank()
        }
        outboundBean?.streamSettings = null

        return outboundBean
    }

    /**
     * Builds the standalone Udp entry's outbound by engine:
     * mkcp = VLESS over mKCP (network kcp, mtu/tti/seed
     * finalmask mkcp-legacy via populateTransportSettings,
     * security none — the same wire as the chip Udp inside
     * VLESS); hysteria and zivpn = the Hysteria2 outbound
     * (password, TLS SNI/insecure, salamander obfs when
     * obfsPassword is set, udphop when mport is set). ZiVPN is
     * a Hysteria2 derivative, so zivpn differs only in label
     * and editor defaults (obfs + port-hopping range), not on
     * the wire. Works on a copy so the stored profile is not
     * mutated (SlowDNS/Onering never stack on this entry).
     * Internal so the engine mapping is unit-testable:
     * convert() reads MMKV and cannot run on plain JVM tests.
     */
    internal fun toOutboundUdp(profileItem: ProfileItem): OutboundBean? {
        val engine = profileItem.udpEngineOrDefault()
        if (engine == AppConfig.UDP_ENGINE_TUIC || engine == AppConfig.UDP_ENGINE_JUICITY ||
            engine == AppConfig.UDP_ENGINE_OPENVPN
        ) {
            // Native core outbounds (proxy/tuic, proxy/juicity,
            // proxy/openvpn in the xray fork). password field
            // carries "uuid:password" for TUIC/Juicity, plain
            // password/user in params for OpenVPN.
            val parts = profileItem.password.orEmpty().split(":", limit = 2)
            return OutboundBean(
                protocol = engine,
                settings = OutboundBean.OutSettingsBean(
                    address = getServerAddress(profileItem),
                    port = profileItem.serverPort.orEmpty().toIntOrNull(),
                    uuid = if (engine == AppConfig.UDP_ENGINE_OPENVPN) null else parts.getOrNull(0)?.nullIfBlank(),
                    password = if (engine == AppConfig.UDP_ENGINE_OPENVPN) {
                        profileItem.password.nullIfBlank()
                    } else {
                        parts.getOrNull(1)?.nullIfBlank()
                    },
                    sni = profileItem.sni.nullIfBlank(),
                    pinnedPeerCertSha256 = profileItem.pinnedCA256.nullIfBlank(),
                    params = profileItem.udpParams.nullIfBlank(),
                )
            )
        }
        return if (engine == AppConfig.UDP_ENGINE_WIREGUARD ||
            engine == AppConfig.UDP_ENGINE_AMNEZIAWG
        ) {
            toOutboundWireguard(
                profileItem.copy(dnsttEnabled = false, oneringEnabled = false, finalMask = null)
            )?.also { outbound ->
                // AmneziaWG obfuscation params ride flat in the
                // wireguard settings (jc/jmin/jmax/s1/s2/h1-h4),
                // parsed from the entry's udpParams string.
                val kv = profileItem.udpParams.orEmpty().split(";")
                    .mapNotNull { part ->
                        val i = part.indexOf('=')
                        if (i <= 0) null else part.substring(0, i).trim().lowercase() to
                            part.substring(i + 1).trim().toLongOrNull()
                    }.toMap()
                outbound.settings?.let { s ->
                    s.jc = kv["jc"]; s.jmin = kv["jmin"]; s.jmax = kv["jmax"]
                    s.s1 = kv["s1"]; s.s2 = kv["s2"]
                    s.h1 = kv["h1"]; s.h2 = kv["h2"]; s.h3 = kv["h3"]; s.h4 = kv["h4"]
                }
            }
        } else if (profileItem.udpEngineOrDefault() == AppConfig.UDP_ENGINE_MKCP) {
            toOutboundVless(
                profileItem.copy(
                    network = NetworkType.KCP.type,
                    security = "",
                    method = profileItem.method.nullIfBlank() ?: "none",
                    flow = null,
                    headerType = profileItem.headerType.nullIfBlank() ?: "none",
                    kcpMtu = profileItem.kcpMtu ?: AppConfig.UDP_MKCP_DEFAULT_MTU,
                    kcpTti = profileItem.kcpTti ?: AppConfig.UDP_MKCP_DEFAULT_TTI,
                    dnsttEnabled = false,
                    oneringEnabled = false,
                    finalMask = null,
                )
            )
        } else {
            toOutboundHysteria2(
                profileItem.copy(
                    network = NetworkType.HYSTERIA.type,
                    security = AppConfig.TLS,
                    dnsttEnabled = false,
                    oneringEnabled = false,
                    finalMask = null,
                )
            )
        }
    }

    private fun toOutboundWireguard(profileItem: ProfileItem): OutboundBean? {
        val outboundBean = createInitOutbound(EConfigType.WIREGUARD)

        val rawAddresses = profileItem.localAddress
            ?.split(",")
            ?.map { it.trim() }
            ?.filter { it.isNotEmpty() }
            ?.ifEmpty { null }
            ?: listOf(AppConfig.WIREGUARD_LOCAL_ADDRESS_V4)

        val addresses = if (MmkvManager.decodeSettingsBool(AppConfig.PREF_IPV6_ENABLED) == true) {
            rawAddresses
        } else {
            val ipv4Addresses = rawAddresses.filter { !it.contains(":") }
            ipv4Addresses.ifEmpty { listOf(AppConfig.WIREGUARD_LOCAL_ADDRESS_V4) }
        }

        val defaultDns = AppConfig.WIREGUARD_LOCAL_REMOTE_DNS.split(",").map { it.trim() }

        val rawDNS = profileItem.remoteDNS
            ?.split(",")
            ?.map { it.trim() }
            ?.filter { it.isNotEmpty() }
            ?.ifEmpty { null }
            ?: defaultDns

        val remotes = if (MmkvManager.decodeSettingsBool(AppConfig.PREF_IPV6_ENABLED) == true) {
            rawDNS
        } else {
            rawDNS.filter { !it.contains(":") }
                // falling back to the IPv4 entries of the default list
                .ifEmpty { defaultDns.filter { !it.contains(":")} }
        }

        outboundBean?.settings?.let { wireguard ->
            wireguard.secretKey = profileItem.secretKey
            wireguard.address = addresses
            wireguard.port = null
            wireguard.peers?.firstOrNull()?.let { peer ->
                peer.publicKey = profileItem.publicKey.orEmpty()
                peer.preSharedKey = profileItem.preSharedKey?.nullIfBlank()
                peer.endpoint = Utils.getIpv6Address(profileItem.server) + ":${profileItem.serverPort}"
            }
            wireguard.mtu = profileItem.mtu
            wireguard.remoteDNS = remotes
            wireguard.reserved = profileItem.reserved?.takeIf { it.isNotBlank() }?.split(",")?.filter { it.isNotBlank() }?.map { it.trim().toInt() }
        }

        if (!profileItem.finalMask.isNullOrBlank()) {
            outboundBean?.streamSettings = OutboundBean.StreamSettingsBean()
            outboundBean?.streamSettings?.let {
                updateOutboundFinalMask(it, profileItem)
                it.network = null
            }
        }
        return outboundBean
    }

    private fun toOutboundHysteria2(profileItem: ProfileItem): OutboundBean? {
        val outboundBean = createInitOutbound(EConfigType.HYSTERIA2) ?: return null
        profileItem.network = NetworkType.HYSTERIA.type
        profileItem.alpn = "h3"

        outboundBean.settings?.let { server ->
            server.address = getServerAddress(profileItem)
            server.port = profileItem.serverPort.orEmpty().toInt()
            server.version = 2
        }

        val sni = outboundBean.streamSettings?.let {
            populateTransportSettings(it, profileItem)
        }

        outboundBean.streamSettings?.let {
            populateTlsSettings(it, profileItem, sni)
        }

        return outboundBean
    }

    private fun createTcpHttpRequest(
        host: String?,
        path: String?
    ): OutboundBean.StreamSettingsBean.TcpSettingsBean.HeaderBean.RequestBean {
        val requestString =
            """{"version":"1.1","method":"GET","headers":{"User-Agent":["Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.6478.122 Mobile Safari/537.36"],"Accept-Encoding":["gzip, deflate"],"Connection":["keep-alive"],"Pragma":"no-cache"}}"""
        val request = JsonUtil.fromJson(
            requestString,
            OutboundBean.StreamSettingsBean.TcpSettingsBean.HeaderBean.RequestBean::class.java
        ) ?: OutboundBean.StreamSettingsBean.TcpSettingsBean.HeaderBean.RequestBean()

        val parsedHost = host.orEmpty().split(",").map { it.trim() }.filter { it.isNotEmpty() }
        request.headers.Host = parsedHost.ifEmpty { null }
        request.path = path.orEmpty().split(",").map { it.trim() }.filter { it.isNotEmpty() }.ifEmpty { listOf("/") }
        return request
    }

    /**
     * Configures transport settings for an outbound connection.
     *
     * Sets up protocol-specific transport options based on the profile settings.
     *
     * @param streamSettings The stream settings to configure
     * @param profileItem The profile containing transport configuration
     * @return The Server Name Indication (SNI) value to use, or null if not applicable
     */
    fun populateTransportSettings(streamSettings: OutboundBean.StreamSettingsBean, profileItem: ProfileItem): String? {
        val transport = profileItem.network.orEmpty()
        val headerType = profileItem.headerType
        val host = profileItem.host
        val path = profileItem.path
        val seed = profileItem.seed
//        val quicSecurity = profileItem.quicSecurity
//        val key = profileItem.quicKey
        val mode = profileItem.mode
        val serviceName = profileItem.serviceName
        val authority = profileItem.authority
        val xhttpMode = profileItem.xhttpMode
        val xhttpExtra = profileItem.xhttpExtra
        val finalMask = profileItem.finalMask
        var sni: String? = null
        streamSettings.network = transport.ifEmpty { NetworkType.TCP.type }
        when (streamSettings.network) {
            NetworkType.TCP.type -> {
                val tcpSetting = OutboundBean.StreamSettingsBean.TcpSettingsBean()
                if (headerType == AppConfig.HEADER_TYPE_HTTP) {
                    tcpSetting.header.type = AppConfig.HEADER_TYPE_HTTP
                    val requestObj = createTcpHttpRequest(host, path)
                    tcpSetting.header.request = requestObj
                    sni = requestObj.headers.Host?.getOrNull(0)
                } else {
                    tcpSetting.header.type = "none"
                    sni = host
                }
                streamSettings.tcpSettings = tcpSetting
            }

            NetworkType.KCP.type -> {
                val kcpSetting = OutboundBean.StreamSettingsBean.KcpSettingsBean()
                profileItem.kcpMtu?.let { kcpSetting.mtu = it }
                profileItem.kcpTti?.let { kcpSetting.tti = it }
                streamSettings.kcpSettings = kcpSetting
                val udpMaskList =
                    mutableListOf<OutboundBean.StreamSettingsBean.FinalMaskBean.MaskBean>()
                if (seed.isNullOrEmpty()) {
                    udpMaskList.add(
                        OutboundBean.StreamSettingsBean.FinalMaskBean.MaskBean(
                            type = "mkcp-legacy"
                        )
                    )
                } else {
                    udpMaskList.add(
                        OutboundBean.StreamSettingsBean.FinalMaskBean.MaskBean(
                            type = "mkcp-legacy",
                            settings = OutboundBean.StreamSettingsBean.FinalMaskBean.MaskBean.MaskSettingsBean(
                                value = seed
                            )
                        )
                    )
                }
                if (!headerType.isNullOrEmpty() && headerType != "none") {
                    val kcpHeaderType = when {
                        headerType == "wechat-video" -> "wechat"
                        else -> headerType
                    }
                    udpMaskList.add(
                        OutboundBean.StreamSettingsBean.FinalMaskBean.MaskBean(
                            type = "mkcp-legacy",
                            settings =
                                OutboundBean.StreamSettingsBean.FinalMaskBean.MaskBean.MaskSettingsBean(
                                    header = kcpHeaderType,
                                    value = if (headerType == "dns" && !host.isNullOrEmpty()) {
                                        host
                                    } else {
                                        null
                                    }
                                )
                        )
                    )
                }
                streamSettings.finalmask = OutboundBean.StreamSettingsBean.FinalMaskBean(
                    udp = udpMaskList.toList()
                )
            }

            NetworkType.WS.type -> {
                val wssetting = OutboundBean.StreamSettingsBean.WsSettingsBean()
                wssetting.host = host.orEmpty()
                sni = host
                wssetting.path = path ?: "/"
                streamSettings.wsSettings = wssetting
            }

            NetworkType.HTTP_UPGRADE.type -> {
                val httpupgradeSetting = OutboundBean.StreamSettingsBean.HttpupgradeSettingsBean()
                httpupgradeSetting.host = host.orEmpty()
                sni = host
                httpupgradeSetting.path = path ?: "/"
                streamSettings.httpupgradeSettings = httpupgradeSetting
            }

            NetworkType.XHTTP.type -> {
                val xhttpSetting = OutboundBean.StreamSettingsBean.XhttpSettingsBean()
                xhttpSetting.host = host.orEmpty()
                sni = host
                xhttpSetting.path = path ?: "/"
                xhttpSetting.mode = xhttpMode
                xhttpSetting.extra = JsonUtil.parseString(xhttpExtra)
                streamSettings.xhttpSettings = xhttpSetting
            }

            NetworkType.H2.type, NetworkType.HTTP.type -> {
                streamSettings.network = NetworkType.H2.type
                val h2Setting = OutboundBean.StreamSettingsBean.HttpSettingsBean()
                h2Setting.host = host.orEmpty().split(",").map { it.trim() }.filter { it.isNotEmpty() }
                sni = h2Setting.host.getOrNull(0)
                h2Setting.path = path ?: "/"
                streamSettings.httpSettings = h2Setting
            }

//                    "quic" -> {
//                        val quicsetting = QuicSettingBean()
//                        quicsetting.security = quicSecurity ?: "none"
//                        quicsetting.key = key.orEmpty()
//                        quicsetting.header.type = headerType ?: "none"
//                        quicSettings = quicsetting
//                    }

            NetworkType.GRPC.type -> {
                val grpcSetting = OutboundBean.StreamSettingsBean.GrpcSettingsBean()
                grpcSetting.multiMode = mode == "multi"
                grpcSetting.serviceName = serviceName.orEmpty()
                grpcSetting.authority = authority.orEmpty()
                grpcSetting.idle_timeout = 60
                grpcSetting.health_check_timeout = 20
                sni = authority
                streamSettings.grpcSettings = grpcSetting
            }

            NetworkType.HYSTERIA.type -> {
                val hysteriaSetting = OutboundBean.StreamSettingsBean.HysteriaSettingsBean(
                    version = 2,
                    auth = profileItem.password.orEmpty(),
                )
                val quicParams = OutboundBean.StreamSettingsBean.FinalMaskBean.QuicParamsBean(
                    brutalUp = profileItem.bandwidthUp?.nullIfBlank(),
                    brutalDown = profileItem.bandwidthDown?.nullIfBlank(),
                )
                quicParams.congestion = if (quicParams.brutalUp != null || quicParams.brutalDown != null) "brutal" else null
                val hyUdpFinalmasks = mutableListOf<OutboundBean.StreamSettingsBean.FinalMaskBean.MaskBean>()
                if (profileItem.obfsPassword.isNotNullEmpty()) {
                    hyUdpFinalmasks.add(
                        OutboundBean.StreamSettingsBean.FinalMaskBean.MaskBean(
                            type = "salamander",
                            settings = OutboundBean.StreamSettingsBean.FinalMaskBean.MaskBean.MaskSettingsBean(
                                password = profileItem.obfsPassword
                            )
                        )
                    )
                }
                if (profileItem.portHopping.isNotNullEmpty()) {
                    val rawInterval = profileItem.portHoppingInterval?.trim().nullIfBlank()
                    val interval = if (rawInterval == null) {
                        "30"
                    } else {
                        val singleValue = rawInterval.toIntOrNull()
                        if (singleValue != null) {
                            if (singleValue < 5) {
                                "30"
                            } else {
                                rawInterval
                            }
                        } else {
                            val parts = rawInterval.split('-')
                            if (parts.size == 2) {
                                val start = parts[0].trim().toIntOrNull()
                                val end = parts[1].trim().toIntOrNull()
                                if (start != null && end != null) {
                                    val minStart = maxOf(5, start)
                                    val minEnd = maxOf(minStart, end)
                                    "$minStart-$minEnd"
                                } else {
                                    "30"
                                }
                            } else {
                                "30"
                            }
                        }
                    }
                    hyUdpFinalmasks.add(
                        OutboundBean.StreamSettingsBean.FinalMaskBean.MaskBean(
                            type = "udphop",
                            settings = OutboundBean.StreamSettingsBean.FinalMaskBean.MaskBean.MaskSettingsBean(
                                mode = "intervallocal,intervalremote",
                                interval = interval,
                                remotePorts = profileItem.portHopping,
                            )
                        )
                    )
                }
                val finalmask = OutboundBean.StreamSettingsBean.FinalMaskBean(
                    udp = hyUdpFinalmasks.toList(),
                    quicParams = quicParams,
                )
                streamSettings.hysteriaSettings = hysteriaSetting
                streamSettings.finalmask = finalmask
            }
        }
        finalMask?.let {
            val parsedFinalMask = JsonUtil.parseString(finalMask)
            if (parsedFinalMask != null) {
                streamSettings.finalmask = parsedFinalMask
            } else {
                LogUtil.w("V2rayConfigManager", "Invalid finalMask JSON, keeping previously generated finalmask")
            }
        }
        return sni
    }

    /**
     * Configures TLS or REALITY security settings for an outbound connection.
     *
     * Sets up security-related parameters like certificates, fingerprints, and SNI.
     *
     * @param streamSettings The stream settings to configure
     * @param profileItem The profile containing security configuration
     * @param sniExt An external SNI value to use if the profile doesn't specify one
     */
    fun populateTlsSettings(streamSettings: OutboundBean.StreamSettingsBean, profileItem: ProfileItem, sniExt: String?) {
        val streamSecurity = profileItem.security.orEmpty()
        val allowInsecure = profileItem.insecure == true && profileItem.pinnedCA256.isNullOrEmpty()
        val sni = if (profileItem.sni.isNullOrEmpty()) {
            when {
                sniExt.isNotNullEmpty() && Utils.isDomainName(sniExt) -> sniExt
                profileItem.server.isNotNullEmpty() && Utils.isDomainName(profileItem.server) -> profileItem.server
                else -> sniExt
            }
        } else {
            profileItem.sni
        }
        // Onering (dharak36/xray-onering): when on with a bug domain,
        // the ServerName sent to the core is "onering:<real>:<bug>" —
        // the core puts the bug in extension 0xff00 (first) and the
        // real domain in the standard SNI.
        val effectiveSni = if (profileItem.oneringEnabled == true) {
            AppConfig.buildOneringSni(sni, profileItem.oneringBug) ?: sni
        } else {
            sni
        }

        streamSettings.security = streamSecurity.nullIfBlank()
        if (streamSettings.security == null) return
        val tlsSetting = OutboundBean.StreamSettingsBean.TlsSettingsBean(
            allowInsecure = allowInsecure,
            serverName = effectiveSni.nullIfBlank(),
            fingerprint = profileItem.fingerPrint.nullIfBlank(),
            alpn = profileItem.alpn?.split(",")?.map { it.trim() }?.filter { it.isNotEmpty() }.takeIf { !it.isNullOrEmpty() },
            echConfigList = profileItem.echConfigList.nullIfBlank(),
            verifyPeerCertByName = profileItem.verifyPeerCertByName.nullIfBlank(),
            pinnedPeerCertSha256 = profileItem.pinnedCA256.nullIfBlank(),
            publicKey = profileItem.publicKey.nullIfBlank(),
            shortId = profileItem.shortId.nullIfBlank(),
            spiderX = profileItem.spiderX.nullIfBlank(),
            mldsa65Verify = profileItem.mldsa65Verify.nullIfBlank(),
        )
        if (streamSettings.security == AppConfig.TLS) {
            streamSettings.tlsSettings = tlsSetting
            streamSettings.realitySettings = null
        } else if (streamSettings.security == AppConfig.REALITY) {
            streamSettings.tlsSettings = null
            streamSettings.realitySettings = tlsSetting
        }

        if (profileItem.finalMask.isNullOrEmpty()) {
            updateOutboundFragment(streamSettings)
        }
    }

    /**
     * Updates the outbound with fragment settings for traffic optimization.
     *
     * Configures packet fragmentation for TLS and REALITY protocols if enabled.
     *
     * @param streamSettings The streamSettings object to be modified
     * @return true if fragment configuration was successful, false otherwise
     */
    private fun updateOutboundFragment(streamSettings: OutboundBean.StreamSettingsBean): Boolean {
        try {
            if (MmkvManager.decodeSettingsBool(AppConfig.PREF_FRAGMENT_ENABLED, false) == false) {
                return true
            }
            if (streamSettings.security != AppConfig.TLS
                && streamSettings.security != AppConfig.REALITY
            ) {
                return true
            }
            if (streamSettings.sockopt?.dialerProxy.isNotNullEmpty()) {
                return true
            }

            var packets =
                MmkvManager.decodeSettingsString(AppConfig.PREF_FRAGMENT_PACKETS) ?: "tlshello"
            if (streamSettings.security == AppConfig.REALITY
                && packets == "tlshello"
            ) {
                packets = "1-3"
            }

            val fragmentMask = OutboundBean.StreamSettingsBean.FinalMaskBean.MaskBean(
                type = "fragment",
                settings = OutboundBean.StreamSettingsBean.FinalMaskBean.MaskBean.MaskSettingsBean(
                    packets = packets,
                    length = MmkvManager.decodeSettingsString(AppConfig.PREF_FRAGMENT_LENGTH)
                        ?: "50-100",
                    delay = MmkvManager.decodeSettingsString(AppConfig.PREF_FRAGMENT_INTERVAL)
                        ?: "10-20",
                    maxSplit = MmkvManager.decodeSettingsString(AppConfig.PREF_FRAGMENT_MAXSPLIT)
                        ?: "10"
                )
            )
            val noiseMask = OutboundBean.StreamSettingsBean.FinalMaskBean.MaskBean(
                type = "noise",
                settings = OutboundBean.StreamSettingsBean.FinalMaskBean.MaskBean.MaskSettingsBean(
                    noise = listOf(
                        OutboundBean.StreamSettingsBean.FinalMaskBean.MaskBean.MaskSettingsBean.NoiseMaskBean(
                            rand = "10-20",
                            delay = "10-16",
                        )
                    )
                )
            )

            val finalMaskObj = streamSettings.finalmask?.let { existingFinalMask ->
                JsonUtil.parseString(JsonUtil.toJson(existingFinalMask))
            } ?: JsonObject()

            fun appendMask(scope: String, mask: OutboundBean.StreamSettingsBean.FinalMaskBean.MaskBean) {
                val current = finalMaskObj.get(scope)
                if (current != null && current.isJsonArray && current.asJsonArray.size() > 0) {
                    return
                }

                val newArray = JsonArray()
                newArray.add(JsonUtil.parseString(JsonUtil.toJson(mask)))

                if (current != null && current.isJsonArray) {
                    current.asJsonArray.forEach { newArray.add(it) }
                }
                finalMaskObj.add(scope, newArray)
            }

            appendMask("tcp", fragmentMask)
            appendMask("udp", noiseMask)
            streamSettings.finalmask = finalMaskObj
        } catch (e: Exception) {
            LogUtil.e(AppConfig.TAG, "Failed to update outbound fragment", e)
            return false
        }
        return true
    }

    /**
     * Discovers the operator DNS servers for an SSH SlowDNS profile
     * whose DNSTT resolver is blank (v7-fix8: empty means operator
     * DNS, like 1FTunnel). Only runs for SSH SlowDNS profiles with
     * a blank resolver — every other profile skips discovery
     * entirely. operatorDnsServers() never throws and returns an
     * empty list when nothing usable is found, so a failed
     * discovery just leaves the resolver null and the core falls
     * back to its built-in default (1.1.1.1:53).
     */
    private fun operatorDnsForSshDnstt(profileItem: ProfileItem): List<Pair<String, Int>> {
        if (!profileItem.isSshSlowDns() || !profileItem.dnsttResolver.isNullOrBlank()) return emptyList()
        return HttpUtil.operatorDnsServers(AngApplication.application)
    }

    private fun getServerAddress(profileItem: ProfileItem): String {
        if (Utils.isPureIpAddress(profileItem.server.orEmpty())) {
            return profileItem.server.orEmpty()
        }

        val domain = HttpUtil.toIdnDomain(profileItem.server.orEmpty())
        if (MmkvManager.decodeSettingsString(AppConfig.PREF_OUTBOUND_DOMAIN_RESOLVE_METHOD, AppConfig.DEFAULT_OUTBOUND_DOMAIN_RESOLVE_METHOD) != "2") {
            return domain
        }
        //Resolve and replace domain
        val resolvedIps = HttpUtil.resolveHostToIP(domain, MmkvManager.decodeSettingsBool(AppConfig.PREF_PREFER_IPV6))
        if (resolvedIps.isNullOrEmpty()) {
            return domain
        }
        return resolvedIps.first()
    }

    fun updateOutboundFinalMask(streamSettings: OutboundBean.StreamSettingsBean, profileItem: ProfileItem) {
        val finalMask = profileItem.finalMask
        finalMask?.let {
            val parsedFinalMask = JsonUtil.parseString(profileItem.finalMask)
            if (parsedFinalMask != null) {
                streamSettings.finalmask = parsedFinalMask
            } else {
                LogUtil.w("V2rayConfigManager", "Invalid finalMask JSON, keeping previously generated finalmask")
            }
        }
    }
}
