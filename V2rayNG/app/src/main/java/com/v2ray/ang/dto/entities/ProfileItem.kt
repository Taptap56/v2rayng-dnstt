package com.v2ray.ang.dto.entities

import com.v2ray.ang.AppConfig
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.util.Utils

data class ProfileItem(
    val configVersion: Int = 4,
    val configType: EConfigType,
    var subscriptionId: String = "",
    var addedTime: Long = System.currentTimeMillis(),

    var remarks: String = "",
    var description: String? = null,
    var server: String? = null,
    var serverPort: String? = null,

    var password: String? = null,
    var method: String? = null,
    var flow: String? = null,
    var username: String? = null,

    var network: String? = null,
    var headerType: String? = null,
    var host: String? = null,
    var path: String? = null,
    var seed: String? = null,
    var kcpMtu: Int? = null,
    var kcpTti: Int? = null,

    var quicSecurity: String? = null,
    var quicKey: String? = null,
    var mode: String? = null,
    var serviceName: String? = null,
    var authority: String? = null,
    var xhttpMode: String? = null,
    var xhttpExtra: String? = null,
    var finalMask: String? = null,

    var security: String? = null,
    var sni: String? = null,
    var alpn: String? = null,
    var fingerPrint: String? = null,
    var insecure: Boolean? = null,
    var echConfigList: String? = null,
    var verifyPeerCertByName: String? = null,
    var pinnedCA256: String? = null,

    var publicKey: String? = null,
    var shortId: String? = null,
    var spiderX: String? = null,
    var mldsa65Verify: String? = null,

    var secretKey: String? = null,
    var preSharedKey: String? = null,
    var localAddress: String? = null,
    var reserved: String? = null,
    var mtu: Int? = null,
    var remoteDNS: String? = null,

    var obfsPassword: String? = null,
    var portHopping: String? = null,
    var portHoppingInterval: String? = null,
    @Deprecated("Use pinnedCA256")
    var pinSHA256: String? = null,
    var bandwidthDown: String? = null,
    var bandwidthUp: String? = null,

    var policyGroupType: String? = null,
    var policyGroupSubscriptionId: String? = null,
    var policyGroupFilter: String? = null,
    var policyGroupTestOutbounds: Boolean? = null,
    var policyGroupFallbackTag: String? = null,
    var proxyChainProfiles: String? = null,

    var browserDialerMode: String? = null,

    // DNSTT (SlowDNS): when enabled, this server's outbound dials
    // through the native "dnstt" outbound in the core (one shared
    // DNSTT session, in-process) instead of directly. dnsttNS is the
    // tunnel domain (the user's NS), dnsttPubkey the DNSTT server
    // public key (64 hex chars), dnsttResolver the DNS resolver
    // (host:port, default 1.1.1.1:53), dnsttRecordType the DNS record
    // type ("txt" default, "null" for servers that only answer NULL).
    // dnsttKcpWindow is the per-entry KCP window (fix11, editable
    // in the SlowDNS section; null/empty = default 4096, clamped
    // 16..8192 when building the outbound — see
    // CoreOutboundBuilder.dnsttKcpWindowFor). It travels in copy
    // links as slowdns_kcp_window (fix36-ts-th copy-link edit).
    // New fields only: absent in older configs, which Gson reads as
    // null (disabled / TXT default).
    var dnsttEnabled: Boolean? = null,
    var dnsttNS: String? = null,
    var dnsttPubkey: String? = null,
    var dnsttResolver: String? = null,
    var dnsttRecordType: String? = null,
    var dnsttKcpWindow: Int? = null,
    // dnsttTuning (fix19): optional "key=value;key=value" DNSTT core
    // tuning (edns, nodelay, interval, resend, maxpolls, queue,
    // sessions, acknodelay); appended to the record type when building the
    // outbound (CoreOutboundBuilder.dnsttRecordTypeFor). Travels in
    // copy links as slowdns_tuning (fix36-ts-th copy-link edit).
    var dnsttTuning: String? = null,
    // dnsttBlockQuic (fix37): block UDP/443 (QUIC) for this
    // SlowDNS entry, toggle inside the SlowDNS section like
    // TaptapDNS's mdnsBlockQuic. Null in older entries and
    // means ON (opt-out): QUIC would ride the UDP relay
    // inside the one TCP stream the DNSTT tunnel carries, so
    // a single lost or late DNS answer stalls the whole QUIC
    // flow (YouTube spinning mid-playback); blocking it makes
    // apps fall back to TCP. Only an explicit false disables
    // it. Travels in copy links as slowdns_block_quic=0
    // (written only when off, so existing links are
    // unchanged).
    var dnsttBlockQuic: Boolean? = null,

    // Onering (dharak36/xray-onering, port TB v1.0.44 / TC v1.0.60):
    // when enabled, the TLS ServerName sent to the core is
    // "onering:<sni>:<bug>" — the bug domain goes in the custom
    // ClientHello extension 0xff00 (first), the real domain in the
    // standard SNI. The plain `sni` field keeps the real domain, so
    // a link with Onering off imports/exports exactly as before.
    // New fields only: absent in older configs, which Gson reads as
    // null (disabled).
    var oneringEnabled: Boolean? = null,
    var oneringBug: String? = null,

    // Pemicu (built-in primer, port TB v1.0.84 per-entry primer):
    // when enabled with a prime domain, v2rayNG itself dials the
    // prime domain (in-app TLS handshake, VpnService.protect() so
    // the dial bypasses the tunnel) on the interval, to keep the
    // operator window open. The prime domain is independent of the
    // entry's address — an empty domain means the entry is not
    // primed (no fallback to the address). pemicuInterval is in
    // seconds (default 15, clamped 5..300 when building targets).
    // pemicuPort is the prime port (default 443; empty, invalid,
    // or out of 1..65535 falls back to 443 when building targets).
    // It is independent of the entry's port, like the domain is
    // independent of the entry's address.
    // New fields only: absent in older configs, which Gson reads as
    // null (disabled).
    var pemicuEnabled: Boolean? = null,
    var pemicuDomain: String? = null,
    var pemicuInterval: Int? = null,
    var pemicuPort: Int? = null,

    // SSH private key (PEM, key auth). Only used by EConfigType.SSH;
    // null for every other type. Like password, never logged.
    var sshPrivateKey: String? = null,

    // SSH transport layers (HTTP Custom style): the four methods are
    // independent, combinable on/off layers, not a single choice.
    // sshUsePayload sends the custom payload template ([host]/[port])
    // fire-and-forget; sshUseEnhanced sends it and then reads the
    // server's HTTP response headers; sshUseTls adds the TLS
    // handshake (sshSni, sshSniVersion "default" = auto, sshInsecure
    // skip-verify); sshUseSlowdns dials through DNSTT. sshRemoteProxy
    // is the remote HTTP CONNECT proxy ("[user:pass@]host:port"), the
    // first hop when set. No layer on = direct TCP dial (the behaviour
    // of older profiles). sshMethod is the legacy single method
    // ("" / "payload" / "ws" / "ws-tls" / "tls" / "slowdns"), kept
    // only so older profiles and links can migrate to the layers;
    // new saves write null. Only used by EConfigType.SSH. New fields
    // only: absent in older configs, which Gson reads as null.
    var sshMethod: String? = null,
    var sshUsePayload: Boolean? = null,
    var sshUseEnhanced: Boolean? = null,
    var sshUseTls: Boolean? = null,
    var sshUseSlowdns: Boolean? = null,
    var sshRemoteProxy: String? = null,
    var sshPayload: String? = null,
    var sshSni: String? = null,
    var sshSniVersion: String? = null,
    var sshInsecure: Boolean? = null,

    // TaptapDNS: only used by EConfigType.TAPTAPDNS. The field
    // names keep their mdns* spelling from the MasterDnsVPN
    // entry this replaces: they are the stored Gson keys, so
    // renaming them would orphan every saved entry. mdnsDomain
    // is the tunnel domain (also mirrored into server, with
    // serverPort "53", so the server list/description stay
    // meaningful), mdnsKey the encryption key (never logged;
    // not needed for method NONE), mdnsMethod the encryption
    // method id (0=NONE, 1=XOR, 2=ChaCha20 default,
    // 3/4/5=AES-128/192/256-GCM), mdnsResolvers the DNS
    // resolvers as comma-separated text (empty = 1.1.1.1,1.0.0.1,8.8.8.8). New
    // fields only: absent in older configs, which Gson reads as
    // null.
    var mdnsDomain: String? = null,
    var mdnsKey: String? = null,
    var mdnsMethod: Int? = null,
    var mdnsResolvers: String? = null,
    // mdnsRelay: optional UDP relay address on the server
    // ("ip" or "ip:port"). Empty = core derives it.
    var mdnsRelay: String? = null,
    // mdnsRecordType: tunnel query record type:
    // 65=HTTPS/1FT2 (default), 64=SVCB/1F, 16=TXT. Null in
    // older entries, which Gson reads as null and the
    // outbound builder maps to the 65 default.
    var mdnsRecordType: Int? = null,
    // mdnsTuning: optional per-entry client tuning,
    // "key=value;key=value" (workers/fecdata/fecparity/window/
    // interval/resend/downmtu/upmtu/hold/pending/polls/balanced/
    // blockquic). Values are clamped and unknown keys are ignored.
    // Null/blank = core defaults. A tuning
    // string saved by the MasterDnsVPN entry is NOT carried
    // over as-is: its legacy keys are stripped on migration
    // (migrateLegacyTaptapDnsTuning), because the new core
    // honors a carried-over workers= at its old small value.
    var mdnsTuning: String? = null,
    // mdnsBlockQuic: block UDP/443 (QUIC) for this entry.
    // Null in older entries and means ON (opt-out):
    // QUIC over the UDP relay suffers head-of-line blocking,
    // so apps like YouTube fall back to TCP, which the tunnel
    // pulls far better. Only an explicit false disables it.
    var mdnsBlockQuic: Boolean? = null,

    // Udp entry engine: only used by EConfigType.UDP
    // ("mkcp" / "zivpn" / "hysteria", AppConfig.UDP_ENGINE_*).
    // Everything else reuses the existing fields: password is
    // the VLESS UUID (mkcp) or the auth password
    // (zivpn/hysteria), seed/kcpMtu/kcpTti/headerType are the
    // mKCP settings, obfsPassword/portHopping(+Interval)/
    // bandwidthUp/Down/sni/insecure the Hysteria2 settings.
    // New field only: absent in older configs, which Gson
    // reads as null (no other type reads it).
    var udpEngine: String? = null,
    // udpParams: extra per-engine settings for the Udp entry
    // as "key=value;key=value" (TUIC/Juicity congestion+alpn,
    // AmneziaWG jc/jmin/jmax/s1/s2/h1-h4, OpenVPN
    // proto/cipher/auth/user/pass). Null in older configs.
    var udpParams: String? = null,
    // Udp Hysteria/ZiVPN under DNSTT (fix37 udp-hysteria-dnstt):
    // the DNSTT section under the Hysteria fields reuses the
    // dnstt* fields above; these carry the inner VLESS relay
    // that wraps the Hysteria UDP packets (XUDP over TCP) so
    // they can ride the TCP-only DNSTT tunnel:
    // app -> Hysteria2 -> VLESS relay (dialerProxy dnstt) ->
    // DNSTT -> VLESS server -> UDP to the Hysteria server.
    // Relay address blank = the entry's own server address,
    // relay port null = 5656 (the SlowDNS inner port).
    // New fields only: absent in older configs (null).
    var udpDnsttRelayUuid: String? = null,
    var udpDnsttRelayAddress: String? = null,
    var udpDnsttRelayPort: Int? = null,
) {

    /** True when this is a TaptapDNS entry with the domain it
     * needs, an offered encryption method, and a key unless
     * the method is NONE (0), which needs none. A null method
     * is the legacy unset value and means the ChaCha20
     * default, so it still needs a key. */
    fun isTaptapDnsValid(): Boolean =
        configType == EConfigType.TAPTAPDNS &&
            !mdnsDomain.isNullOrBlank() &&
            (mdnsMethod == AppConfig.TAPTAPDNS_METHOD_NONE ||
                !mdnsKey.isNullOrBlank()) &&
            (mdnsMethod == null || mdnsMethod in 0..5) &&
            (mdnsRecordType == null ||
                mdnsRecordType == 16 || mdnsRecordType == 64 || mdnsRecordType == 65)

    /** True when QUIC (UDP/443) should be blocked for this
     * TaptapDNS entry: on unless explicitly turned off, so
     * entries saved before the toggle existed are covered. */
    fun isTaptapDnsBlockQuic(): Boolean = mdnsBlockQuic != false

    /** Migration for a profile stored by a MasterDnsVPN-era
     * build: strip legacy tuning keys (see
     * AppConfig.TAPTAPDNS_LEGACY_TUNING_KEYS) so an old
     * workers=6 cannot slow the TaptapDNS core, whose workers
     * default is 32. Applied on decode; the cleaned value is
     * what the outbound, editor and share link see, and it
     * persists on the next save (which also rewrites the enum
     * name to TAPTAPDNS, so this runs only until then). */
    fun migrateLegacyTaptapDnsTuning() {
        if (configType == EConfigType.TAPTAPDNS) {
            mdnsTuning = AppConfig.taptapDnsSanitizeLegacyTuning(mdnsTuning)
        }
    }

    /** Effective Udp engine (mKCP when unset/unknown). */
    fun udpEngineOrDefault(): String = AppConfig.udpEngineOrDefault(udpEngine)

    /** True when QUIC (UDP/443) should be blocked for this
     * SlowDNS entry: on unless explicitly turned off, so
     * entries saved before the toggle existed are covered. */
    fun isDnsttBlockQuic(): Boolean = dnsttBlockQuic != false

    /** True when DNSTT is enabled and has the NS domain and server public key it needs. */
    fun isDnsttEnabled(): Boolean =
        dnsttEnabled == true && !dnsttNS.isNullOrBlank() && !dnsttPubkey.isNullOrBlank()

    /** True when this Udp entry's Hysteria/ZiVPN engine rides
     * under DNSTT: SlowDNS section on with NS/pubkey, plus the
     * inner VLESS relay UUID that wraps the UDP packets. */
    fun isUdpDnstt(): Boolean =
        configType == EConfigType.UDP &&
            (udpEngineOrDefault() == AppConfig.UDP_ENGINE_HYSTERIA ||
                udpEngineOrDefault() == AppConfig.UDP_ENGINE_ZIVPN) &&
            isDnsttEnabled() && !udpDnsttRelayUuid.isNullOrBlank()

    /**
     * True when this is an SSH server dialed through a DNSTT (SlowDNS)
     * tunnel: SSH keeps dnsttEnabled off (no dialerProxy — the tunnel
     * lives inside the core), so the SSH condition is type + NS +
     * pubkey, not the DNSTT toggle. The layers gate it: when any
     * layer flag is set, the slowdns flag alone decides (so turning
     * SlowDNS off in the editor stays off even with DNSTT fields
     * present); when no layer flag is set at all, the legacy rule
     * applies (blank/legacy-slowdns method + DNSTT fields set
     * implies SlowDNS), and any other legacy method wins over stale
     * DNSTT fields.
     */
    fun isSshSlowDns(): Boolean {
        if (configType != EConfigType.SSH) return false
        if (dnsttNS.isNullOrBlank() || dnsttPubkey.isNullOrBlank()) return false
        if (sshUsePayload != null || sshUseEnhanced != null || sshUseTls != null || sshUseSlowdns != null) {
            return sshUseSlowdns == true
        }
        return sshMethod.isNullOrBlank() || sshMethod == AppConfig.SSH_METHOD_SLOWDNS
    }

    /**
     * Effective layer flags: the layer flag wins; otherwise the
     * legacy single sshMethod maps to its layer. "ws"/"ws-tls" map
     * to no layer (direct): the WS dial is gone. These are used by
     * the editor (ServerUiState) and by the core builder
     * (CoreOutboundBuilder), so a profile stored by the previous
     * release keeps its method even if it was never re-opened in
     * the editor.
     */
    fun sshEffectiveUsePayload(): Boolean =
        sshUsePayload == true || sshMethod == AppConfig.SSH_METHOD_PAYLOAD

    fun sshEffectiveUseEnhanced(): Boolean =
        sshUseEnhanced == true || sshMethod == AppConfig.SSH_METHOD_ENHANCED

    fun sshEffectiveUseTls(): Boolean =
        sshUseTls == true || sshMethod == AppConfig.SSH_METHOD_TLS

    fun sshEffectiveUseSlowdns(): Boolean =
        sshUseSlowdns == true || sshMethod == AppConfig.SSH_METHOD_SLOWDNS || isSshSlowDns()

    companion object {
        fun create(configType: EConfigType): ProfileItem =
            ProfileItem(configType = configType)
    }

    fun getServerAddressAndPort(): String {
        if (server.isNullOrEmpty() && configType == EConfigType.CUSTOM) {
            return "${AppConfig.LOOPBACK}:${AppConfig.PORT_SOCKS}"
        }
        return "${Utils.getIpv6Address(server)}:$serverPort"
    }

    /**
     * Dedicated identity for "remove duplicate configurations".
     *
     * Ignores metadata that does not affect connection:
     * - configVersion
     * - subscriptionId
     * - addedTime
     * - remarks
     * - description
     *
     * All other fields, including configType, are included in the comparison.
     *
     * Returns a copy; the caller must not modify it further.
     */
    fun duplicateIdentity(): ProfileItem =
        copy(
            configVersion = 0,
            subscriptionId = "",
            addedTime = 0L,
            remarks = "",
            description = null
        )
}
