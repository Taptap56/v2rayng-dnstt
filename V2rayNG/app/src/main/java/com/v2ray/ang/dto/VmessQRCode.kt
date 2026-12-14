package com.v2ray.ang.dto

data class VmessQRCode(
    var v: String = "",
    var ps: String = "",
    var add: String = "",
    var port: String = "",
    var id: String = "",
    var aid: String = "0",
    var scy: String = "",
    var net: String = "",
    var type: String = "",
    var host: String = "",
    var path: String = "",
    var tls: String = "",
    var sni: String = "",
    var alpn: String = "",
    var fp: String = "",
    var insecure: String = "",
    var vcn: String = "",
    var pcs: String = "",

    // DNSTT (SlowDNS) settings, only present when the server is
    // dialed through the tunnel. Nullable so plain Gson omits them
    // from the JSON of a plain server (byte-identical export).
    // Written with the Tapp names (slowdns_*); the fork's legacy
    // dnstt_* keys are kept for reading v2/v5 links.
    var slowdns_enabled: String? = null,
    var slowdns_type: String? = null,
    var slowdns_resolver: String? = null,
    var slowdns_ns: String? = null,
    var slowdns_pubkey: String? = null,
    var slowdns_kcp_window: String? = null,
    var slowdns_tuning: String? = null,
    var slowdns_block_quic: String? = null,
    var dnstt_block_quic: String? = null,
    // 1FTunnel JSON names ("slowdns" = NS, "slowdnskey" =
    // pubkey). Read-only fallback, never written — export keeps
    // the Tapp slowdns_* names (see VmessFmt.toUri), mirroring
    // TaptapApp-Go v1.0.30.
    var slowdns: String? = null,
    var slowdnskey: String? = null,
    var dnstt_ns: String? = null,
    var dnstt_pubkey: String? = null,
    var dnstt_resolver: String? = null,
    var dnstt_record_type: String? = null,
    var dnstt_kcp_window: String? = null,
    var dnstt_tuning: String? = null,

    // Pemicu (Tapp names, v1.0.97+). Nullable so a plain server
    // exports byte-identical to before.
    var pemicu: String? = null,
    var pemicu_domain: String? = null,
    var pemicu_port: String? = null,
    var pemicu_interval: String? = null
)