package com.v2ray.ang.enums

import com.google.gson.annotations.SerializedName
import com.v2ray.ang.AppConfig

enum class EConfigType(val value: Int, val protocolScheme: String) {
    VMESS(1, AppConfig.VMESS),
    CUSTOM(2, AppConfig.CUSTOM),
    SHADOWSOCKS(3, AppConfig.SHADOWSOCKS),
    SOCKS(4, AppConfig.SOCKS),
    VLESS(5, AppConfig.VLESS),
    TROJAN(6, AppConfig.TROJAN),
    WIREGUARD(7, AppConfig.WIREGUARD),

    //    TUIC(8, AppConfig.TUIC),
    SSH(8, AppConfig.SSH),
    HYSTERIA2(9, AppConfig.HYSTERIA2),
    HYSTERIA(900, AppConfig.HYSTERIA),
    HTTP(10, AppConfig.HTTP),

    // Removed entry types (2026-12-15): TaptapDNS and the
    // standalone Udp entry no longer exist in the app (no menu,
    // editor, import or outbound). The enum values stay only so
    // profiles stored by older builds still decode instead of
    // crashing the list: a stored Udp Hysteria/ZiVPN entry
    // migrates to HYSTERIA2 on decode (ProfileItem
    // .migrateLegacyUdpHysteria), the rest stay listed for
    // deletion. Profiles are stored as Gson JSON with the enum
    // NAME, hence the MASTERDNS alternate.
    @SerializedName(value = "TAPTAPDNS", alternate = ["MASTERDNS"])
    TAPTAPDNS(11, "taptapdns://"),
    UDP(12, "udp://"),
    POLICYGROUP(101, AppConfig.CUSTOM),
    PROXYCHAIN(102, AppConfig.CUSTOM);

    companion object {
        fun fromInt(value: Int) = entries.firstOrNull { it.value == value }
    }
}