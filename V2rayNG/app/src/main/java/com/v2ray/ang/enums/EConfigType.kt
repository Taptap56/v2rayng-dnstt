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

    // TaptapDNS replaces the MasterDnsVPN entry in place: same
    // value 11 and same stored ProfileItem fields (mdns*), so
    // existing entries migrate untouched. Profiles are stored
    // as Gson JSON with the enum NAME, hence the alternate:
    // "MASTERDNS" (written by older builds) still reads as this
    // entry, while new saves write "TAPTAPDNS".
    @SerializedName(value = "TAPTAPDNS", alternate = ["MASTERDNS"])
    TAPTAPDNS(11, AppConfig.TAPTAPDNS_SCHEME),
    UDP(12, AppConfig.UDP),
    POLICYGROUP(101, AppConfig.CUSTOM),
    PROXYCHAIN(102, AppConfig.CUSTOM);

    companion object {
        fun fromInt(value: Int) = entries.firstOrNull { it.value == value }
    }
}