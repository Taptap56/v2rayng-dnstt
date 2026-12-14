package com.v2ray.ang.core

import com.v2ray.ang.AppConfig
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.util.JsonUtil
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * Udp entry outbound by engine. Only the pure builder is
 * tested: convert() reads MMKV and cannot run on plain JVM
 * tests, so toOutboundUdp is internal. Server is an IP so
 * getServerAddress does not read MMKV either.
 */
class UdpTest {

    private fun udpProfile(engine: String) = ProfileItem(
        configType = EConfigType.UDP,
        remarks = "udp",
        server = "203.0.113.10",
        serverPort = "36712",
        password = "11111111-2222-3333-4444-555555555555",
        udpEngine = engine,
        seed = "abc123",
        obfsPassword = "obfspw",
        portHopping = "6000-19999",
        sni = "example.com",
        insecure = true,
    )

    @Test
    fun mkcpIsVlessOverKcpNoTls() {
        val outbound = CoreOutboundBuilder.toOutboundUdp(
            udpProfile(AppConfig.UDP_ENGINE_MKCP)
        )!!
        assertEquals("vless", outbound.protocol)
        assertEquals("11111111-2222-3333-4444-555555555555", outbound.settings?.id)
        assertEquals("none", outbound.settings?.encryption)
        assertEquals("kcp", outbound.streamSettings?.network)
        assertNull(outbound.streamSettings?.security)
        // Chip-Udp defaults when mtu/tti are not stored.
        assertEquals(AppConfig.UDP_MKCP_DEFAULT_MTU, outbound.streamSettings?.kcpSettings?.mtu)
        assertEquals(AppConfig.UDP_MKCP_DEFAULT_TTI, outbound.streamSettings?.kcpSettings?.tti)
        val json = JsonUtil.toJson(outbound)
        assertTrue(json.contains("mkcp-legacy"), json)
        assertTrue(json.contains("abc123"), json)
    }

    @Test
    fun hysteriaAndZivpnAreHysteriaOutbound() {
        for (engine in listOf(AppConfig.UDP_ENGINE_HYSTERIA, AppConfig.UDP_ENGINE_ZIVPN)) {
            val outbound = CoreOutboundBuilder.toOutboundUdp(udpProfile(engine))!!
            assertEquals("hysteria", outbound.protocol, engine)
            assertEquals(2, outbound.settings?.version, engine)
            assertEquals("hysteria", outbound.streamSettings?.network, engine)
            assertEquals(AppConfig.TLS, outbound.streamSettings?.security, engine)
            assertEquals(
                "11111111-2222-3333-4444-555555555555",
                outbound.streamSettings?.hysteriaSettings?.auth,
                engine
            )
            assertEquals("example.com", outbound.streamSettings?.tlsSettings?.serverName, engine)
            assertEquals(true, outbound.streamSettings?.tlsSettings?.allowInsecure, engine)
            val json = JsonUtil.toJson(outbound)
            assertTrue(json.contains("salamander"), json)
            assertTrue(json.contains("udphop"), json)
            assertTrue(json.contains("6000-19999"), json)
        }
    }

    @Test
    fun udpDnsttRelayIsVlessThroughDnstt() {
        val profile = udpProfile(AppConfig.UDP_ENGINE_HYSTERIA).copy(
            dnsttEnabled = true,
            dnsttNS = "mdns2.example.com",
            dnsttPubkey = "ab".repeat(32),
            udpDnsttRelayUuid = "11111111-2222-3333-4444-555555555555",
        )
        assertTrue(profile.isUdpDnstt())
        val relay = CoreOutboundBuilder.createUdpDnsttRelayOutbound(profile)
        assertEquals(AppConfig.TAG_UDP_DNSTT_RELAY, relay.tag)
        assertEquals("vless", relay.protocol)
        // Relay address blank = the entry's own server.
        assertEquals("203.0.113.10", relay.settings?.address)
        assertEquals(
            AppConfig.UDP_DNSTT_RELAY_DEFAULT_PORT, relay.settings?.port
        )
        assertEquals(
            "11111111-2222-3333-4444-555555555555", relay.settings?.id
        )
        assertEquals("none", relay.settings?.encryption)
        assertEquals("tcp", relay.streamSettings?.network)
        assertEquals(
            AppConfig.TAG_DNSTT, relay.streamSettings?.sockopt?.dialerProxy
        )
        // The Hysteria outbound itself is unchanged (the
        // dialerProxy chain is attached by CoreConfigManager).
        val hy = CoreOutboundBuilder.toOutboundUdp(profile)!!
        assertEquals("hysteria", hy.protocol)
        assertNull(hy.streamSettings?.sockopt?.dialerProxy)
    }

    @Test
    fun storedProfileIsNotMutated() {
        val profile = udpProfile(AppConfig.UDP_ENGINE_MKCP)
        CoreOutboundBuilder.toOutboundUdp(profile)
        assertNull(profile.network)
        assertNull(profile.security)
        assertNull(profile.kcpMtu)
    }
}
