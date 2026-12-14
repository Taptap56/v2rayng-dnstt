package com.v2ray.ang.ui.server

import com.v2ray.ang.AppConfig
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test

/** Udp entry editor state: engine + per-engine fields. */
class ServerUiStateUdpTest {

    @Test
    fun newUdpEntryDefaultsToMkcpWithChipDefaults() {
        val state = ServerUiState.from(ProfileItem.create(EConfigType.UDP))
        assertEquals(AppConfig.UDP_ENGINE_MKCP, state.udpEngine)
        assertEquals(AppConfig.UDP_MKCP_DEFAULT_MTU.toString(), state.kcpMtu)
        assertEquals(AppConfig.UDP_MKCP_DEFAULT_TTI.toString(), state.kcpTti)
    }

    @Test
    fun mkcpSaveDerivesKcpNetworkNoTls() {
        val state = ServerUiState.from(ProfileItem.create(EConfigType.UDP)).apply {
            remarks = "udp"
            address = "example.com"
            port = "36712"
            password = "11111111-2222-3333-4444-555555555555"
            seed = "abc123"
        }
        val saved = state.toProfileItem(ProfileItem.create(EConfigType.UDP))
        assertEquals(AppConfig.UDP_ENGINE_MKCP, saved.udpEngine)
        assertEquals("kcp", saved.network)
        assertEquals("", saved.security)
        assertEquals("abc123", saved.seed)
        assertEquals(1250, saved.kcpMtu)
        assertEquals(20, saved.kcpTti)
    }

    @Test
    fun zivpnSaveDerivesHysteriaTlsAndKeepsMkcpFields() {
        val state = ServerUiState.from(ProfileItem.create(EConfigType.UDP)).apply {
            remarks = "udp"
            address = "example.com"
            port = "6000"
            password = "secret"
            udpEngine = AppConfig.UDP_ENGINE_ZIVPN
            seed = "abc123"
            obfsPassword = "obfspw"
            portHopping = AppConfig.UDP_ZIVPN_DEFAULT_MPORT
            sni = "example.com"
            allowInsecure = true
        }
        val saved = state.toProfileItem(ProfileItem.create(EConfigType.UDP))
        assertEquals(AppConfig.UDP_ENGINE_ZIVPN, saved.udpEngine)
        assertEquals("hysteria", saved.network)
        assertEquals(AppConfig.TLS, saved.security)
        assertEquals("obfspw", saved.obfsPassword)
        assertEquals("6000-19999", saved.portHopping)
        // Hidden mKCP fields survive an engine switch.
        assertEquals("abc123", saved.seed)

        val reopened = ServerUiState.from(saved)
        assertEquals(AppConfig.UDP_ENGINE_ZIVPN, reopened.udpEngine)
        assertEquals("6000-19999", reopened.portHopping)
        assertEquals("abc123", reopened.seed)
    }

    @Test
    fun otherTypesDoNotMaterializeUdpEngine() {
        val state = ServerUiState.from(ProfileItem.create(EConfigType.VLESS))
        val saved = state.toProfileItem(ProfileItem.create(EConfigType.VLESS))
        assertNull(saved.udpEngine)
    }

    @Test
    fun engineLabelValueRoundTrip() {
        for ((label, value) in listOf(
            "mKCP" to AppConfig.UDP_ENGINE_MKCP,
            "ZiVPN" to AppConfig.UDP_ENGINE_ZIVPN,
            "Hysteria" to AppConfig.UDP_ENGINE_HYSTERIA,
        )) {
            assertEquals(value, udpEngineValue(label))
            assertEquals(label, udpEngineLabel(value))
        }
    }
}
