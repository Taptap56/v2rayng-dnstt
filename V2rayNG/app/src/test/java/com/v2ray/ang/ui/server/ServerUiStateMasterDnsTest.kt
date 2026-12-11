package com.v2ray.ang.ui.server

import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test

class ServerUiStateMasterDnsTest {

    private fun masterDnsProfile() = ProfileItem(
        configType = EConfigType.MASTERDNS,
        remarks = "My MasterDns",
        server = "mdns.example.com",
        serverPort = "53",
        mdnsDomain = "mdns.example.com",
        mdnsKey = "0123456789abcdef0123456789abcdef",
        mdnsMethod = 3,
        mdnsResolvers = "1.1.1.1,1.0.0.1",
    )

    @Test
    fun masterDnsFieldsRoundTripThroughUiState() {
        val state = ServerUiState.fromProfileItem(masterDnsProfile())

        assertEquals("mdns.example.com", state.mdnsDomain)
        assertEquals("0123456789abcdef0123456789abcdef", state.mdnsKey)
        assertEquals(3, state.mdnsMethod)
        assertEquals("1.1.1.1,1.0.0.1", state.mdnsResolvers)
        assertEquals("53", state.port)

        val restored = state.toProfileItem(ProfileItem.create(EConfigType.MASTERDNS))
        assertEquals(EConfigType.MASTERDNS, restored.configType)
        assertEquals("mdns.example.com", restored.mdnsDomain)
        // The domain is mirrored into server with port 53.
        assertEquals("mdns.example.com", restored.server)
        assertEquals("53", restored.serverPort)
        assertEquals("0123456789abcdef0123456789abcdef", restored.mdnsKey)
        assertEquals(3, restored.mdnsMethod)
        assertEquals("1.1.1.1,1.0.0.1", restored.mdnsResolvers)
        assertNull(restored.password)
    }

    @Test
    fun masterDnsDefaultsForNewProfile() {
        val state = ServerUiState.fromProfileItem(ProfileItem.create(EConfigType.MASTERDNS))

        assertEquals("", state.mdnsDomain)
        assertEquals("", state.mdnsKey)
        // ChaCha20 and the default resolver are pre-filled.
        assertEquals(2, state.mdnsMethod)
        assertEquals("1.1.1.1,1.0.0.1,8.8.8.8", state.mdnsResolvers)
        assertEquals("", state.mdnsRelay)
        assertEquals("53", state.port)
    }

    @Test
    fun masterDnsDomainFallsBackToMirroredServer() {
        val profile = masterDnsProfile().apply { mdnsDomain = null }
        val state = ServerUiState.fromProfileItem(profile)
        assertEquals("mdns.example.com", state.mdnsDomain)
    }

    @Test
    fun masterDnsFieldsDoNotMaterializeForOtherTypes() {
        val state = ServerUiState.fromProfileItem(ProfileItem.create(EConfigType.VMESS))
        val restored = state.toProfileItem(ProfileItem.create(EConfigType.VMESS))

        assertNull(restored.mdnsDomain)
        assertNull(restored.mdnsKey)
        assertNull(restored.mdnsMethod)
        assertNull(restored.mdnsResolvers)
    }

    @Test
    fun blankMasterDnsTextIsStoredAsNull() {
        val state = ServerUiState.fromProfileItem(masterDnsProfile()).apply {
            mdnsKey = "   "
            mdnsResolvers = ""
        }
        val restored = state.toProfileItem(ProfileItem.create(EConfigType.MASTERDNS))

        assertNull(restored.mdnsKey)
        // Empty resolvers stay null; the outbound defaults to 1.1.1.1.
        assertNull(restored.mdnsResolvers)
    }
}
