package com.v2ray.ang.ui.server

import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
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
        mdnsRecordType = 16,
        mdnsTuning = "batch=2;dup=2",
        mdnsBlockQuic = false,
    )

    @Test
    fun masterDnsFieldsRoundTripThroughUiState() {
        val state = ServerUiState.fromProfileItem(masterDnsProfile())

        assertEquals("mdns.example.com", state.mdnsDomain)
        assertEquals("0123456789abcdef0123456789abcdef", state.mdnsKey)
        assertEquals(3, state.mdnsMethod)
        assertEquals("1.1.1.1,1.0.0.1", state.mdnsResolvers)
        assertEquals(16, state.mdnsRecordType)
        assertEquals("batch=2;dup=2", state.mdnsTuning)
        assertFalse(state.mdnsBlockQuic)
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
        assertEquals(16, restored.mdnsRecordType)
        assertEquals("batch=2;dup=2", restored.mdnsTuning)
        assertEquals(false, restored.mdnsBlockQuic)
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
        // New entries default to HTTPS/1FT2.
        assertEquals(65, state.mdnsRecordType)
        // Tuning starts blank (core defaults).
        assertEquals("", state.mdnsTuning)
        // QUIC block defaults on for new entries.
        assertTrue(state.mdnsBlockQuic)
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
        assertNull(restored.mdnsRecordType)
        assertNull(restored.mdnsTuning)
        assertNull(restored.mdnsBlockQuic)
    }

    @Test
    fun legacyEntryWithoutRecordTypeOpensAndSavesAsHttps() {
        // Pre-fix24 entry: mdnsRecordType absent (null).
        val legacy = masterDnsProfile().apply { mdnsRecordType = null }
        val state = ServerUiState.fromProfileItem(legacy)
        assertEquals(65, state.mdnsRecordType)
        val restored = state.toProfileItem(ProfileItem.create(EConfigType.MASTERDNS))
        assertEquals(65, restored.mdnsRecordType)
    }

    @Test
    fun blankMasterDnsTextIsStoredAsNull() {
        val state = ServerUiState.fromProfileItem(masterDnsProfile()).apply {
            mdnsKey = "   "
            mdnsResolvers = ""
            mdnsTuning = "   "
        }
        val restored = state.toProfileItem(ProfileItem.create(EConfigType.MASTERDNS))

        assertNull(restored.mdnsKey)
        // Empty resolvers stay null; the outbound defaults to 1.1.1.1.
        assertNull(restored.mdnsResolvers)
        // Blank tuning stays null; the core defaults apply.
        assertNull(restored.mdnsTuning)
    }

    @Test
    fun blockQuicPredicateDefaultsOnUnlessOptedOut() {
        val profile = masterDnsProfile()
        // Pre-fix26 entries have no value stored: block is on.
        profile.mdnsBlockQuic = null
        assertTrue(profile.isMasterDnsBlockQuic())
        profile.mdnsBlockQuic = true
        assertTrue(profile.isMasterDnsBlockQuic())
        profile.mdnsBlockQuic = false
        assertFalse(profile.isMasterDnsBlockQuic())
    }

    @Test
    fun legacyEntryWithoutBlockQuicOpensOnAndRoundTrips() {
        val legacy = masterDnsProfile().apply { mdnsBlockQuic = null }
        val state = ServerUiState.fromProfileItem(legacy)
        assertTrue(state.mdnsBlockQuic)
        val restored = state.toProfileItem(ProfileItem.create(EConfigType.MASTERDNS))
        assertEquals(true, restored.mdnsBlockQuic)
        assertTrue(restored.isMasterDnsBlockQuic())
    }

    @Test
    fun blockQuicToggleRoundTripsBothWays() {
        val state = ServerUiState.fromProfileItem(masterDnsProfile())
        assertFalse(state.mdnsBlockQuic)
        state.mdnsBlockQuic = true
        val on = state.toProfileItem(ProfileItem.create(EConfigType.MASTERDNS))
        assertEquals(true, on.mdnsBlockQuic)
        val reopened = ServerUiState.fromProfileItem(on)
        assertTrue(reopened.mdnsBlockQuic)
        reopened.mdnsBlockQuic = false
        val off = reopened.toProfileItem(ProfileItem.create(EConfigType.MASTERDNS))
        assertEquals(false, off.mdnsBlockQuic)
        assertFalse(ServerUiState.fromProfileItem(off).mdnsBlockQuic)
    }
}
