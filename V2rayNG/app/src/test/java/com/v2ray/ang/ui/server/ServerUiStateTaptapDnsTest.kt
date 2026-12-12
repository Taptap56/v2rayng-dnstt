package com.v2ray.ang.ui.server

import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test

class ServerUiStateTaptapDnsTest {

    private fun taptapDnsProfile() = ProfileItem(
        configType = EConfigType.TAPTAPDNS,
        remarks = "My TaptapDns",
        server = "mdns.example.com",
        serverPort = "53",
        mdnsDomain = "mdns.example.com",
        mdnsKey = "0123456789abcdef0123456789abcdef",
        mdnsMethod = 3,
        mdnsResolvers = "1.1.1.1,1.0.0.1",
        mdnsRecordType = 16,
        mdnsTuning = "workers=6;window=4096",
        mdnsBlockQuic = false,
    )

    @Test
    fun taptapDnsFieldsRoundTripThroughUiState() {
        val state = ServerUiState.fromProfileItem(taptapDnsProfile())

        assertEquals("mdns.example.com", state.mdnsDomain)
        assertEquals("0123456789abcdef0123456789abcdef", state.mdnsKey)
        assertEquals(3, state.mdnsMethod)
        assertEquals("1.1.1.1,1.0.0.1", state.mdnsResolvers)
        assertEquals(16, state.mdnsRecordType)
        assertEquals("workers=6;window=4096", state.mdnsTuning)
        assertFalse(state.mdnsBlockQuic)
        assertEquals("53", state.port)

        val restored = state.toProfileItem(ProfileItem.create(EConfigType.TAPTAPDNS))
        assertEquals(EConfigType.TAPTAPDNS, restored.configType)
        assertEquals("mdns.example.com", restored.mdnsDomain)
        // The domain is mirrored into server with port 53.
        assertEquals("mdns.example.com", restored.server)
        assertEquals("53", restored.serverPort)
        assertEquals("0123456789abcdef0123456789abcdef", restored.mdnsKey)
        assertEquals(3, restored.mdnsMethod)
        assertEquals("1.1.1.1,1.0.0.1", restored.mdnsResolvers)
        assertEquals(16, restored.mdnsRecordType)
        assertEquals("workers=6;window=4096", restored.mdnsTuning)
        assertEquals(false, restored.mdnsBlockQuic)
        assertNull(restored.password)
    }

    @Test
    fun taptapDnsDefaultsForNewProfile() {
        val state = ServerUiState.fromProfileItem(ProfileItem.create(EConfigType.TAPTAPDNS))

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
    fun taptapDnsDomainFallsBackToMirroredServer() {
        val profile = taptapDnsProfile().apply { mdnsDomain = null }
        val state = ServerUiState.fromProfileItem(profile)
        assertEquals("mdns.example.com", state.mdnsDomain)
    }

    @Test
    fun taptapDnsFieldsDoNotMaterializeForOtherTypes() {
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
        val legacy = taptapDnsProfile().apply { mdnsRecordType = null }
        val state = ServerUiState.fromProfileItem(legacy)
        assertEquals(65, state.mdnsRecordType)
        val restored = state.toProfileItem(ProfileItem.create(EConfigType.TAPTAPDNS))
        assertEquals(65, restored.mdnsRecordType)
    }

    @Test
    fun blankTaptapDnsTextIsStoredAsNull() {
        val state = ServerUiState.fromProfileItem(taptapDnsProfile()).apply {
            mdnsKey = "   "
            mdnsResolvers = ""
            mdnsTuning = "   "
        }
        val restored = state.toProfileItem(ProfileItem.create(EConfigType.TAPTAPDNS))

        assertNull(restored.mdnsKey)
        // Empty resolvers stay null; the outbound defaults to 1.1.1.1.
        assertNull(restored.mdnsResolvers)
        // Blank tuning stays null; the core defaults apply.
        assertNull(restored.mdnsTuning)
    }

    @Test
    fun blockQuicPredicateDefaultsOnUnlessOptedOut() {
        val profile = taptapDnsProfile()
        // Pre-fix26 entries have no value stored: block is on.
        profile.mdnsBlockQuic = null
        assertTrue(profile.isTaptapDnsBlockQuic())
        profile.mdnsBlockQuic = true
        assertTrue(profile.isTaptapDnsBlockQuic())
        profile.mdnsBlockQuic = false
        assertFalse(profile.isTaptapDnsBlockQuic())
    }

    @Test
    fun legacyEntryWithoutBlockQuicOpensOnAndRoundTrips() {
        val legacy = taptapDnsProfile().apply { mdnsBlockQuic = null }
        val state = ServerUiState.fromProfileItem(legacy)
        assertTrue(state.mdnsBlockQuic)
        val restored = state.toProfileItem(ProfileItem.create(EConfigType.TAPTAPDNS))
        assertEquals(true, restored.mdnsBlockQuic)
        assertTrue(restored.isTaptapDnsBlockQuic())
    }

    @Test
    fun blockQuicToggleRoundTripsBothWays() {
        val state = ServerUiState.fromProfileItem(taptapDnsProfile())
        assertFalse(state.mdnsBlockQuic)
        state.mdnsBlockQuic = true
        val on = state.toProfileItem(ProfileItem.create(EConfigType.TAPTAPDNS))
        assertEquals(true, on.mdnsBlockQuic)
        val reopened = ServerUiState.fromProfileItem(on)
        assertTrue(reopened.mdnsBlockQuic)
        reopened.mdnsBlockQuic = false
        val off = reopened.toProfileItem(ProfileItem.create(EConfigType.TAPTAPDNS))
        assertEquals(false, off.mdnsBlockQuic)
        assertFalse(ServerUiState.fromProfileItem(off).mdnsBlockQuic)
    }

    @Test
    fun noneMethodRoundTripsWithoutKey() {
        val legacy = taptapDnsProfile().apply {
            mdnsMethod = 0
            mdnsKey = null
        }
        val state = ServerUiState.fromProfileItem(legacy)
        assertEquals(0, state.mdnsMethod)
        assertEquals("", state.mdnsKey)

        val restored = state.toProfileItem(ProfileItem.create(EConfigType.TAPTAPDNS))
        assertEquals(0, restored.mdnsMethod)
        assertNull(restored.mdnsKey)
        assertTrue(restored.isTaptapDnsValid())
    }
}
