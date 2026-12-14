package com.v2ray.ang.ui.server

import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class ServerUiStateDnsttTest {

    private fun dnsttProfile() = ProfileItem(
        configType = EConfigType.VMESS,
        dnsttEnabled = true,
        dnsttNS = "ns.example.com",
        dnsttPubkey = "b".repeat(64),
        dnsttResolver = "1.1.1.1:53",
        dnsttRecordType = "null",
        dnsttKcpWindow = 256,
    )

    @Test
    fun dnsttFieldsRoundTripThroughUiState() {
        val state = ServerUiState.fromProfileItem(dnsttProfile())

        assertTrue(state.dnsttEnabled)
        assertEquals("ns.example.com", state.dnsttNS)
        assertEquals("b".repeat(64), state.dnsttPubkey)
        assertEquals("1.1.1.1:53", state.dnsttResolver)
        assertEquals("null", state.dnsttRecordType)
        assertEquals("256", state.dnsttKcpWindow)

        val restored = state.toProfileItem(ProfileItem.create(EConfigType.VMESS))
        assertEquals(true, restored.dnsttEnabled)
        assertEquals("ns.example.com", restored.dnsttNS)
        assertEquals("b".repeat(64), restored.dnsttPubkey)
        assertEquals("1.1.1.1:53", restored.dnsttResolver)
        assertEquals("null", restored.dnsttRecordType)
        assertEquals(256, restored.dnsttKcpWindow)
    }

    @Test
    fun dnsttFieldsDefaultToDisabledAndEmpty() {
        val state = ServerUiState.fromProfileItem(ProfileItem.create(EConfigType.VMESS))

        assertFalse(state.dnsttEnabled)
        assertEquals("", state.dnsttNS)
        assertEquals("", state.dnsttPubkey)
        assertEquals("", state.dnsttResolver)
        // The record type defaults to TXT (the core default) even
        // when the profile never stored one.
        assertEquals("txt", state.dnsttRecordType)
        // The window defaults to empty (default 4096) when the
        // profile never stored one.
        assertEquals("", state.dnsttKcpWindow)

        val restored = state.toProfileItem(ProfileItem.create(EConfigType.VMESS))
        assertEquals(false, restored.dnsttEnabled)
        assertNull(restored.dnsttNS)
        assertNull(restored.dnsttPubkey)
        assertNull(restored.dnsttResolver)
        assertEquals("txt", restored.dnsttRecordType)
        assertNull(restored.dnsttKcpWindow)
    }

    @Test
    fun dnsttKcpWindowInvalidTextIsStoredAsNull() {
        val state = ServerUiState.fromProfileItem(dnsttProfile()).apply {
            dnsttKcpWindow = "abc"
        }

        val restored = state.toProfileItem(ProfileItem.create(EConfigType.VMESS))
        assertNull(restored.dnsttKcpWindow)
    }

    @Test
    fun blankDnsttTextIsStoredAsNull() {
        val state = ServerUiState.fromProfileItem(dnsttProfile()).apply {
            dnsttNS = "   "
            dnsttPubkey = ""
            dnsttResolver = "  "
        }

        val restored = state.toProfileItem(ProfileItem.create(EConfigType.VMESS))
        assertNull(restored.dnsttNS)
        assertNull(restored.dnsttPubkey)
        assertNull(restored.dnsttResolver)
    }

    @Test
    fun legacyRecordTypeValuesNormalizeOnLoad() {
        // The round-trip trap Tapp hit: a stored "svcb"/"https"
        // (SSH-link form) or "auto" must show as the editor's
        // canonical 1F/1FT2/Otomatis, never as the raw value.
        assertEquals("1f", ServerUiState.fromProfileItem(
            dnsttProfile().apply { dnsttRecordType = "svcb" }
        ).dnsttRecordType)
        assertEquals("1ft2", ServerUiState.fromProfileItem(
            dnsttProfile().apply { dnsttRecordType = "https" }
        ).dnsttRecordType)
        assertEquals("otomatis", ServerUiState.fromProfileItem(
            dnsttProfile().apply { dnsttRecordType = "auto" }
        ).dnsttRecordType)
        assertEquals("1f", ServerUiState.fromProfileItem(
            dnsttProfile().apply { dnsttRecordType = "1f" }
        ).dnsttRecordType)
        assertEquals("1ft2", ServerUiState.fromProfileItem(
            dnsttProfile().apply { dnsttRecordType = "1ft2" }
        ).dnsttRecordType)
    }

    @Test
    fun blockQuicDefaultsOnAndOptOutPersists() {
        // Pre-fix37 entry (null) opens ON and saves back null.
        val state = ServerUiState.fromProfileItem(dnsttProfile())
        assertTrue(state.dnsttBlockQuic)
        assertNull(state.toProfileItem(ProfileItem.create(EConfigType.VMESS)).dnsttBlockQuic)

        // Explicit opt-out round-trips as false.
        state.dnsttBlockQuic = false
        val restored = state.toProfileItem(ProfileItem.create(EConfigType.VMESS))
        assertEquals(false, restored.dnsttBlockQuic)
        assertFalse(restored.isDnsttBlockQuic())
        assertFalse(ServerUiState.fromProfileItem(restored).dnsttBlockQuic)

        // Non-SlowDNS entry never materializes the field.
        val plain = ServerUiState.fromProfileItem(ProfileItem.create(EConfigType.VMESS))
        plain.dnsttBlockQuic = false
        assertNull(plain.toProfileItem(ProfileItem.create(EConfigType.VMESS)).dnsttBlockQuic)
    }

    @Test
    fun recordType1f1ft2RoundTripThroughUiState() {
        val state = ServerUiState.fromProfileItem(
            dnsttProfile().apply { dnsttRecordType = "1f" }
        )

        val restored = state.toProfileItem(ProfileItem.create(EConfigType.VMESS))
        assertEquals("1f", restored.dnsttRecordType)

        val state2 = ServerUiState.fromProfileItem(
            dnsttProfile().apply { dnsttRecordType = "1ft2" }
        )
        assertEquals("1ft2", state2.toProfileItem(ProfileItem.create(EConfigType.VMESS)).dnsttRecordType)
    }
}
