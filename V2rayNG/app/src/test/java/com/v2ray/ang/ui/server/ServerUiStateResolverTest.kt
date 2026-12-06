package com.v2ray.ang.ui.server

import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test

/**
 * Per-entry Resolver (v7, port TB v1.0.117): the DNS server used
 * to pre-resolve this entry's server domain. Stored as entered
 * (blank = no per-entry resolver), independent of Pemicu, and
 * never written to or read from share links.
 */
class ServerUiStateResolverTest {

    private fun baseProfile(resolver: String? = null) = ProfileItem(
        configType = EConfigType.VLESS,
        remarks = "vless",
        server = "example.com",
        serverPort = "443",
        resolver = resolver,
    )

    @Test
    fun resolverRoundTrip() {
        val state = ServerUiState.fromProfileItem(baseProfile("1.1.1.1"))
        assertEquals("1.1.1.1", state.resolver)
        val saved = state.toProfileItem(baseProfile())
        assertEquals("1.1.1.1", saved.resolver)
    }

    @Test
    fun resolverWithPortRoundTrip() {
        val state = ServerUiState.fromProfileItem(baseProfile("8.8.8.8:5353"))
        assertEquals("8.8.8.8:5353", state.resolver)
        val saved = state.toProfileItem(baseProfile())
        assertEquals("8.8.8.8:5353", saved.resolver)
    }

    @Test
    fun blankResolverStaysNull() {
        val state = ServerUiState.fromProfileItem(baseProfile(null))
        assertEquals("", state.resolver)
        val saved = state.toProfileItem(baseProfile())
        assertNull(saved.resolver)
    }

    @Test
    fun resolverKeptWhenPemicuOff() {
        // Resolver is independent of Pemicu: it survives a save
        // with the Pemicu chip off (same rule as the domain).
        val state = ServerUiState.fromProfileItem(baseProfile("1.1.1.1").copy(pemicuEnabled = false))
        val saved = state.toProfileItem(baseProfile())
        assertEquals("1.1.1.1", saved.resolver)
    }

    @Test
    fun resolverKeptForSsh() {
        val ssh = ProfileItem(
            configType = EConfigType.SSH,
            remarks = "ssh",
            server = "example.com",
            serverPort = "22",
            resolver = "1.1.1.1",
        )
        val state = ServerUiState.fromProfileItem(ssh)
        assertEquals("1.1.1.1", state.resolver)
        val saved = state.toProfileItem(ssh)
        assertEquals("1.1.1.1", saved.resolver)
    }
}
