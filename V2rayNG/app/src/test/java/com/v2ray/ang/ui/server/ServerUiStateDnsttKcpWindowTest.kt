package com.v2ray.ang.ui.server

import androidx.compose.runtime.saveable.SaverScope
import com.v2ray.ang.core.CoreOutboundBuilder
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.util.JsonUtil
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * v7-fix11: the DNSTT KCP window is per-entry editable
 * (ProfileItem.dnsttKcpWindow; empty = default 4096, clamped
 * 16..8192 when building the outbound).
 *
 * Migration: profiles are stored as plain Gson JSON
 * (MmkvManager/JsonUtil.fromJsonSafe). A fix9/fix10 profile has
 * no "dnsttKcpWindow" key, so Gson reads it as null and the
 * outbound falls back to the default 4096; a profile that does
 * carry the key keeps it through load, edit, and re-save.
 */
class ServerUiStateDnsttKcpWindowTest {

    /** A fix10 VMess SlowDNS profile as stored, without the new
     * field. subscriptionId is included because Gson leaves an
     * absent non-null field null, and ProfileItem.copy()
     * re-checks it — without it the re-save below NPEs (CI run
     * 47891484475). */
    private val fix10ProfileJson = """
        {
          "configVersion": 4,
          "configType": "VMESS",
          "subscriptionId": "",
          "remarks": "vmess-slowdns",
          "server": "example.com",
          "serverPort": "443",
          "password": "11111111-2222-4333-8444-555555555555",
          "method": "auto",
          "network": "ws",
          "host": "example.com",
          "path": "/vmess",
          "security": "tls",
          "sni": "example.com",
          "dnsttEnabled": true,
          "dnsttNS": "ns.example.com",
          "dnsttPubkey": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          "dnsttResolver": "",
          "dnsttRecordType": "null"
        }
    """.trimIndent()

    /** The same profile after fix11, with a custom window. */
    private val fix11ProfileJson = fix10ProfileJson.replace(
        "\"dnsttRecordType\": \"null\"",
        "\"dnsttRecordType\": \"null\",\n          \"dnsttKcpWindow\": 256",
    )

    @Test
    fun fix10ProfileWithoutWindowLoadsCleanlyAndDefaultsTo4096() {
        val parsed = JsonUtil.fromJsonSafe(fix10ProfileJson, ProfileItem::class.java)
        assertNotNull(parsed)
        val profile = parsed!!
        assertEquals(EConfigType.VMESS, profile.configType)
        assertEquals("vmess-slowdns", profile.remarks)
        assertTrue(profile.isDnsttEnabled())
        assertNull(profile.dnsttKcpWindow)

        // The editor shows an empty window field, and the
        // outbound falls back to the default 4096.
        val state = ServerUiState.fromProfileItem(profile)
        assertEquals("", state.dnsttKcpWindow)
        val outbound = CoreOutboundBuilder.createDnsttOutbound(profile)
        assertEquals(4096, outbound.settings?.dnsttKcpWindow)

        // A re-save keeps the profile without the key (empty
        // still means default).
        val saved = state.toProfileItem(profile)
        assertNull(saved.dnsttKcpWindow)
        val json = JsonUtil.toJson(saved)
        assertFalse(json.contains("\"dnsttKcpWindow\":"), "re-saved JSON must not carry a window: $json")
    }

    @Test
    fun fix11ProfileWithWindowKeepsItThroughSave() {
        val parsed = JsonUtil.fromJsonSafe(fix11ProfileJson, ProfileItem::class.java)
        assertNotNull(parsed)
        val profile = parsed!!
        assertEquals(256, profile.dnsttKcpWindow)

        val state = ServerUiState.fromProfileItem(profile)
        assertEquals("256", state.dnsttKcpWindow)
        val outbound = CoreOutboundBuilder.createDnsttOutbound(profile)
        assertEquals(256, outbound.settings?.dnsttKcpWindow)

        val saved = state.toProfileItem(profile)
        assertEquals(256, saved.dnsttKcpWindow)
        val json = JsonUtil.toJson(saved)
        assertTrue(json.contains("\"dnsttKcpWindow\":256"), "re-saved JSON must keep the window: $json")
    }

    @Test
    fun fix10SavedStateRestoresWithoutWindow() {
        // The editor's saved state is a ProfileItem JSON (Saver),
        // so a fix10 save restores the same way.
        val state = ServerUiState.Saver.restore(fix10ProfileJson)
        assertNotNull(state)
        assertEquals("example.com", state?.address)
        assertEquals("", state?.dnsttKcpWindow)

        val scope = SaverScope { it is String }
        val saved = with(ServerUiState.Saver) { scope.save(state!!) }
        assertNotNull(saved)
        assertFalse(saved!!.contains("\"dnsttKcpWindow\":"), "re-saved state must not carry a window: $saved")
    }
}
