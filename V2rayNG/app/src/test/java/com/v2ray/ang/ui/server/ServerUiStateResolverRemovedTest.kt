package com.v2ray.ang.ui.server

import androidx.compose.runtime.saveable.SaverScope
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.util.JsonUtil
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Test

/**
 * v7-fix9: the per-entry Resolver (v7, port TB v1.0.117) is removed.
 * ProfileItem.resolver, its editor field, and its getServerAddress
 * handling are gone; an empty Resolver no longer pre-resolves the
 * server domain via the operator DNS (upstream 2.3.15 behaviour:
 * only the global resolve method applies).
 *
 * Migration: profiles are stored as plain Gson JSON
 * (MmkvManager/JsonUtil.fromJsonSafe), which ignores unknown
 * fields, so a fix10 profile that still carries "resolver" must
 * load cleanly with every other field intact, and a re-save must
 * drop the key entirely.
 */
class ServerUiStateResolverRemovedTest {

    /** A fix10 VLESS profile as stored, with the removed field.
     * subscriptionId is included because Gson leaves an absent
     * non-null field null, and ProfileItem.copy() re-checks it —
     * without it the re-save below NPEs (CI run 47891484475). */
    private val fix10ProfileJson = """
        {
          "configVersion": 4,
          "configType": "VLESS",
          "subscriptionId": "",
          "remarks": "vless",
          "server": "example.com",
          "serverPort": "443",
          "password": "11111111-2222-4333-8444-555555555555",
          "method": "none",
          "network": "ws",
          "host": "example.com",
          "path": "/vless",
          "security": "tls",
          "sni": "example.com",
          "pemicuEnabled": true,
          "pemicuDomain": "chat.sociomile.com",
          "pemicuInterval": 15,
          "pemicuPort": 443,
          "resolver": "1.1.1.1"
        }
    """.trimIndent()

    @Test
    fun fix10ProfileWithResolverLoadsCleanly() {
        val parsed = JsonUtil.fromJsonSafe(fix10ProfileJson, ProfileItem::class.java)
        assertNotNull(parsed)
        assertEquals(EConfigType.VLESS, parsed?.configType)
        assertEquals("vless", parsed?.remarks)
        assertEquals("example.com", parsed?.server)
        assertEquals("443", parsed?.serverPort)
        assertEquals("chat.sociomile.com", parsed?.pemicuDomain)
        assertEquals(15, parsed?.pemicuInterval)

        // A re-save drops the removed key entirely.
        val state = ServerUiState.fromProfileItem(parsed!!)
        val saved = state.toProfileItem(parsed)
        val json = JsonUtil.toJson(saved)
        assertFalse(json.contains("\"resolver\":"), "re-saved JSON must not carry resolver: $json")
    }

    @Test
    fun fix10SavedStateRestoresWithoutResolver() {
        // The editor's saved state is a ProfileItem JSON (Saver),
        // so a fix10 save restores the same way.
        val state = ServerUiState.Saver.restore(fix10ProfileJson)
        assertNotNull(state)
        assertEquals("example.com", state?.address)
        assertEquals("chat.sociomile.com", state?.pemicuDomain)

        val scope = SaverScope { it is String }
        val saved = with(ServerUiState.Saver) { scope.save(state!!) }
        assertNotNull(saved)
        assertFalse(saved!!.contains("\"resolver\":"), "re-saved state must not carry resolver: $saved")
    }
}
