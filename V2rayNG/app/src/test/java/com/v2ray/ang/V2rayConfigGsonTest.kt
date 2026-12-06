package com.v2ray.ang

import com.v2ray.ang.dto.V2rayConfig
import com.v2ray.ang.util.JsonUtil
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * v7-fix1 regression: the release build failed to build the V2Ray
 * config on the phone ("Abstract classes can't be instantiated!
 * Class name: ek4") because R8 made a Gson-deserialized model
 * class abstract. This exercises the same deserialization path
 * (bundled v2ray_config.json template -> V2rayConfig, and
 * RulesetItem -> RulesBean) on the JVM.
 *
 * NOTE: a JVM test runs against un-obfuscated classes, so it
 * cannot catch the R8 behaviour itself — the real guard is the
 * proguard keep rule for com.v2ray.ang.dto.** plus the R8
 * mapping uploaded by CI. This test guards the template and
 * DTO shape the phone path depends on.
 */
class V2rayConfigGsonTest {

    // Trimmed copy of V2rayNG/app/src/main/assets/v2ray_config.json
    // (same types/sections: policy levels, inbounds, outbounds,
    // routing, dns).
    private val templateJson = """
        {
          "stats": {},
          "log": { "loglevel": "warning" },
          "policy": {
            "levels": { "8": { "handshake": 4, "connIdle": 300, "uplinkOnly": 1, "downlinkOnly": 1 } },
            "system": { "statsOutboundUplink": true, "statsOutboundDownlink": true }
          },
          "inbounds": [
            { "tag": "socks", "port": 10808, "protocol": "socks",
              "settings": { "auth": "noauth", "udp": true, "userLevel": 8 },
              "sniffing": { "enabled": true, "destOverride": ["http", "tls", "quic"] } }
          ],
          "outbounds": [
            { "tag": "proxy", "protocol": "vmess",
              "settings": { "address": "v2ray.cool", "port": 10086 },
              "streamSettings": { "network": "tcp" }, "mux": { "enabled": false } },
            { "protocol": "freedom", "tag": "direct" },
            { "protocol": "blackhole", "tag": "block", "settings": { "response": { "type": "http" } } }
          ],
          "routing": { "domainStrategy": "AsIs", "rules": [] },
          "dns": { "hosts": {}, "servers": [] }
        }
    """.trimIndent()

    @Test
    fun template_parsesToV2rayConfig() {
        val config = JsonUtil.fromJson(templateJson, V2rayConfig::class.java)
        assertNotNull(config)
        assertEquals(1, config!!.inbounds.size)
        assertEquals(3, config.outbounds.size)
        assertEquals("warning", config.log.loglevel)
        assertEquals("AsIs", config.routing.domainStrategy)
        assertNotNull(config.policy?.levels?.get("8"))
    }

    @Test
    fun template_roundTripsThroughToJsonPretty() {
        val config = JsonUtil.fromJson(templateJson, V2rayConfig::class.java)
        assertNotNull(config)
        val pretty = JsonUtil.toJsonPretty(config)
        assertNotNull(pretty)
        assertTrue(pretty!!.contains("\"socks\""))
        assertTrue(pretty.contains("\"proxy\""))
        assertTrue(pretty.contains("\"freedom\""))
        assertTrue(pretty.contains("\"blackhole\""))
    }

    @Test
    fun rulesetItemJson_parsesToRulesBean() {
        val json = """{"type":"field","domain":["geosite:cn"],"outboundTag":"direct"}"""
        val rule = JsonUtil.fromJson(json, V2rayConfig.RoutingBean.RulesBean::class.java)
        assertNotNull(rule)
        assertEquals("field", rule!!.type)
        assertEquals("direct", rule.outboundTag)
    }
}
