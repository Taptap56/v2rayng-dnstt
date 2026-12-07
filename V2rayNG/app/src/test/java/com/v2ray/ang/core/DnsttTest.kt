package com.v2ray.ang.core

import com.v2ray.ang.AppConfig
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class DnsttTest {

    private fun dnsttProfile(
        enabled: Boolean? = true,
        ns: String? = "ns.example.com",
        pubkey: String? = "a".repeat(64),
        resolver: String? = null,
        recordType: String? = null,
    ) = ProfileItem(
        configType = EConfigType.VMESS,
        dnsttEnabled = enabled,
        dnsttNS = ns,
        dnsttPubkey = pubkey,
        dnsttResolver = resolver,
        dnsttRecordType = recordType,
    )

    @Test
    fun dnsttEnabledWhenFlagAndNsAndPubkeyPresent() {
        assertTrue(dnsttProfile().isDnsttEnabled())
    }

    @Test
    fun dnsttDisabledWhenFlagOff() {
        assertFalse(dnsttProfile(enabled = false).isDnsttEnabled())
        assertFalse(dnsttProfile(enabled = null).isDnsttEnabled())
    }

    @Test
    fun dnsttDisabledWhenNsOrPubkeyMissing() {
        assertFalse(dnsttProfile(ns = null).isDnsttEnabled())
        assertFalse(dnsttProfile(ns = "  ").isDnsttEnabled())
        assertFalse(dnsttProfile(pubkey = null).isDnsttEnabled())
        assertFalse(dnsttProfile(pubkey = "").isDnsttEnabled())
    }

    @Test
    fun dnsttDisabledByDefault() {
        val profile = ProfileItem(configType = EConfigType.VMESS)
        assertNull(profile.dnsttEnabled)
        assertNull(profile.dnsttNS)
        assertNull(profile.dnsttPubkey)
        assertNull(profile.dnsttResolver)
        assertNull(profile.dnsttRecordType)
        assertFalse(profile.isDnsttEnabled())
    }

    @Test
    fun dnsttOutboundIsNativeWithTunnelSettings() {
        val outbound = CoreOutboundBuilder.createDnsttOutbound(
            dnsttProfile(resolver = "1.1.1.1:53", recordType = "null")
        )

        assertEquals(AppConfig.TAG_DNSTT, outbound.tag)
        assertEquals("dnstt", outbound.protocol)
        assertEquals("ns.example.com", outbound.settings?.dnsttNs)
        assertEquals("a".repeat(64), outbound.settings?.dnsttPubkey)
        assertEquals("1.1.1.1:53", outbound.settings?.dnsttResolver)
        assertEquals(AppConfig.DNSTT_DEFAULT_KCP_WINDOW, outbound.settings?.dnsttKcpWindow)
        assertEquals("null", outbound.settings?.dnsttRecordType)
    }

    // v7-fix10: the KCP window must be the stock dnstt-client
    // default (QueueSize/2 = 64). 512 overflowed the fork's
    // 128-packet send queue, which silently drops the excess while
    // KCP believes it was sent, and the loss only recovers via RTO.
    @Test
    fun dnsttDefaultKcpWindowMatchesStockClient() {
        assertEquals(64, AppConfig.DNSTT_DEFAULT_KCP_WINDOW)
        val outbound = CoreOutboundBuilder.createDnsttOutbound(dnsttProfile())
        assertEquals(64, outbound.settings?.dnsttKcpWindow)
    }

    @Test
    fun dnsttOutboundOmitsRecordTypeWhenUnset() {
        val outbound = CoreOutboundBuilder.createDnsttOutbound(dnsttProfile())

        // The core defaults an empty record type to TXT.
        assertNull(outbound.settings?.dnsttRecordType)
    }

    // v7-fix8: an empty DNSTT resolver means "operator DNS" (like
    // 1FTunnel) instead of the core default 1.1.1.1:53.

    @Test
    fun dnsttResolverForUsesEntryResolverWhenSet() {
        assertEquals(
            "1.1.1.1",
            CoreOutboundBuilder.dnsttResolverFor(
                dnsttProfile(resolver = "1.1.1.1"),
                listOf("112.215.198.248" to 53),
            ),
        )
    }

    @Test
    fun dnsttResolverForUsesOperatorDnsWhenBlank() {
        assertEquals(
            "112.215.198.248:53",
            CoreOutboundBuilder.dnsttResolverFor(
                dnsttProfile(resolver = null),
                listOf("112.215.198.248" to 53),
            ),
        )
    }

    @Test
    fun dnsttResolverForTreatsBlankStringAsEmpty() {
        assertEquals(
            "112.215.198.248:53",
            CoreOutboundBuilder.dnsttResolverFor(
                dnsttProfile(resolver = "  "),
                listOf("112.215.198.248" to 53),
            ),
        )
    }

    @Test
    fun dnsttResolverForReturnsNullWithoutOperatorDns() {
        assertNull(
            CoreOutboundBuilder.dnsttResolverFor(dnsttProfile(resolver = null), emptyList()),
        )
    }

    @Test
    fun dnsttResolverForBracketsIpv6OperatorDns() {
        assertEquals(
            "[2001:db8::1]:53",
            CoreOutboundBuilder.dnsttResolverFor(
                dnsttProfile(resolver = null),
                listOf("2001:db8::1" to 53),
            ),
        )
    }

    @Test
    fun dnsttOutboundUsesOperatorDnsWhenResolverBlank() {
        val outbound = CoreOutboundBuilder.createDnsttOutbound(
            dnsttProfile(resolver = null),
            listOf("112.215.198.248" to 53),
        )

        assertEquals("112.215.198.248:53", outbound.settings?.dnsttResolver)
    }

    @Test
    fun dnsttOutboundKeepsEntryResolverOverOperatorDns() {
        val outbound = CoreOutboundBuilder.createDnsttOutbound(
            dnsttProfile(resolver = "8.8.8.8"),
            listOf("112.215.198.248" to 53),
        )

        assertEquals("8.8.8.8", outbound.settings?.dnsttResolver)
    }

    @Test
    fun dnsttOutboundOmitsResolverWhenBlankAndNoOperatorDns() {
        val outbound = CoreOutboundBuilder.createDnsttOutbound(dnsttProfile(resolver = null))

        // No operator DNS discovered: the core falls back to its
        // built-in default (1.1.1.1:53).
        assertNull(outbound.settings?.dnsttResolver)
    }

    @Test
    fun dnsttDialerProxyIsSetOnOutbound() {
        val outbound = CoreOutboundBuilder.createInitOutbound(EConfigType.VMESS)!!
        outbound.ensureSockopt().dialerProxy = AppConfig.TAG_DNSTT

        assertEquals(AppConfig.TAG_DNSTT, outbound.streamSettings?.sockopt?.dialerProxy)
    }
}
