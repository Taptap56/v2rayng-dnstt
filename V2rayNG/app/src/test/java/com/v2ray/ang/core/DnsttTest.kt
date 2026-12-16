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
        kcpWindow: Int? = null,
    ) = ProfileItem(
        configType = EConfigType.VMESS,
        dnsttEnabled = enabled,
        dnsttNS = ns,
        dnsttPubkey = pubkey,
        dnsttResolver = resolver,
        dnsttRecordType = recordType,
        dnsttKcpWindow = kcpWindow,
    )

    @Test
    fun dnsttTuningIsSanitizedAndAppendedToRecordType() {
        assertEquals("", AppConfig.sanitizeDnsttTuning(null))
        assertEquals("", AppConfig.sanitizeDnsttTuning("  ;; "))
        assertEquals(
            "edns=1400;nodelay=0",
            AppConfig.sanitizeDnsttTuning(" EDNS=1400, nodelay=0;\"x\" ")
        )
        val plain = dnsttProfile(recordType = "1ft2")
        assertEquals("1ft2", CoreOutboundBuilder.dnsttRecordTypeFor(plain))
        val tuned = dnsttProfile(recordType = "1ft2").apply { dnsttTuning = "edns=1400;nodelay=0" }
        assertEquals("1ft2;edns=1400;nodelay=0", CoreOutboundBuilder.dnsttRecordTypeFor(tuned))
        // Tomato keys survive sanitizing and reach the core.
        assertEquals(
            "sockets=4;earlyretrans=0;inflight=512;sockbuf=4096",
            AppConfig.sanitizeDnsttTuning("sockets=4;earlyretrans=0;inflight=512;sockbuf=4096")
        )
        // AAAA reaches the core verbatim, tuning appended.
        val aaaa = dnsttProfile(recordType = "aaaa").apply { dnsttTuning = "edns=1800;nodelay=0" }
        assertEquals("aaaa;edns=1800;nodelay=0", CoreOutboundBuilder.dnsttRecordTypeFor(aaaa))
        assertEquals("aaaa", CoreOutboundBuilder.dnsttRecordTypeFor(dnsttProfile(recordType = "aaaa")))
        val tunedAuto = dnsttProfile(recordType = null).apply { dnsttTuning = "maxpolls=2" }
        assertEquals("auto;maxpolls=2", CoreOutboundBuilder.dnsttRecordTypeFor(tunedAuto))
        assertNull(CoreOutboundBuilder.dnsttRecordTypeFor(dnsttProfile(recordType = null)))
    }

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
        assertNull(profile.dnsttKcpWindow)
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

    // v7-fix11: the KCP window is per-entry editable (empty =
    // default 512). fix10 set the default to 64 (QueueSize/2,
    // the stock dnstt-client default), but the phone test said
    // otherwise: fix8 (512) did 3.80 Mbps, fix10 (64) only 2.64
    // Mbps on the same entry. A small window also caps in-flight
    // segments, so 64 can throttle more than the drops it avoids.
    @Test
    fun dnsttDefaultKcpWindowIs4096() {
        assertEquals(4096, AppConfig.DNSTT_DEFAULT_KCP_WINDOW)
        val outbound = CoreOutboundBuilder.createDnsttOutbound(dnsttProfile())
        assertEquals(4096, outbound.settings?.dnsttKcpWindow)
    }

    @Test
    fun dnsttKcpWindowForUsesEntryWindowWhenSet() {
        assertEquals(128, CoreOutboundBuilder.dnsttKcpWindowFor(dnsttProfile(kcpWindow = 128)))
        assertEquals(64, CoreOutboundBuilder.dnsttKcpWindowFor(dnsttProfile(kcpWindow = 64)))
    }

    @Test
    fun dnsttKcpWindowForDefaultsWhenUnsetOrInvalid() {
        assertEquals(4096, CoreOutboundBuilder.dnsttKcpWindowFor(dnsttProfile(kcpWindow = null)))
        assertEquals(4096, CoreOutboundBuilder.dnsttKcpWindowFor(dnsttProfile(kcpWindow = 0)))
        assertEquals(4096, CoreOutboundBuilder.dnsttKcpWindowFor(dnsttProfile(kcpWindow = -5)))
    }

    @Test
    fun dnsttKcpWindowForClampsToRange() {
        assertEquals(16, CoreOutboundBuilder.dnsttKcpWindowFor(dnsttProfile(kcpWindow = 1)))
        assertEquals(16, CoreOutboundBuilder.dnsttKcpWindowFor(dnsttProfile(kcpWindow = 15)))
        assertEquals(8192, CoreOutboundBuilder.dnsttKcpWindowFor(dnsttProfile(kcpWindow = 8192)))
        assertEquals(8192, CoreOutboundBuilder.dnsttKcpWindowFor(dnsttProfile(kcpWindow = 20000)))
    }

    @Test
    fun dnsttOutboundUsesEntryKcpWindow() {
        val outbound = CoreOutboundBuilder.createDnsttOutbound(dnsttProfile(kcpWindow = 256))
        assertEquals(256, outbound.settings?.dnsttKcpWindow)
    }

    @Test
    fun dnsttOutboundClampsEntryKcpWindow() {
        val outbound = CoreOutboundBuilder.createDnsttOutbound(dnsttProfile(kcpWindow = 20000))
        assertEquals(8192, outbound.settings?.dnsttKcpWindow)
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

    // v7-fix12: an empty DNSTT resolver sends ALL discovered
    // operator DNS, comma-separated (1FTunnel auto), not just
    // the first — the core fans out to every resolver and takes
    // the first response.

    @Test
    fun dnsttResolverForJoinsAllOperatorDns() {
        assertEquals(
            "112.215.198.248:53,8.8.8.8:53,1.1.1.1:53",
            CoreOutboundBuilder.dnsttResolverFor(
                dnsttProfile(resolver = null),
                listOf("112.215.198.248" to 53, "8.8.8.8" to 53, "1.1.1.1" to 53),
            ),
        )
    }

    @Test
    fun dnsttResolverForBracketsIpv6InMultiResolverList() {
        assertEquals(
            "112.215.198.248:53,[2001:db8::1]:53",
            CoreOutboundBuilder.dnsttResolverFor(
                dnsttProfile(resolver = null),
                listOf("112.215.198.248" to 53, "2001:db8::1" to 53),
            ),
        )
    }

    @Test
    fun dnsttOutboundUsesAllOperatorDnsWhenResolverBlank() {
        val outbound = CoreOutboundBuilder.createDnsttOutbound(
            dnsttProfile(resolver = null),
            listOf("112.215.198.248" to 53, "8.8.8.8" to 53),
        )

        assertEquals("112.215.198.248:53,8.8.8.8:53", outbound.settings?.dnsttResolver)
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
    fun hysteria2DnsttQuicParamsIdle120NoChromeParrot() {
        fun quicParamsFor(profile: ProfileItem) =
            (com.v2ray.ang.dto.V2rayConfig.OutboundBean.StreamSettingsBean()
                .also { CoreOutboundBuilder.populateTransportSettings(it, profile) }
                .finalmask as? com.v2ray.ang.dto.V2rayConfig.OutboundBean
                .StreamSettingsBean.FinalMaskBean)?.quicParams

        val hy2Dnstt = ProfileItem(
            configType = EConfigType.HYSTERIA2,
            network = "hysteria",
            password = "secret",
            dnsttEnabled = true,
            dnsttNS = "hy2.mdns2.example.id",
            dnsttPubkey = "a".repeat(64),
        )
        val qp = quicParamsFor(hy2Dnstt)
        assertEquals(120, qp?.maxIdleTimeout)
        assertEquals(true, qp?.disableChromeParrot)
        assertEquals("conservative", qp?.bbrProfile)
        assertNull(qp?.congestion)

        // Direct Hysteria2 keeps the Chrome-parrot defaults.
        val direct = ProfileItem(
            configType = EConfigType.HYSTERIA2,
            network = "hysteria",
            password = "secret",
        )
        val qpDirect = quicParamsFor(direct)
        assertNull(qpDirect?.maxIdleTimeout)
        assertNull(qpDirect?.disableChromeParrot)
        assertNull(qpDirect?.bbrProfile)
    }

    @Test
    fun dnsttDialerProxyIsSetOnOutbound() {
        val outbound = CoreOutboundBuilder.createInitOutbound(EConfigType.VMESS)!!
        outbound.ensureSockopt().dialerProxy = AppConfig.TAG_DNSTT

        assertEquals(AppConfig.TAG_DNSTT, outbound.streamSettings?.sockopt?.dialerProxy)
    }
}
