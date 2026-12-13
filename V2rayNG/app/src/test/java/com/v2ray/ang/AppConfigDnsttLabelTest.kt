package com.v2ray.ang

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test

/** fix40: display rename 1F -> TS (SVCB), 1FT2 -> TH (HTTPS).
 * Stored/link values stay "1f"/"1ft2"; old names stay accepted. */
class AppConfigDnsttLabelTest {

    @Test
    fun storedValuesShowNewLabels() {
        assertEquals("TS (SVCB)", AppConfig.dnsttRecordTypeLabel("1f"))
        assertEquals("TH (HTTPS)", AppConfig.dnsttRecordTypeLabel("1ft2"))
        assertEquals("TXT", AppConfig.dnsttRecordTypeLabel("txt"))
        assertEquals("NULL", AppConfig.dnsttRecordTypeLabel("null"))
        assertEquals("OTOMATIS", AppConfig.dnsttRecordTypeLabel("otomatis"))
    }

    @Test
    fun newLabelsStoreOldValues() {
        assertEquals("1f", AppConfig.dnsttRecordTypeFromLabel("TS (SVCB)"))
        assertEquals("1ft2", AppConfig.dnsttRecordTypeFromLabel("TH (HTTPS)"))
        assertEquals("txt", AppConfig.dnsttRecordTypeFromLabel("TXT"))
    }

    @Test
    fun oldNamesStillAccepted() {
        assertEquals("1f", AppConfig.normalizeDnsttRecordType("1F"))
        assertEquals("1ft2", AppConfig.normalizeDnsttRecordType("1FT2"))
        assertEquals("1f", AppConfig.normalizeDnsttRecordType("1F (SVCB)"))
        assertEquals("1ft2", AppConfig.normalizeDnsttRecordType("1FT2 (HTTPS)"))
        assertEquals("1f", AppConfig.normalizeDnsttRecordType("svcb"))
        assertEquals("1ft2", AppConfig.normalizeDnsttRecordType("https"))
        assertEquals("1f", AppConfig.normalizeDnsttRecordType("ts"))
        assertEquals("1ft2", AppConfig.normalizeDnsttRecordType("th"))
    }

    @Test
    fun sshLinkMappingUnchanged() {
        assertEquals("svcb", AppConfig.dnsttRecordTypeForSshLink("1f"))
        assertEquals("https", AppConfig.dnsttRecordTypeForSshLink("1ft2"))
    }
}
