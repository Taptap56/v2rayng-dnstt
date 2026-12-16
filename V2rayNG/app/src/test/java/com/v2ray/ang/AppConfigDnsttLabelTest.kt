package com.v2ray.ang

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test

/** fix40 display + fix36-ts-th link: TS (SVCB)/TH (HTTPS).
 * Stored values stay "1f"/"1ft2", copied links write
 * "ts"/"th"; old names stay accepted on import. */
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
    fun linkValuesAreTsTh() {
        assertEquals("ts", AppConfig.dnsttRecordTypeForLink("1f"))
        assertEquals("th", AppConfig.dnsttRecordTypeForLink("1ft2"))
        assertEquals("ts", AppConfig.dnsttRecordTypeForSshLink("1f"))
        assertEquals("th", AppConfig.dnsttRecordTypeForSshLink("1ft2"))
        assertEquals("txt", AppConfig.dnsttRecordTypeForLink("txt"))
        assertEquals("otomatis", AppConfig.dnsttRecordTypeForLink("otomatis"))
    }

    @Test
    fun aaaaTypeRoundTripsEverywhere() {
        // AAAA (eksperimen 2026-12-17): editor offers it,
        // label AAAA stores "aaaa", link writes "aaaa",
        // import reads it back — never falls back to TXT.
        assertEquals(true, AppConfig.DNSTT_RECORD_TYPES.contains("aaaa"))
        assertEquals("AAAA", AppConfig.dnsttRecordTypeLabel("aaaa"))
        assertEquals("aaaa", AppConfig.dnsttRecordTypeFromLabel("AAAA"))
        assertEquals("aaaa", AppConfig.normalizeDnsttRecordType("AAAA"))
        assertEquals("aaaa", AppConfig.normalizeDnsttRecordType(" aaaa "))
        assertEquals("aaaa", AppConfig.dnsttRecordTypeForLink("aaaa"))
        assertEquals("aaaa", AppConfig.dnsttRecordTypeForSshLink("aaaa"))
        // Old types untouched by the new entry.
        assertEquals("th", AppConfig.dnsttRecordTypeForLink("1ft2"))
        assertEquals("ts", AppConfig.dnsttRecordTypeForLink("1f"))
        assertEquals("1ft2", AppConfig.normalizeDnsttRecordType("1ft2"))
        assertEquals("1f", AppConfig.normalizeDnsttRecordType("1f"))
    }
}
