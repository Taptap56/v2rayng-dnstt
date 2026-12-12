package com.v2ray.ang.ui.server

import androidx.compose.runtime.Composable
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.res.stringResource
import com.v2ray.ang.AppConfig
import com.v2ray.ang.R
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.ui.compose.FormDropdownField
import com.v2ray.ang.ui.compose.FormTextField
import com.v2ray.ang.ui.compose.SettingsSwitchItem

/**
 * MasterDnsVPN server editor. The entry is a first-class Xray
 * outbound (protocol "masterdns" in the forked core): the core
 * tunnels through DNS queries for the entry's domain, sent to
 * the entry's resolvers and encrypted with the entry's key. The
 * domain is mirrored into the profile's server field (port 53)
 * by ServerUiState, so there are no address/port fields here.
 */
class ServerMasterDnsActivity : BaseServerActivity() {

    override val serverConfigType: EConfigType = EConfigType.MASTERDNS

    override fun validateCommonConfig(state: ServerUiState, config: ProfileItem): Boolean {
        // The key is the credential; the shared password check in
        // BaseServerActivity does not apply (password stays null).
        val keyErr = config.mdnsKey.isNullOrBlank()
        state.isPasswordError = keyErr
        return !keyErr
    }

    override fun validateProtocolConfig(config: ProfileItem): Boolean =
        config.isMasterDnsValid()

    @Composable
    override fun ScreenContent() {
        val uiState = rememberSaveable(saver = ServerUiState.Saver) {
            ServerUiState.from(
                initialConfig = initialConfig
            ).apply {
                configType = serverConfigType
            }
        }.apply {
            configType = serverConfigType
        }

        ServerEditorScaffold(
            title = stringResource(R.string.server_lab_masterdns),
            onSaveClick = { saveServer(uiState) }
        ) {
            FormTextField(
                label = stringResource(R.string.server_lab_remarks),
                value = uiState.remarks,
                onValueChange = { uiState.remarks = it },
                isError = uiState.isRemarksError
            )
            FormTextField(
                label = stringResource(R.string.server_lab_masterdns_domain),
                value = uiState.mdnsDomain,
                onValueChange = {
                    uiState.mdnsDomain = it
                    // Keep the mirrored address in sync so the
                    // shared basic validation sees the domain.
                    uiState.address = it
                },
                isError = uiState.isAddressError
            )
            FormTextField(
                label = stringResource(R.string.server_lab_masterdns_key),
                value = uiState.mdnsKey,
                onValueChange = { uiState.mdnsKey = it },
                isError = uiState.isPasswordError
            )
            // Encryption method labels are protocol names, so they
            // are not localized (same as the SSH layer chips). The
            // values are MasterDnsVPN's DATA_ENCRYPTION_METHOD ids.
            FormDropdownField(
                stringResource(R.string.server_lab_masterdns_method),
                masterDnsMethodLabel(uiState.mdnsMethod),
                listOf("ChaCha20", "AES-128-GCM", "AES-192-GCM", "AES-256-GCM", "XOR"),
                { uiState.mdnsMethod = masterDnsMethodValue(it) }
            )
            // Record type labels are protocol names, not
            // localized (same as the method dropdown above).
            // TXT is filtered by some operators, so HTTPS
            // (1FT2) is the default.
            FormDropdownField(
                stringResource(R.string.server_lab_masterdns_record_type),
                masterDnsRecordTypeLabel(uiState.mdnsRecordType),
                listOf("1FT2 (HTTPS)", "1F (SVCB)", "TXT"),
                { uiState.mdnsRecordType = masterDnsRecordTypeValue(it) }
            )
            FormTextField(
                label = stringResource(R.string.server_lab_masterdns_relay),
                value = uiState.mdnsRelay,
                onValueChange = { uiState.mdnsRelay = it },
                placeholder = stringResource(R.string.server_hint_masterdns_relay)
            )
            FormTextField(
                label = stringResource(R.string.server_lab_masterdns_resolvers),
                value = uiState.mdnsResolvers,
                onValueChange = { uiState.mdnsResolvers = it },
                placeholder = stringResource(R.string.server_hint_masterdns_resolvers)
            )
            // Optional per-entry tuning (fix25), same
            // key=value;... shape as the DNSTT tuning field.
            // Blank = core download defaults; the core clamps
            // values and ignores unknown keys.
            FormTextField(
                label = stringResource(R.string.server_lab_masterdns_tuning),
                value = uiState.mdnsTuning,
                onValueChange = { uiState.mdnsTuning = it },
                placeholder = stringResource(R.string.server_hint_masterdns_tuning)
            )
            // QUIC (UDP/443) over the UDP relay stalls on this
            // tunnel; blocking it forces TCP fallback (fix26).
            // On by default, including pre-fix26 entries.
            SettingsSwitchItem(
                title = stringResource(R.string.server_lab_masterdns_block_quic),
                summary = stringResource(R.string.server_desc_masterdns_block_quic),
                checked = uiState.mdnsBlockQuic,
                onCheckedChange = { uiState.mdnsBlockQuic = it }
            )
        }
    }
}

/** DATA_ENCRYPTION_METHOD id -> dropdown label (default ChaCha20). */
private fun masterDnsMethodLabel(method: Int): String = when (method) {
    AppConfig.MASTERDNS_METHOD_XOR -> "XOR"
    AppConfig.MASTERDNS_METHOD_AES128_GCM -> "AES-128-GCM"
    AppConfig.MASTERDNS_METHOD_AES192_GCM -> "AES-192-GCM"
    AppConfig.MASTERDNS_METHOD_AES256_GCM -> "AES-256-GCM"
    else -> "ChaCha20"
}

/** Dropdown label -> DATA_ENCRYPTION_METHOD id (default ChaCha20). */
private fun masterDnsMethodValue(label: String): Int = when (label) {
    "XOR" -> AppConfig.MASTERDNS_METHOD_XOR
    "AES-128-GCM" -> AppConfig.MASTERDNS_METHOD_AES128_GCM
    "AES-192-GCM" -> AppConfig.MASTERDNS_METHOD_AES192_GCM
    "AES-256-GCM" -> AppConfig.MASTERDNS_METHOD_AES256_GCM
    else -> AppConfig.MASTERDNS_METHOD_CHACHA20
}

/** Query record type -> dropdown label (default HTTPS/1FT2). */
private fun masterDnsRecordTypeLabel(recordType: Int): String = when (recordType) {
    AppConfig.MASTERDNS_RECORD_SVCB -> "1F (SVCB)"
    AppConfig.MASTERDNS_RECORD_TXT -> "TXT"
    else -> "1FT2 (HTTPS)"
}

/** Dropdown label -> query record type (default HTTPS/1FT2). */
private fun masterDnsRecordTypeValue(label: String): Int = when (label) {
    "1F (SVCB)" -> AppConfig.MASTERDNS_RECORD_SVCB
    "TXT" -> AppConfig.MASTERDNS_RECORD_TXT
    else -> AppConfig.MASTERDNS_RECORD_HTTPS
}
