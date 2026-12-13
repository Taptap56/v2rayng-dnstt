package com.v2ray.ang.ui.server

import androidx.compose.runtime.Composable
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.KeyboardType
import com.v2ray.ang.AppConfig
import com.v2ray.ang.R
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.ui.compose.FormDropdownField
import com.v2ray.ang.ui.compose.FormTextField
import com.v2ray.ang.ui.compose.SettingsSwitchItem

/**
 * TaptapDNS server editor. The entry is a first-class Xray
 * outbound (protocol "taptapdns" in the forked core): the core
 * tunnels through DNS queries for the entry's domain, sent to
 * the entry's resolvers and encrypted with the entry's key. The
 * domain is mirrored into the profile's server field (port 53)
 * by ServerUiState, so there are no address/port fields here.
 */
class ServerTaptapDnsActivity : BaseServerActivity() {

    override val serverConfigType: EConfigType = EConfigType.TAPTAPDNS

    override fun validateCommonConfig(state: ServerUiState, config: ProfileItem): Boolean {
        // The key is the credential; the shared password check in
        // BaseServerActivity does not apply (password stays null).
        // Method NONE needs no key.
        val keyErr = config.mdnsMethod != AppConfig.TAPTAPDNS_METHOD_NONE &&
            config.mdnsKey.isNullOrBlank()
        state.isPasswordError = keyErr
        return !keyErr
    }

    override fun validateProtocolConfig(config: ProfileItem): Boolean =
        config.isTaptapDnsValid()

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
            title = stringResource(R.string.server_lab_taptapdns),
            onSaveClick = { saveServer(uiState) }
        ) {
            FormTextField(
                label = stringResource(R.string.server_lab_remarks),
                value = uiState.remarks,
                onValueChange = { uiState.remarks = it },
                isError = uiState.isRemarksError
            )
            FormTextField(
                label = stringResource(R.string.server_lab_taptapdns_domain),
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
                label = stringResource(R.string.server_lab_taptapdns_key),
                value = uiState.mdnsKey,
                onValueChange = { uiState.mdnsKey = it },
                isError = uiState.isPasswordError
            )
            // Encryption method labels are protocol names, so they
            // are not localized (same as the SSH layer chips). The
            // values are the encryption method ids (0=NONE..5).
            FormDropdownField(
                stringResource(R.string.server_lab_taptapdns_method),
                taptapDnsMethodLabel(uiState.mdnsMethod),
                listOf("ChaCha20", "AES-128-GCM", "AES-192-GCM", "AES-256-GCM", "XOR", "NONE"),
                { uiState.mdnsMethod = taptapDnsMethodValue(it) }
            )
            // Record type labels are protocol names, not
            // localized (same as the method dropdown above).
            // TXT is filtered by some operators, so TH (HTTPS,
            // stored 65, formerly "1FT2") is the default.
            FormDropdownField(
                stringResource(R.string.server_lab_taptapdns_record_type),
                taptapDnsRecordTypeLabel(uiState.mdnsRecordType),
                listOf("TH (HTTPS)", "TS (SVCB)", "TXT"),
                { uiState.mdnsRecordType = taptapDnsRecordTypeValue(it) }
            )
            FormTextField(
                label = stringResource(R.string.server_lab_taptapdns_relay),
                value = uiState.mdnsRelay,
                onValueChange = { uiState.mdnsRelay = it },
                placeholder = stringResource(R.string.server_hint_taptapdns_relay)
            )
            FormTextField(
                label = stringResource(R.string.server_lab_taptapdns_resolvers),
                value = uiState.mdnsResolvers,
                onValueChange = { uiState.mdnsResolvers = it },
                placeholder = stringResource(R.string.server_hint_taptapdns_resolvers)
            )
            // Common tuning keys as separate fields, like the
            // DNSTT KCP window field. They are stored inside
            // the tuning string below (window/interval/resend/
            // downmtu/upmtu/workers); blank = core default,
            // shown as the placeholder.
            FormTextField(
                label = stringResource(R.string.server_lab_taptapdns_kcp_window),
                value = uiState.mdnsKcpWindow,
                onValueChange = { uiState.mdnsKcpWindow = it },
                keyboardType = KeyboardType.Number,
                placeholder = stringResource(R.string.server_hint_taptapdns_kcp_window)
            )
            FormTextField(
                label = stringResource(R.string.server_lab_taptapdns_kcp_interval),
                value = uiState.mdnsKcpInterval,
                onValueChange = { uiState.mdnsKcpInterval = it },
                keyboardType = KeyboardType.Number,
                placeholder = stringResource(R.string.server_hint_taptapdns_kcp_interval)
            )
            FormTextField(
                label = stringResource(R.string.server_lab_taptapdns_kcp_resend),
                value = uiState.mdnsKcpResend,
                onValueChange = { uiState.mdnsKcpResend = it },
                keyboardType = KeyboardType.Number,
                placeholder = stringResource(R.string.server_hint_taptapdns_kcp_resend)
            )
            FormTextField(
                label = stringResource(R.string.server_lab_taptapdns_down_mtu),
                value = uiState.mdnsDownMtu,
                onValueChange = { uiState.mdnsDownMtu = it },
                keyboardType = KeyboardType.Number,
                placeholder = stringResource(R.string.server_hint_taptapdns_down_mtu)
            )
            FormTextField(
                label = stringResource(R.string.server_lab_taptapdns_up_mtu),
                value = uiState.mdnsUpMtu,
                onValueChange = { uiState.mdnsUpMtu = it },
                keyboardType = KeyboardType.Number,
                placeholder = stringResource(R.string.server_hint_taptapdns_up_mtu)
            )
            FormTextField(
                label = stringResource(R.string.server_lab_taptapdns_workers),
                value = uiState.mdnsWorkers,
                onValueChange = { uiState.mdnsWorkers = it },
                keyboardType = KeyboardType.Number,
                placeholder = stringResource(R.string.server_hint_taptapdns_workers)
            )
            // Optional per-entry tuning, same
            // key=value;... shape as the DNSTT tuning field.
            // Blank = core defaults; the core clamps
            // values and ignores unknown keys. The fields
            // above win over the same keys typed here.
            FormTextField(
                label = stringResource(R.string.server_lab_taptapdns_tuning),
                value = uiState.mdnsTuning,
                onValueChange = { uiState.mdnsTuning = it },
                placeholder = stringResource(R.string.server_hint_taptapdns_tuning)
            )
            // QUIC (UDP/443) over the UDP relay stalls on this
            // tunnel; blocking it forces TCP fallback (fix26).
            // On by default, including older entries.
            SettingsSwitchItem(
                title = stringResource(R.string.server_lab_taptapdns_block_quic),
                summary = stringResource(R.string.server_desc_taptapdns_block_quic),
                checked = uiState.mdnsBlockQuic,
                onCheckedChange = { uiState.mdnsBlockQuic = it }
            )
        }
    }
}

/** Encryption method id -> dropdown label (default ChaCha20). */
private fun taptapDnsMethodLabel(method: Int): String = when (method) {
    AppConfig.TAPTAPDNS_METHOD_NONE -> "NONE"
    AppConfig.TAPTAPDNS_METHOD_XOR -> "XOR"
    AppConfig.TAPTAPDNS_METHOD_AES128_GCM -> "AES-128-GCM"
    AppConfig.TAPTAPDNS_METHOD_AES192_GCM -> "AES-192-GCM"
    AppConfig.TAPTAPDNS_METHOD_AES256_GCM -> "AES-256-GCM"
    else -> "ChaCha20"
}

/** Dropdown label -> encryption method id (default ChaCha20). */
private fun taptapDnsMethodValue(label: String): Int = when (label) {
    "NONE" -> AppConfig.TAPTAPDNS_METHOD_NONE
    "XOR" -> AppConfig.TAPTAPDNS_METHOD_XOR
    "AES-128-GCM" -> AppConfig.TAPTAPDNS_METHOD_AES128_GCM
    "AES-192-GCM" -> AppConfig.TAPTAPDNS_METHOD_AES192_GCM
    "AES-256-GCM" -> AppConfig.TAPTAPDNS_METHOD_AES256_GCM
    else -> AppConfig.TAPTAPDNS_METHOD_CHACHA20
}

/** Query record type -> dropdown label (default TH/HTTPS). */
private fun taptapDnsRecordTypeLabel(recordType: Int): String = when (recordType) {
    AppConfig.TAPTAPDNS_RECORD_SVCB -> "TS (SVCB)"
    AppConfig.TAPTAPDNS_RECORD_TXT -> "TXT"
    else -> "TH (HTTPS)"
}

/** Dropdown label -> query record type (default TH/HTTPS).
 * The old 1F/1FT2 labels stay accepted (fix40 rename). */
private fun taptapDnsRecordTypeValue(label: String): Int = when (label) {
    "TS (SVCB)", "1F (SVCB)", "TS", "1F" -> AppConfig.TAPTAPDNS_RECORD_SVCB
    "TXT" -> AppConfig.TAPTAPDNS_RECORD_TXT
    else -> AppConfig.TAPTAPDNS_RECORD_HTTPS
}
