package com.v2ray.ang.ui.server

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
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
 * Udp server editor: one standalone UDP entry, engine picked
 * inside it (dropdown Mesin) instead of a chip inside VLESS.
 * - mKCP: VLESS over mKCP (UDP Custom style), UUID + seed /
 *   mtu / tti / header, no TLS.
 * - ZiVPN: ZiVPN-style Hysteria2 — password + salamander obfs
 *   + port-hopping range. ZiVPN is a Hysteria2 derivative, so
 *   the wire is the same hysteria outbound as Hysteria; only
 *   the label and defaults differ.
 * - Hysteria: Hysteria2, password + obfs / mport / bandwidth /
 *   SNI / insecure.
 * Fields for the other engines stay stored (hidden), so
 * switching engine back loses nothing.
 */
class ServerUdpActivity : BaseServerActivity() {

    override val serverConfigType: EConfigType = EConfigType.UDP

    @Composable
    override fun ScreenContent() {
        val uiState = rememberSaveable(saver = ServerUiState.Saver) {
            ServerUiState.from(
                initialConfig = initialConfig
            )
        }.apply {
            configType = EConfigType.UDP
        }
        val fieldOptions = rememberFieldOptions()

        ServerEditorScaffold(
            title = "Udp",
            onSaveClick = { saveServer(uiState) }
        ) {
            CommonBasicFields(uiState)
            // Engine labels are protocol names, so they are not
            // localized (same as the TaptapDNS method dropdown).
            FormDropdownField(
                stringResource(R.string.server_lab_udp_engine),
                udpEngineLabel(uiState.udpEngine),
                listOf("mKCP", "ZiVPN", "Hysteria"),
                { label ->
                    uiState.udpEngine = udpEngineValue(label)
                    // ZiVPN gaya: port-hopping range prefilled
                    // when empty; fully editable afterwards.
                    if (uiState.udpEngine == AppConfig.UDP_ENGINE_ZIVPN &&
                        uiState.portHopping.isBlank()
                    ) {
                        uiState.portHopping = AppConfig.UDP_ZIVPN_DEFAULT_MPORT
                    }
                    if (uiState.udpEngine == AppConfig.UDP_ENGINE_MKCP) {
                        if (uiState.kcpMtu.isBlank()) {
                            uiState.kcpMtu = AppConfig.UDP_MKCP_DEFAULT_MTU.toString()
                        }
                        if (uiState.kcpTti.isBlank()) {
                            uiState.kcpTti = AppConfig.UDP_MKCP_DEFAULT_TTI.toString()
                        }
                    }
                }
            )
            when (AppConfig.udpEngineOrDefault(uiState.udpEngine)) {
                AppConfig.UDP_ENGINE_MKCP -> MkcpFields(uiState, fieldOptions)
                else -> HysteriaFields(
                    uiState,
                    isZivpn = uiState.udpEngine == AppConfig.UDP_ENGINE_ZIVPN
                )
            }
        }
    }

    override fun validateProtocolConfig(config: ProfileItem): Boolean {
        // UUID (mKCP) / password (ZiVPN, Hysteria) is required;
        // BaseServerActivity flags the field, this is the gate.
        if (config.password.isNullOrBlank()) {
            return false
        }
        config.udpEngine = config.udpEngineOrDefault()
        return true
    }

    @Composable
    private fun MkcpFields(state: ServerUiState, fieldOptions: FieldOptions) {
        FormTextField(
            label = stringResource(R.string.server_lab_udp_uuid),
            value = state.password,
            onValueChange = { state.password = it },
            isError = state.isPasswordError
        )
        FormTextField(
            stringResource(R.string.server_lab_path_kcp),
            state.seed,
            { state.seed = it }
        )
        FormTextField(
            label = stringResource(R.string.server_lab_kcp_mtu),
            value = state.kcpMtu,
            onValueChange = { state.kcpMtu = it },
            keyboardType = KeyboardType.Number
        )
        FormTextField(
            label = stringResource(R.string.server_lab_kcp_tti),
            value = state.kcpTti,
            onValueChange = { state.kcpTti = it },
            keyboardType = KeyboardType.Number
        )
        FormDropdownField(
            stringResource(R.string.server_lab_head_type),
            state.headerType.ifBlank { "none" },
            fieldOptions.kcpHeaderOptions,
            { state.headerType = it }
        )
    }

    @Composable
    private fun HysteriaFields(state: ServerUiState, isZivpn: Boolean) {
        if (isZivpn) {
            Text(
                text = stringResource(R.string.server_lab_udp_zivpn_note),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
        FormTextField(
            label = stringResource(R.string.server_lab_id3),
            value = state.password,
            onValueChange = { state.password = it },
            isError = state.isPasswordError
        )
        FormTextField(
            stringResource(R.string.server_obfs_password),
            state.obfsPassword,
            { state.obfsPassword = it }
        )
        FormTextField(
            stringResource(R.string.server_lab_port_hop),
            state.portHopping,
            { state.portHopping = it }
        )
        FormTextField(
            stringResource(R.string.server_lab_port_hop_interval),
            state.portHoppingInterval,
            { state.portHoppingInterval = it },
            keyboardType = KeyboardType.Number
        )
        FormTextField(
            label = stringResource(R.string.server_lab_bandwidth_down),
            value = state.bandwidthDown,
            onValueChange = { state.bandwidthDown = it },
            placeholder = "100 mbps"
        )
        FormTextField(
            label = stringResource(R.string.server_lab_bandwidth_up),
            value = state.bandwidthUp,
            onValueChange = { state.bandwidthUp = it },
            placeholder = "100 mbps"
        )
        SettingsSwitchItem(
            title = stringResource(R.string.server_lab_allow_insecure),
            checked = state.allowInsecure,
            onCheckedChange = { state.allowInsecure = it }
        )
        FormTextField(
            stringResource(R.string.server_lab_sni),
            state.sni,
            { state.sni = it }
        )
    }
}

/** Dropdown label -> stored engine value (default mKCP). */
internal fun udpEngineValue(label: String): String = when (label) {
    "ZiVPN" -> AppConfig.UDP_ENGINE_ZIVPN
    "Hysteria" -> AppConfig.UDP_ENGINE_HYSTERIA
    else -> AppConfig.UDP_ENGINE_MKCP
}

/** Stored engine value -> dropdown label. */
internal fun udpEngineLabel(engine: String): String =
    when (AppConfig.udpEngineOrDefault(engine)) {
        AppConfig.UDP_ENGINE_ZIVPN -> "ZiVPN"
        AppConfig.UDP_ENGINE_HYSTERIA -> "Hysteria"
        else -> "mKCP"
    }
