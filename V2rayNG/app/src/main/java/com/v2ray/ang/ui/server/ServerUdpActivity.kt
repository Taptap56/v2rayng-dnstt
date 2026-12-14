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
                listOf("mKCP", "ZiVPN", "Hysteria", "TUIC", "Juicity", "WireGuard", "AmneziaWG", "OpenVPN"),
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
                AppConfig.UDP_ENGINE_WIREGUARD, AppConfig.UDP_ENGINE_AMNEZIAWG ->
                    WireguardFields(uiState, isAmnezia = uiState.udpEngine == AppConfig.UDP_ENGINE_AMNEZIAWG)
                AppConfig.UDP_ENGINE_TUIC, AppConfig.UDP_ENGINE_JUICITY,
                AppConfig.UDP_ENGINE_OPENVPN -> ParamsFields(uiState)
                else -> {
                    HysteriaFields(
                        uiState,
                        isZivpn = uiState.udpEngine == AppConfig.UDP_ENGINE_ZIVPN
                    )
                    // DNSTT under Hysteria (fix37
                    // udp-hysteria-dnstt): the SlowDNS section
                    // below the Hysteria fields, same fields as
                    // a VLESS SlowDNS entry. On = the Hysteria
                    // UDP packets ride wrapped (VLESS relay,
                    // XUDP over TCP) inside the DNSTT tunnel,
                    // so UDP can pass the DNS/edukasi path; the
                    // speed ceiling stays DNSTT's. Off = direct
                    // Hysteria, exactly as before.
                    DnsttFields(uiState)
                    if (uiState.dnsttEnabled) {
                        FormTextField(
                            stringResource(R.string.server_lab_udp_dnstt_relay_uuid),
                            uiState.udpDnsttRelayUuid,
                            { uiState.udpDnsttRelayUuid = it }
                        )
                        FormTextField(
                            stringResource(R.string.server_lab_udp_dnstt_relay_address),
                            uiState.udpDnsttRelayAddress,
                            { uiState.udpDnsttRelayAddress = it },
                            placeholder = stringResource(
                                R.string.server_hint_udp_dnstt_relay_address
                            )
                        )
                        FormTextField(
                            label = stringResource(
                                R.string.server_lab_udp_dnstt_relay_port
                            ),
                            value = uiState.udpDnsttRelayPort,
                            onValueChange = { uiState.udpDnsttRelayPort = it },
                            keyboardType = KeyboardType.Number,
                            placeholder = AppConfig.UDP_DNSTT_RELAY_DEFAULT_PORT
                                .toString()
                        )
                    }
                }
            }
        }
    }

    override fun validateProtocolConfig(config: ProfileItem): Boolean {
        // UUID (mKCP) / password (ZiVPN, Hysteria, TUIC,
        // Juicity) is required; WireGuard/AmneziaWG need keys,
        // OpenVPN carries its account in udpParams.
        val engine = config.udpEngineOrDefault()
        if (engine == AppConfig.UDP_ENGINE_WIREGUARD ||
            engine == AppConfig.UDP_ENGINE_AMNEZIAWG
        ) {
            if (config.secretKey.isNullOrBlank() || config.publicKey.isNullOrBlank()) {
                return false
            }
        } else if (engine != AppConfig.UDP_ENGINE_OPENVPN &&
            config.password.isNullOrBlank()
        ) {
            return false
        }
        config.udpEngine = config.udpEngineOrDefault()
        // DNSTT under Hysteria/ZiVPN needs the full stack:
        // NS + pubkey + inner VLESS relay UUID. Without them
        // the chain cannot be built, so refuse the save
        // instead of silently dialing direct.
        if (config.dnsttEnabled == true &&
            (engine == AppConfig.UDP_ENGINE_HYSTERIA ||
                engine == AppConfig.UDP_ENGINE_ZIVPN) &&
            !config.isUdpDnstt()
        ) {
            return false
        }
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
    private fun WireguardFields(state: ServerUiState, isAmnezia: Boolean) {
        FormTextField(stringResource(R.string.server_lab_secret_key), state.secretKey, { state.secretKey = it })
        FormTextField(stringResource(R.string.server_lab_public_key), state.publicKey, { state.publicKey = it })
        FormTextField(stringResource(R.string.server_lab_preshared_key), state.preSharedKey, { state.preSharedKey = it })
        FormTextField(stringResource(R.string.server_lab_local_address), state.localAddress, { state.localAddress = it })
        FormTextField(
            label = stringResource(R.string.server_lab_local_mtu),
            value = state.mtu,
            onValueChange = { state.mtu = it },
            keyboardType = KeyboardType.Number
        )
        if (isAmnezia) {
            FormTextField(
                stringResource(R.string.server_lab_udp_params),
                state.udpParams,
                { state.udpParams = it },
                placeholder = "jc=4;jmin=40;jmax=70;s1=0;s2=0;h1=1;h2=2;h3=3;h4=4"
            )
        }
    }

    @Composable
    private fun ParamsFields(state: ServerUiState) {
        FormTextField(
            label = stringResource(R.string.server_lab_id3),
            value = state.password,
            onValueChange = { state.password = it },
            isError = state.isPasswordError
        )
        FormTextField(stringResource(R.string.server_lab_sni), state.sni, { state.sni = it })
        FormTextField(
            stringResource(R.string.server_lab_pinned_ca256),
            state.pinnedCA256,
            { state.pinnedCA256 = it }
        )
        FormTextField(
            stringResource(R.string.server_lab_udp_params),
            state.udpParams,
            { state.udpParams = it },
            placeholder = "congestion=bbr;alpn=h3"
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
        // Xray 26.2.6+ removed allowInsecure: a self-signed
        // ZiVPN/Hysteria server must pin its certificate
        // fingerprint here (pinSHA256 in the udp:// link),
        // otherwise the core refuses the outbound and the
        // launcher shows the unencrypted-node warning.
        FormTextField(
            stringResource(R.string.server_lab_pinned_ca256),
            state.pinnedCA256,
            { state.pinnedCA256 = it }
        )
    }
}

/** Dropdown label -> stored engine value (default mKCP). */
internal fun udpEngineValue(label: String): String = when (label) {
    "ZiVPN" -> AppConfig.UDP_ENGINE_ZIVPN
    "Hysteria" -> AppConfig.UDP_ENGINE_HYSTERIA
    "TUIC" -> AppConfig.UDP_ENGINE_TUIC
    "Juicity" -> AppConfig.UDP_ENGINE_JUICITY
    "WireGuard" -> AppConfig.UDP_ENGINE_WIREGUARD
    "AmneziaWG" -> AppConfig.UDP_ENGINE_AMNEZIAWG
    "OpenVPN" -> AppConfig.UDP_ENGINE_OPENVPN
    else -> AppConfig.UDP_ENGINE_MKCP
}

/** Stored engine value -> dropdown label. */
internal fun udpEngineLabel(engine: String): String =
    when (AppConfig.udpEngineOrDefault(engine)) {
        AppConfig.UDP_ENGINE_ZIVPN -> "ZiVPN"
        AppConfig.UDP_ENGINE_HYSTERIA -> "Hysteria"
        AppConfig.UDP_ENGINE_TUIC -> "TUIC"
        AppConfig.UDP_ENGINE_JUICITY -> "Juicity"
        AppConfig.UDP_ENGINE_WIREGUARD -> "WireGuard"
        AppConfig.UDP_ENGINE_AMNEZIAWG -> "AmneziaWG"
        AppConfig.UDP_ENGINE_OPENVPN -> "OpenVPN"
        else -> "mKCP"
    }
