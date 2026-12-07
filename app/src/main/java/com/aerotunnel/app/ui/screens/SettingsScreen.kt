package com.aerotunnel.app.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.aerotunnel.app.ui.components.AeroGlassCard
import com.aerotunnel.app.ui.components.AeroGlossyPill
import com.aerotunnel.app.ui.theme.AeroBorderBright
import com.aerotunnel.app.ui.theme.AeroCyanEnd
import com.aerotunnel.app.ui.theme.AeroCyanStart
import com.aerotunnel.app.ui.theme.AeroGreenStart
import com.aerotunnel.app.ui.theme.AeroTerminalGreen
import com.aerotunnel.app.ui.theme.AeroTextPrimary
import com.aerotunnel.app.ui.theme.AeroTextSecondary
@Composable
fun SettingsScreen(
    activeEcosystem: String,
    autoReconnect: Boolean,
    customDns: Boolean,
    udpForwarding: Boolean,
    wakeLock: Boolean,
    dnsPrimary: String = "1.1.1.1",
    dnsSecondary: String = "1.0.0.1",
    isLocked: Boolean = false,
    isImportedLocked: Boolean = false,
    lockPayload: Boolean = false,
    lockServer: Boolean = false,
    lockProxy: Boolean = false,
    lockSni: Boolean = false,
    expiryDate: String = "",
    authorNote: String = "",
    bypassLan: Boolean = true,
    enableIpv6: Boolean = false,
    enableTlsFragment: Boolean = false,
    dnsMode: String = "UDP",
    mtu: Int = 1400,
    splitTunnelMode: String = "ALL",
    splitTunnelPackages: List<String> = emptyList(),
    installedApps: List<InstalledAppItem> = emptyList(),
    onToggleAutoReconnect: (Boolean) -> Unit,
    onToggleCustomDns: (Boolean) -> Unit,
    onToggleUdpForwarding: (Boolean) -> Unit,
    onToggleWakeLock: (Boolean) -> Unit,
    onToggleBypassLan: (Boolean) -> Unit = {},
    onToggleIpv6: (Boolean) -> Unit = {},
    onToggleTlsFragment: (Boolean) -> Unit = {},
    onChangeDnsMode: (String) -> Unit = {},
    onChangeMtu: (Int) -> Unit = {},
    onChangeSplitTunnelMode: (String) -> Unit = {},
    onToggleSplitTunnelPackage: (String) -> Unit = {},
    onRefreshApps: () -> Unit = {},
    onToggleLockProfile: (Boolean) -> Unit = {},
    onToggleGranularLock: (String, Boolean) -> Unit = { _, _ -> },
    onExpiryDateChange: (String) -> Unit = {},
    onAuthorNoteChange: (String) -> Unit = {},
    onExportArg: () -> Unit,
    onImportArg: () -> Unit,
    onExportArgFile: (() -> Unit)? = null,
    onImportArgFile: (() -> Unit)? = null,
    onResetLockedProfile: () -> Unit = {},
    onClearKnownSshHosts: () -> Unit = {},
    onOpenEcosystems: () -> Unit,
    modifier: Modifier = Modifier
) {
    var showSplitAppsDialog by remember { mutableStateOf(false) }
    var settingsSection by remember { mutableStateOf("RED") }

    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        // Sub-menú limpio de Ajustes (3 categorías claras)
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            listOf(
                "RED" to "CONEXIÓN Y RED",
                "APPS" to "SPLIT APPS",
                "ARG" to "PERFILES .ARG"
            ).forEach { (secId, label) ->
                val active = settingsSection == secId
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .clip(RoundedCornerShape(50))
                        .background(if (active) Color(0x7700F0FF) else Color(0x44001E3C))
                        .border(
                            1.2.dp,
                            if (active) AeroCyanEnd else AeroBorderBright.copy(alpha = 0.45f),
                            RoundedCornerShape(50)
                        )
                        .clickable { settingsSection = secId }
                        .padding(vertical = 8.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = label,
                        color = if (active) Color.White else AeroTextSecondary,
                        fontSize = 10.sp,
                        fontWeight = FontWeight.ExtraBold,
                        maxLines = 1
                    )
                }
            }
        }

        if (settingsSection == "RED") {
            AeroGlassCard(
                modifier = Modifier.fillMaxWidth(),
                cornerRadius = 20.dp,
                onClick = onOpenEcosystems
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "ECOSISTEMA ACTIVO",
                            color = AeroTextPrimary,
                            fontWeight = FontWeight.ExtraBold,
                            fontSize = 14.sp
                        )
                        Text(
                            text = "Modo seleccionado: $activeEcosystem",
                            color = AeroCyanEnd,
                            fontSize = 12.sp
                        )
                    }
                    AeroGlossyPill(
                        text = "CAMBIAR",
                        onClick = onOpenEcosystems
                    )
                }
            }

            // DNS Mode (UDP / DoH) y MTU
            AeroGlassCard(
                modifier = Modifier.fillMaxWidth(),
                cornerRadius = 20.dp,
                contentPadding = PaddingValues(14.dp)
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        text = "MODO DNS & MTU DE INTERFAZ TUN",
                        color = AeroTextPrimary,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.ExtraBold
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        listOf("UDP" to "DNS UDP (:53)", "DOH" to "DNS-over-HTTPS (DoH)").forEach { (id, label) ->
                            val active = dnsMode.equals(id, ignoreCase = true)
                            Box(
                                modifier = Modifier
                                    .weight(1f)
                                    .clip(RoundedCornerShape(50))
                                    .background(if (active) Color(0x665CE614) else Color(0x44001E3C))
                                    .border(1.dp, if (active) AeroGreenStart else AeroBorderBright, RoundedCornerShape(50))
                                    .clickable { onChangeDnsMode(id) }
                                    .padding(vertical = 6.dp),
                                contentAlignment = Alignment.Center
                            ) {
                                Text(
                                    text = label,
                                    color = AeroTextPrimary,
                                    fontSize = 10.5.sp,
                                    fontWeight = FontWeight.Bold
                                )
                            }
                        }
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        listOf(1280, 1400, 1420, 1500).forEach { mtuOpt ->
                            val active = mtu == mtuOpt
                            Box(
                                modifier = Modifier
                                    .weight(1f)
                                    .clip(RoundedCornerShape(50))
                                    .background(if (active) Color(0x6600F0FF) else Color(0x44001E3C))
                                    .border(1.dp, if (active) AeroCyanEnd else AeroBorderBright, RoundedCornerShape(50))
                                    .clickable { onChangeMtu(mtuOpt) }
                                    .padding(vertical = 5.dp),
                                contentAlignment = Alignment.Center
                            ) {
                                Text(
                                    text = "MTU $mtuOpt",
                                    color = AeroTextPrimary,
                                    fontSize = 10.sp,
                                    fontWeight = FontWeight.Bold
                                )
                            }
                        }
                    }
                }
            }

            AeroSettingToggleCard(
                title = "Auto-Reconexión Inteligente",
                subtitle = "Reconstruye automáticamente SSH/Xray con backoff exponencial al cambiar o perder la red",
                checked = autoReconnect,
                onCheckedChange = onToggleAutoReconnect
            )
            AeroSettingToggleCard(
                title = "DNS Cloud Aero ($dnsPrimary / $dnsSecondary)",
                subtitle = "Evitar bloqueo de resolución DNS del operador",
                checked = customDns,
                onCheckedChange = onToggleCustomDns
            )
            AeroSettingToggleCard(
                title = "Bypass LAN / Red Local",
                subtitle = "Tráfico privado LAN (RFC 1918) directo desde tun0 sin pasar por proxy remoto",
                checked = bypassLan,
                onCheckedChange = onToggleBypassLan
            )
            AeroSettingToggleCard(
                title = "Enrutamiento IPv6 en Túnel",
                subtitle = "Agregar ruta ::/0 al TUN (desactivar si tu servidor es solo IPv4)",
                checked = enableIpv6,
                onCheckedChange = onToggleIpv6
            )
            AeroSettingToggleCard(
                title = "Fragmentación TLS (Anti-DPI)",
                subtitle = "Divide ClientHello TLS en fragmentos 10-20B vía dialerProxy",
                checked = enableTlsFragment,
                onCheckedChange = onToggleTlsFragment
            )
            AeroSettingToggleCard(
                title = "Reenvío UDP (BadVPN / Udpgw)",
                subtitle = "No disponible aún en el motor SSH (Xray ya soporta UDP en protocolos nativos)",
                checked = false,
                enabled = false,
                onCheckedChange = {}
            )
            AeroSettingToggleCard(
                title = "Modo CPU WakeLock",
                subtitle = "Mantener el túnel activo con pantalla apagada",
                checked = wakeLock,
                onCheckedChange = onToggleWakeLock
            )
            AeroGlassCard(
                modifier = Modifier.fillMaxWidth(),
                cornerRadius = 20.dp,
                onClick = onClearKnownSshHosts
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "HUELLAS SSH CONOCIDAS (TOFU)",
                            color = AeroTextPrimary,
                            fontWeight = FontWeight.Bold,
                            fontSize = 13.5.sp
                        )
                        Spacer(modifier = Modifier.height(2.dp))
                        Text(
                            text = "Borrar huellas guardadas si reinstalaste o rotaste tu servidor SSH",
                            color = AeroTextSecondary,
                            fontSize = 10.5.sp
                        )
                    }
                    AeroGlossyPill(
                        text = "LIMPIAR",
                        onClick = onClearKnownSshHosts
                    )
                }
            }
        } else if (settingsSection == "APPS") {
            // Split Tunneling / Filtro de Apps (HTTP Custom / HTTP Injector)
            AeroGlassCard(
                modifier = Modifier.fillMaxWidth(),
                cornerRadius = 20.dp,
                contentPadding = PaddingValues(14.dp)
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = "SPLIT TUNNELING (FILTRO DE APPS)",
                            color = AeroTextPrimary,
                            fontWeight = FontWeight.ExtraBold,
                            fontSize = 13.sp
                        )
                        Text(
                            text = "${splitTunnelPackages.size} apps",
                            color = AeroCyanEnd,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.Bold
                        )
                    }
                    Text(
                        text = "Elige si todas las apps pasan por el túnel VPN, si excluyes algunas (ej. bancos), o si solo las seleccionadas usan VPN.",
                        color = AeroTextSecondary,
                        fontSize = 11.sp,
                        lineHeight = 15.sp
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        listOf(
                            "ALL" to "TODAS",
                            "BYPASS_SELECTED" to "EXCLUIR",
                            "ONLY_SELECTED" to "SOLO APPS"
                        ).forEach { (id, label) ->
                            val active = splitTunnelMode == id
                            Box(
                                modifier = Modifier
                                    .weight(1f)
                                    .clip(RoundedCornerShape(50))
                                    .background(if (active) Color(0x6600F0FF) else Color(0x44001E3C))
                                    .border(
                                        1.dp,
                                        if (active) AeroCyanEnd else AeroBorderBright.copy(alpha = 0.5f),
                                        RoundedCornerShape(50)
                                    )
                                    .clickable { onChangeSplitTunnelMode(id) }
                                    .padding(vertical = 7.dp),
                                contentAlignment = Alignment.Center
                            ) {
                                Text(
                                    text = label,
                                    color = AeroTextPrimary,
                                    fontSize = 10.5.sp,
                                    fontWeight = FontWeight.Bold
                                )
                            }
                        }
                    }
                    if (splitTunnelMode != "ALL") {
                        AeroGlossyPill(
                            text = "ELEGIR APPS (${splitTunnelPackages.size})",
                            isGreen = true,
                            onClick = {
                                onRefreshApps()
                                showSplitAppsDialog = true
                            },
                            modifier = Modifier.fillMaxWidth()
                        )
                    }
                }
            }
        } else {
            // Perfil .ARG v6 PBKDF2 + AES-256-GCM
            val readOnlyLocked = isImportedLocked
            if (readOnlyLocked) {
                AeroGlassCard(
                    modifier = Modifier.fillMaxWidth(),
                    cornerRadius = 18.dp,
                    contentPadding = PaddingValues(12.dp)
                ) {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(
                            text = "PERFIL .ARG BLOQUEADO POR EL AUTOR",
                            color = AeroCyanEnd,
                            fontSize = 11.5.sp,
                            fontWeight = FontWeight.ExtraBold
                        )
                        Text(
                            text = "Los candados de Payload, Servidor, Proxy y SNI están protegidos en modo solo lectura. Importa otro perfil o restablece tus ajustes para desbloquear.",
                            color = AeroTextSecondary,
                            fontSize = 11.sp
                        )
                        AeroGlossyPill(
                            text = "RESTABLECER Y DESBLOQUEAR PERFIL",
                            isGreen = false,
                            onClick = onResetLockedProfile,
                            modifier = Modifier.fillMaxWidth()
                        )
                    }
                }
            } else {
                AeroSettingToggleCard(
                    title = "Bloquear Perfil .ARG v6 (PBKDF2 + AES-256-GCM)",
                    subtitle = "Cifra Payload, Servidor, Proxy y SNI con contraseña al exportar (.arg v6)",
                    checked = isLocked,
                    onCheckedChange = onToggleLockProfile
                )
                AeroGlassCard(
                    modifier = Modifier.fillMaxWidth(),
                    cornerRadius = 18.dp,
                    contentPadding = PaddingValues(12.dp)
                ) {
                    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text(
                            text = "CANDADOS GRANULARES & CADUCIDAD .ARG",
                            color = AeroCyanEnd,
                            fontSize = 11.5.sp,
                            fontWeight = FontWeight.ExtraBold
                        )
                        AeroCheckboxRow("Bloquear Payload", lockPayload) { onToggleGranularLock("payload", it) }
                        AeroCheckboxRow("Bloquear Servidor / Credenciales", lockServer) { onToggleGranularLock("server", it) }
                        AeroCheckboxRow("Bloquear Proxy Remoto", lockProxy) { onToggleGranularLock("proxy", it) }
                        AeroCheckboxRow("Bloquear SNI / BugHost", lockSni) { onToggleGranularLock("sni", it) }

                        AeroSmallInputBox(
                            value = expiryDate,
                            onValueChange = onExpiryDateChange,
                            placeholder = "Fecha expiración (YYYY-MM-DD, opcional)"
                        )
                        AeroSmallInputBox(
                            value = authorNote,
                            onValueChange = onAuthorNoteChange,
                            placeholder = "Nota de autor del perfil .arg (opcional)"
                        )
                    }
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                AeroGlossyPill(
                    text = "EXPORTAR .ARG",
                    isGreen = true,
                    onClick = onExportArg,
                    modifier = Modifier.weight(1f)
                )
                AeroGlossyPill(
                    text = "IMPORTAR .ARG",
                    isGreen = false,
                    onClick = onImportArg,
                    modifier = Modifier.weight(1f)
                )
            }

            if (onExportArgFile != null && onImportArgFile != null) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    AeroGlassCard(
                        modifier = Modifier.weight(1f),
                        cornerRadius = 20.dp,
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 10.dp),
                        onClick = onExportArgFile
                    ) {
                        Text(
                            text = "GUARDAR ARCHIVO .ARG",
                            color = AeroCyanEnd,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.ExtraBold,
                            textAlign = TextAlign.Center,
                            modifier = Modifier.fillMaxWidth()
                        )
                    }
                    AeroGlassCard(
                        modifier = Modifier.weight(1f),
                        cornerRadius = 20.dp,
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 10.dp),
                        onClick = onImportArgFile
                    ) {
                        Text(
                            text = "ABRIR ARCHIVO .ARG",
                            color = AeroTextPrimary,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.ExtraBold,
                            textAlign = TextAlign.Center,
                            modifier = Modifier.fillMaxWidth()
                        )
                    }
                }
            }
        }
    }

    if (showSplitAppsDialog) {
        AeroInstalledAppsPickerDialog(
            title = if (splitTunnelMode == "BYPASS_SELECTED") "APPS QUE NO USAN VPN" else "APPS PERMITIDAS EN VPN",
            installedApps = installedApps,
            selectedPackages = splitTunnelPackages.toSet(),
            multiSelect = true,
            onTogglePackage = onToggleSplitTunnelPackage,
            onDismiss = { showSplitAppsDialog = false }
        )
    }
}

@Composable
private fun AeroSmallInputBox(
    value: String,
    onValueChange: (String) -> Unit,
    placeholder: String
) {
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .height(38.dp)
            .clip(RoundedCornerShape(50))
            .background(Color(0x66011C38))
            .border(1.dp, AeroBorderBright, RoundedCornerShape(50))
            .padding(horizontal = 14.dp),
        contentAlignment = Alignment.CenterStart
    ) {
        BasicTextField(
            value = value,
            onValueChange = onValueChange,
            singleLine = true,
            cursorBrush = SolidColor(AeroCyanEnd),
            textStyle = TextStyle(color = AeroTextPrimary, fontSize = 12.sp),
            modifier = Modifier.fillMaxWidth(),
            decorationBox = { inner ->
                if (value.isEmpty()) {
                    Text(text = placeholder, color = AeroTextSecondary, fontSize = 11.5.sp)
                }
                inner()
            }
        )
    }
}

@Composable
private fun AeroSettingToggleCard(
    title: String,
    subtitle: String,
    checked: Boolean,
    enabled: Boolean = true,
    onCheckedChange: (Boolean) -> Unit
) {
    AeroGlassCard(
        modifier = Modifier.fillMaxWidth(),
        cornerRadius = 20.dp,
        onClick = if (enabled) ({ onCheckedChange(!checked) }) else null
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = title,
                    color = if (enabled) AeroTextPrimary else AeroTextSecondary,
                    fontWeight = FontWeight.Bold,
                    fontSize = 13.5.sp
                )
                Spacer(modifier = Modifier.height(2.dp))
                Text(
                    text = subtitle,
                    color = AeroTextSecondary,
                    fontSize = 10.5.sp
                )
            }
            Spacer(modifier = Modifier.width(8.dp))
            Switch(
                checked = checked,
                enabled = enabled,
                onCheckedChange = if (enabled) onCheckedChange else null,
                colors = SwitchDefaults.colors(
                    checkedThumbColor = Color.White,
                    checkedTrackColor = AeroCyanStart,
                    uncheckedThumbColor = AeroTextSecondary,
                    uncheckedTrackColor = Color(0x66002244)
                )
            )
        }
    }
}
