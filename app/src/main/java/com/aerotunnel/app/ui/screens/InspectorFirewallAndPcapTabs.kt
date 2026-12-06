package com.aerotunnel.app.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.widget.Toast
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import com.aerotunnel.app.data.FirewallRule
import com.aerotunnel.app.data.FirewallRuleType
import com.aerotunnel.app.inspector.TrafficSummary
import com.aerotunnel.app.network.NetworkTools
import com.aerotunnel.app.ui.components.AeroGlassCard
import com.aerotunnel.app.ui.components.AeroGlossyPill
import com.aerotunnel.app.ui.theme.AeroBorderBright
import com.aerotunnel.app.ui.theme.AeroCyanEnd
import com.aerotunnel.app.ui.theme.AeroCyanStart
import com.aerotunnel.app.ui.theme.AeroGreenStart
import com.aerotunnel.app.ui.theme.AeroOceanDeep
import com.aerotunnel.app.ui.theme.AeroTerminalGreen
import com.aerotunnel.app.ui.theme.AeroTextPrimary
import com.aerotunnel.app.ui.theme.AeroTextSecondary
import java.util.Locale
@Composable
internal fun FirewallSubTabContent(
    firewallEnabled: Boolean,
    adBlockEnabled: Boolean,
    rules: List<FirewallRule>,
    installedApps: List<InstalledAppItem>,
    onToggleFirewall: (Boolean) -> Unit,
    onToggleAdBlock: (Boolean) -> Unit,
    onAddRule: (FirewallRuleType, String, String) -> Unit,
    onToggleRule: (String) -> Unit,
    onDeleteRule: (String) -> Unit,
    onRefreshApps: () -> Unit,
    modifier: Modifier = Modifier
) {
    var newType by remember { mutableStateOf(FirewallRuleType.DOMAIN) }
    var newValue by remember { mutableStateOf("") }
    var showAppPicker by remember { mutableStateOf(false) }

    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        FirewallToggleRowCard(
            title = "Firewall Activo (Apps / Dominios / IP)",
            subtitle = "Bloquea conexiones en el puente TUN y reglas blackhole de Xray",
            checked = firewallEnabled,
            onCheckedChange = onToggleFirewall
        )
        FirewallToggleRowCard(
            title = "Bloqueador de Ads & Trackers",
            subtitle = "Bloquea ~50 dominios de telemetría y anuncios móviles",
            checked = adBlockEnabled,
            onCheckedChange = onToggleAdBlock
        )
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            AeroGlassCard(
                modifier = Modifier.fillMaxWidth(),
                cornerRadius = 14.dp,
                contentPadding = PaddingValues(10.dp)
            ) {
                Text(
                    text = "Aviso Android 8/9: la atribución por UID usa respaldo /proc/net; algunas ROMs restringen lectura y el Firewall por app requiere Android 10+.",
                    color = Color(0xFFFFD54F),
                    fontSize = 10.sp
                )
            }
        }

        AeroGlassCard(
            modifier = Modifier.fillMaxWidth(),
            cornerRadius = 18.dp,
            contentPadding = PaddingValues(12.dp)
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = "NUEVA REGLA DE BLOQUEO",
                    color = AeroCyanEnd,
                    fontSize = 11.5.sp,
                    fontWeight = FontWeight.ExtraBold
                )
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    FirewallRuleType.entries.forEach { t ->
                        val active = newType == t
                        Box(
                            modifier = Modifier
                                .clip(RoundedCornerShape(50))
                                .background(if (active) Color(0x6600F0FF) else Color(0x44001E3C))
                                .border(1.dp, if (active) AeroCyanEnd else AeroBorderBright, RoundedCornerShape(50))
                                .clickable { newType = t }
                                .padding(horizontal = 10.dp, vertical = 5.dp)
                        ) {
                            Text(
                                text = when (t) {
                                    FirewallRuleType.DOMAIN -> "DOMINIO"
                                    FirewallRuleType.IP_CIDR -> "IP / CIDR"
                                    FirewallRuleType.APP -> "APP"
                                },
                                color = AeroTextPrimary,
                                fontSize = 10.sp,
                                fontWeight = FontWeight.Bold
                            )
                        }
                    }
                }

                if (newType == FirewallRuleType.APP) {
                    AeroGlossyPill(
                        text = "ELEGIR APP INSTALADA",
                        onClick = {
                            onRefreshApps()
                            showAppPicker = true
                        },
                        modifier = Modifier.fillMaxWidth()
                    )
                }

                InspectorSearchBox(
                    value = newValue,
                    onValueChange = { newValue = it },
                    placeholder = when (newType) {
                        FirewallRuleType.DOMAIN -> "ej. ads.google.com o *.tiktokv.com"
                        FirewallRuleType.IP_CIDR -> "ej. 1.2.3.4 o 192.168.10.0/24"
                        FirewallRuleType.APP -> "ej. com.whatsapp"
                    }
                )

                AeroGlossyPill(
                    text = "+ AGREGAR REGLA",
                    isGreen = true,
                    onClick = {
                        val clean = newValue.trim()
                        if (clean.isNotEmpty()) {
                            onAddRule(newType, clean, "Regla manual")
                            newValue = ""
                        }
                    },
                    modifier = Modifier.fillMaxWidth()
                )
            }
        }

        if (rules.isEmpty()) {
            AeroGlassCard(modifier = Modifier.fillMaxWidth(), cornerRadius = 16.dp) {
                Text(
                    text = "No hay reglas personalizadas todavía.",
                    color = AeroTextSecondary,
                    fontSize = 12.sp
                )
            }
        } else {
            rules.forEach { rule ->
                AeroGlassCard(
                    modifier = Modifier.fillMaxWidth(),
                    cornerRadius = 16.dp,
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "${rule.type.name}: ${rule.value}",
                                color = AeroTextPrimary,
                                fontSize = 12.sp,
                                fontWeight = FontWeight.Bold,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            if (rule.note.isNotBlank()) {
                                Text(text = rule.note, color = AeroTextSecondary, fontSize = 10.sp)
                            }
                        }
                        Switch(
                            checked = rule.enabled,
                            onCheckedChange = { onToggleRule(rule.id) },
                            colors = SwitchDefaults.colors(
                                checkedThumbColor = Color.White,
                                checkedTrackColor = AeroGreenStart
                            )
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(
                            text = "✕",
                            color = Color(0xFFFF8A80),
                            fontSize = 15.sp,
                            fontWeight = FontWeight.ExtraBold,
                            modifier = Modifier
                                .clip(RoundedCornerShape(50))
                                .clickable { onDeleteRule(rule.id) }
                                .padding(horizontal = 6.dp, vertical = 4.dp)
                        )
                    }
                }
            }
        }
    }

    if (showAppPicker) {
        AeroInstalledAppsPickerDialog(
            title = "SELECCIONAR APP A BLOQUEAR",
            installedApps = installedApps,
            selectedPackages = rules.filter { it.type == FirewallRuleType.APP }.map { it.value }.toSet(),
            multiSelect = false,
            onSelectSingle = { app ->
                onAddRule(FirewallRuleType.APP, app.packageName, app.label)
                showAppPicker = false
            },
            onTogglePackage = {},
            onDismiss = { showAppPicker = false }
        )
    }
}


@Composable
internal fun PcapSubTabContent(
    recordPcap: Boolean,
    summary: TrafficSummary,
    pcapOverIpEnabled: Boolean,
    pcapOverIpPort: Int,
    pcapOverIpRunning: Boolean,
    pcapOverIpClients: Int,
    onToggleRecordPcap: (Boolean) -> Unit,
    onTogglePcapOverIp: (Boolean) -> Unit,
    onUpdatePcapOverIpPort: (Int) -> Unit,
    onExportPcap: () -> Unit,
    onClearCapture: () -> Unit,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    var portInput by remember(pcapOverIpPort) { mutableStateOf(pcapOverIpPort.toString()) }
    val wiresharkCmd = "adb forward tcp:$pcapOverIpPort tcp:$pcapOverIpPort && nc 127.0.0.1 $pcapOverIpPort | wireshark -k -i -"

    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        FirewallToggleRowCard(
            title = "Grabar Archivo .PCAP (LINKTYPE_RAW)",
            subtitle = "Captura paquetes IP reales en aerotunnel_capture.pcap (máx. 25 MB)",
            checked = recordPcap,
            onCheckedChange = onToggleRecordPcap
        )

        AeroGlassCard(modifier = Modifier.fillMaxWidth(), cornerRadius = 18.dp) {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = "CAPTURA ACTUAL",
                    color = AeroCyanEnd,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.ExtraBold
                )
                Text(
                    text = "Paquetes grabados: ${summary.pcapPacketsWritten} • Tamaño: ${formatBytesCompact(summary.pcapBytesWritten)}",
                    color = AeroTerminalGreen,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 11.5.sp
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    AeroGlossyPill(
                        text = "EXPORTAR .PCAP",
                        isGreen = true,
                        onClick = onExportPcap,
                        modifier = Modifier.weight(1f)
                    )
                    AeroGlossyPill(
                        text = "LIMPIAR",
                        isGreen = false,
                        onClick = onClearCapture,
                        modifier = Modifier.weight(1f)
                    )
                }
            }
        }

        FirewallToggleRowCard(
            title = "Streaming PCAP-over-IP (Wireshark en vivo)",
            subtitle = if (pcapOverIpRunning) "Activo en 127.0.0.1:$pcapOverIpPort (solo local / adb forward) • Clientes: $pcapOverIpClients"
            else "Abre servidor TCP en 127.0.0.1:$pcapOverIpPort (solo local / adb forward) para análisis en tiempo real",
            checked = pcapOverIpEnabled,
            onCheckedChange = onTogglePcapOverIp
        )

        AeroGlassCard(modifier = Modifier.fillMaxWidth(), cornerRadius = 18.dp) {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = "COMANDO WIRESHARK / LINUX",
                    color = AeroCyanEnd,
                    fontSize = 11.5.sp,
                    fontWeight = FontWeight.ExtraBold
                )
                Row(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Box(modifier = Modifier.weight(1f)) {
                        InspectorSearchBox(
                            value = portInput,
                            onValueChange = { portInput = it.filter { ch -> ch.isDigit() } },
                            placeholder = "Puerto (1234)"
                        )
                    }
                    AeroGlossyPill(
                        text = "APLICAR",
                        onClick = {
                            val p = portInput.toIntOrNull()?.coerceIn(1024, 65535) ?: 1234
                            onUpdatePcapOverIpPort(p)
                            Toast.makeText(context, "Puerto PCAP-over-IP: $p", Toast.LENGTH_SHORT).show()
                        }
                    )
                }
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(12.dp))
                        .background(AeroOceanDeep.copy(alpha = 0.85f))
                        .border(1.dp, AeroCyanStart.copy(alpha = 0.5f), RoundedCornerShape(12.dp))
                        .padding(10.dp)
                ) {
                    Text(
                        text = wiresharkCmd,
                        color = AeroTerminalGreen,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.sp
                    )
                }
                AeroGlossyPill(
                    text = "COPIAR COMANDO WIRESHARK",
                    isGreen = false,
                    onClick = {
                        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                        cm.setPrimaryClip(ClipData.newPlainText("AeroTunnel Wireshark", wiresharkCmd))
                        Toast.makeText(context, "Comando copiado al portapapeles", Toast.LENGTH_SHORT).show()
                    },
                    modifier = Modifier.fillMaxWidth()
                )
            }
        }
    }
}

@Composable
private fun FirewallToggleRowCard(
    title: String,
    subtitle: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit
) {
    AeroGlassCard(
        modifier = Modifier.fillMaxWidth(),
        cornerRadius = 18.dp,
        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(text = title, color = AeroTextPrimary, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                Text(text = subtitle, color = AeroTextSecondary, fontSize = 10.5.sp)
            }
            Spacer(modifier = Modifier.width(8.dp))
            Switch(
                checked = checked,
                onCheckedChange = onCheckedChange,
                colors = SwitchDefaults.colors(
                    checkedThumbColor = Color.White,
                    checkedTrackColor = AeroGreenStart,
                    uncheckedThumbColor = AeroTextSecondary,
                    uncheckedTrackColor = Color(0x55002244)
                )
            )
        }
    }
}

@Composable
fun AeroInstalledAppsPickerDialog(
    title: String,
    installedApps: List<InstalledAppItem>,
    selectedPackages: Set<String>,
    multiSelect: Boolean,
    onSelectSingle: (InstalledAppItem) -> Unit = {},
    onTogglePackage: (String) -> Unit = {},
    onDismiss: () -> Unit
) {
    var search by remember { mutableStateOf("") }
    val filtered = remember(installedApps, search) {
        val q = search.trim().lowercase(Locale.US)
        if (q.isEmpty()) installedApps
        else installedApps.filter {
            it.label.lowercase(Locale.US).contains(q) ||
                it.packageName.lowercase(Locale.US).contains(q)
        }
    }

    Dialog(onDismissRequest = onDismiss) {
        AeroGlassCard(
            modifier = Modifier.fillMaxWidth(),
            cornerRadius = 24.dp,
            contentPadding = PaddingValues(16.dp)
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = title,
                        color = AeroCyanEnd,
                        fontSize = 13.5.sp,
                        fontWeight = FontWeight.ExtraBold
                    )
                    Text(
                        text = "✕",
                        color = AeroTextPrimary,
                        fontSize = 16.sp,
                        fontWeight = FontWeight.Bold,
                        modifier = Modifier
                            .clip(RoundedCornerShape(50))
                            .clickable { onDismiss() }
                            .padding(horizontal = 8.dp, vertical = 2.dp)
                    )
                }

                InspectorSearchBox(
                    value = search,
                    onValueChange = { search = it },
                    placeholder = "Buscar aplicación instalada..."
                )

                LazyColumn(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 320.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    items(filtered, key = { it.packageName }) { app ->
                        val checked = app.packageName in selectedPackages
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(12.dp))
                                .background(if (checked) Color(0x55004D73) else AeroOceanDeep.copy(alpha = 0.72f))
                                .border(
                                    1.dp,
                                    if (checked) AeroCyanEnd else AeroBorderBright.copy(alpha = 0.4f),
                                    RoundedCornerShape(12.dp)
                                )
                                .clickable {
                                    if (multiSelect) onTogglePackage(app.packageName)
                                    else onSelectSingle(app)
                                }
                                .padding(horizontal = 10.dp, vertical = 8.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = app.label,
                                    color = AeroTextPrimary,
                                    fontSize = 12.sp,
                                    fontWeight = FontWeight.Bold,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                                Text(
                                    text = app.packageName,
                                    color = AeroTextSecondary,
                                    fontFamily = FontFamily.Monospace,
                                    fontSize = 9.5.sp,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                            if (multiSelect) {
                                Text(
                                    text = if (checked) "✓" else "○",
                                    color = if (checked) AeroTerminalGreen else AeroTextSecondary,
                                    fontSize = 15.sp,
                                    fontWeight = FontWeight.ExtraBold
                                )
                            }
                        }
                    }
                }

                if (multiSelect) {
                    AeroGlossyPill(
                        text = "LISTO (${selectedPackages.size} APPS)",
                        isGreen = true,
                        onClick = onDismiss,
                        modifier = Modifier.fillMaxWidth()
                    )
                }
            }
        }
    }
}
