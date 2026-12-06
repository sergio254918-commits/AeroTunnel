package com.aerotunnel.app.ui.screens

import android.widget.Toast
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.aerotunnel.app.data.FirewallRule
import com.aerotunnel.app.data.FirewallRuleType
import com.aerotunnel.app.inspector.AppTrafficStat
import com.aerotunnel.app.inspector.CapturedConnection
import com.aerotunnel.app.inspector.CapturedHttpEntry
import com.aerotunnel.app.inspector.TrafficSummary
import com.aerotunnel.app.ui.components.AeroGlassCard
import com.aerotunnel.app.ui.components.AeroGlossyPill
import com.aerotunnel.app.ui.theme.AeroBorderBright
import com.aerotunnel.app.ui.theme.AeroCyanEnd
import com.aerotunnel.app.ui.theme.AeroCyanStart
import com.aerotunnel.app.ui.theme.AeroGreenEnd
import com.aerotunnel.app.ui.theme.AeroGreenStart
import com.aerotunnel.app.ui.theme.AeroTerminalGreen
import com.aerotunnel.app.ui.theme.AeroTextPrimary
import com.aerotunnel.app.ui.theme.AeroTextSecondary
import java.util.Locale
data class InstalledAppItem(
    val label: String,
    val packageName: String,
    val uid: Int
)

private enum class InspectorSubTab(val label: String) {
    CONNECTIONS("CONEXIONES"),
    APPS("APPS"),
    HTTP_LOG("HTTP LOG"),
    FIREWALL("FIREWALL"),
    PCAP("PCAP")
}

@Composable
fun InspectorScreen(
    isVpnConnected: Boolean,
    connections: List<CapturedConnection>,
    appStats: List<AppTrafficStat>,
    httpEntries: List<CapturedHttpEntry>,
    summary: TrafficSummary,
    firewallEnabled: Boolean,
    adBlockEnabled: Boolean,
    firewallRules: List<FirewallRule>,
    recordPcap: Boolean,
    pcapOverIpEnabled: Boolean,
    pcapOverIpPort: Int,
    pcapOverIpRunning: Boolean,
    pcapOverIpClients: Int,
    installedApps: List<InstalledAppItem>,
    onToggleFirewall: (Boolean) -> Unit,
    onToggleAdBlock: (Boolean) -> Unit,
    onAddFirewallRule: (FirewallRuleType, String, String) -> Unit,
    onToggleFirewallRule: (String) -> Unit,
    onDeleteFirewallRule: (String) -> Unit,
    onToggleRecordPcap: (Boolean) -> Unit,
    onTogglePcapOverIp: (Boolean) -> Unit,
    onUpdatePcapOverIpPort: (Int) -> Unit,
    onExportPcap: () -> Unit,
    onExportHar: () -> Unit,
    onClearCapture: () -> Unit,
    onRefreshApps: () -> Unit,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    var activeSubTab by remember { mutableStateOf(InspectorSubTab.CONNECTIONS) }
    var searchQuery by remember { mutableStateOf("") }
    var connFilter by remember { mutableStateOf("TODAS") }
    var selectedConn by remember { mutableStateOf<CapturedConnection?>(null) }
    var selectedHttp by remember { mutableStateOf<CapturedHttpEntry?>(null) }

    Column(
        modifier = modifier.fillMaxSize(),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        // Barra KPI superior estilo PCAPdroid Aero Glass
        AeroGlassCard(
            modifier = Modifier.fillMaxWidth(),
            cornerRadius = 18.dp,
            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp)
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = if (summary.tapBridgeActive) "● TAP BRIDGE EN VIVO" else if (isVpnConnected) "● TÚNEL ACTIVO" else "○ EN ESPERA",
                        color = if (summary.tapBridgeActive) AeroTerminalGreen else AeroCyanEnd,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.ExtraBold
                    )
                    Text(
                        text = "LIMPIAR",
                        color = Color(0xFFFFD54F),
                        fontSize = 11.sp,
                        fontWeight = FontWeight.ExtraBold,
                        modifier = Modifier
                            .clip(RoundedCornerShape(50))
                            .background(Color(0x44001E3C))
                            .border(1.dp, Color(0x88FFD54F), RoundedCornerShape(50))
                            .clickable {
                                onClearCapture()
                                Toast.makeText(context, "Registros de tráfico limpiados", Toast.LENGTH_SHORT).show()
                            }
                            .padding(horizontal = 10.dp, vertical = 3.dp)
                    )
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    KpiMini("CONEXIONES", "${summary.totalConnections}", AeroCyanEnd)
                    KpiMini("BLOQUEADAS", "${summary.blockedCount}", if (summary.blockedCount > 0) Color(0xFFFF8A80) else AeroTextPrimary)
                    KpiMini("PAQUETES", "${summary.capturedPackets}", AeroTerminalGreen)
                    KpiMini("TRÁFICO", formatBytesCompact(summary.totalBytesObserved), AeroCyanStart)
                }
            }
        }

        // Sub-pestañas del Monitor
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            InspectorSubTab.entries.forEach { tab ->
                val selected = activeSubTab == tab
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(50))
                        .background(
                            if (selected) Color(0x7700F0FF) else Color(0x55001E3C)
                        )
                        .border(
                            1.2.dp,
                            if (selected) AeroCyanEnd else AeroBorderBright.copy(alpha = 0.5f),
                            RoundedCornerShape(50)
                        )
                        .clickable {
                            activeSubTab = tab
                            if (tab == InspectorSubTab.FIREWALL && installedApps.isEmpty()) {
                                onRefreshApps()
                            }
                        }
                        .padding(horizontal = 12.dp, vertical = 6.dp)
                ) {
                    Text(
                        text = tab.label,
                        color = if (selected) Color.White else AeroTextSecondary,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.ExtraBold
                    )
                }
            }
        }

        // Contenido por sub-pestaña
        when (activeSubTab) {
            InspectorSubTab.CONNECTIONS -> {
                ConnectionsSubTabContent(
                    connections = connections,
                    searchQuery = searchQuery,
                    onSearchChange = { searchQuery = it },
                    connFilter = connFilter,
                    onFilterChange = { connFilter = it },
                    onSelectConnection = { selectedConn = it },
                    modifier = Modifier.weight(1f)
                )
            }
            InspectorSubTab.APPS -> {
                AppsTrafficSubTabContent(
                    appStats = appStats,
                    firewallRules = firewallRules,
                    onToggleAppBlock = { pkg, label ->
                        val existing = firewallRules.firstOrNull {
                            it.type == FirewallRuleType.APP && it.value.equals(pkg, ignoreCase = true)
                        }
                        if (existing != null) {
                            onDeleteFirewallRule(existing.id)
                        } else if (pkg.isNotBlank()) {
                            onAddFirewallRule(FirewallRuleType.APP, pkg, "Bloqueo rápido ($label)")
                        }
                    },
                    modifier = Modifier.weight(1f)
                )
            }
            InspectorSubTab.HTTP_LOG -> {
                HttpLogSubTabContent(
                    entries = httpEntries,
                    onExportHar = onExportHar,
                    onSelectHttp = { selectedHttp = it },
                    modifier = Modifier.weight(1f)
                )
            }
            InspectorSubTab.FIREWALL -> {
                FirewallSubTabContent(
                    firewallEnabled = firewallEnabled,
                    adBlockEnabled = adBlockEnabled,
                    rules = firewallRules,
                    installedApps = installedApps,
                    onToggleFirewall = onToggleFirewall,
                    onToggleAdBlock = onToggleAdBlock,
                    onAddRule = onAddFirewallRule,
                    onToggleRule = onToggleFirewallRule,
                    onDeleteRule = onDeleteFirewallRule,
                    onRefreshApps = onRefreshApps,
                    modifier = Modifier.weight(1f)
                )
            }
            InspectorSubTab.PCAP -> {
                PcapSubTabContent(
                    recordPcap = recordPcap,
                    summary = summary,
                    pcapOverIpEnabled = pcapOverIpEnabled,
                    pcapOverIpPort = pcapOverIpPort,
                    pcapOverIpRunning = pcapOverIpRunning,
                    pcapOverIpClients = pcapOverIpClients,
                    onToggleRecordPcap = onToggleRecordPcap,
                    onTogglePcapOverIp = onTogglePcapOverIp,
                    onUpdatePcapOverIpPort = onUpdatePcapOverIpPort,
                    onExportPcap = onExportPcap,
                    onClearCapture = onClearCapture,
                    modifier = Modifier.weight(1f)
                )
            }
        }
    }

    selectedConn?.let { conn ->
        ConnectionDetailDialog(
            conn = conn,
            onBlockApp = {
                if (conn.packageName.isNotBlank()) {
                    onAddFirewallRule(FirewallRuleType.APP, conn.packageName, conn.appName)
                    Toast.makeText(context, "Regla Firewall creada para ${conn.appName}", Toast.LENGTH_SHORT).show()
                }
                selectedConn = null
            },
            onBlockDomain = {
                val dom = conn.hostInfo.ifBlank { conn.sni.ifBlank { conn.dnsQuery } }
                if (dom.isNotBlank()) {
                    onAddFirewallRule(FirewallRuleType.DOMAIN, dom, "Desde Monitor")
                    Toast.makeText(context, "Dominio bloqueado: $dom", Toast.LENGTH_SHORT).show()
                }
                selectedConn = null
            },
            onBlockIp = {
                onAddFirewallRule(FirewallRuleType.IP_CIDR, conn.dstIp, "Desde Monitor")
                Toast.makeText(context, "IP bloqueada: ${conn.dstIp}", Toast.LENGTH_SHORT).show()
                selectedConn = null
            },
            onDismiss = { selectedConn = null }
        )
    }

    selectedHttp?.let { http ->
        HttpEntryDetailDialog(
            entry = http,
            onDismiss = { selectedHttp = null }
        )
    }
}

@Composable
private fun KpiMini(label: String, value: String, color: Color) {
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        Text(text = value, color = color, fontSize = 13.sp, fontWeight = FontWeight.ExtraBold)
        Text(text = label, color = AeroTextSecondary, fontSize = 9.sp, fontWeight = FontWeight.SemiBold)
    }
}

@Composable
internal fun InspectorSearchBox(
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
            .border(1.2.dp, AeroBorderBright, RoundedCornerShape(50))
            .padding(horizontal = 14.dp),
        contentAlignment = Alignment.CenterStart
    ) {
        BasicTextField(
            value = value,
            onValueChange = onValueChange,
            singleLine = true,
            cursorBrush = SolidColor(AeroCyanEnd),
            textStyle = TextStyle(
                color = AeroTextPrimary,
                fontSize = 12.sp,
                fontFamily = FontFamily.Monospace
            ),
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
internal fun DetailLine(label: String, value: String) {
    Text(
        text = "$label: $value",
        color = AeroTextPrimary,
        fontFamily = FontFamily.Monospace,
        fontSize = 10.5.sp
    )
}

internal fun formatBytesCompact(bytes: Long): String = when {
    bytes >= 1024L * 1024L * 1024L -> String.format(Locale.US, "%.2f GB", bytes / (1024.0 * 1024.0 * 1024.0))
    bytes >= 1024L * 1024L -> String.format(Locale.US, "%.2f MB", bytes / (1024.0 * 1024.0))
    bytes >= 1024L -> String.format(Locale.US, "%.1f KB", bytes / 1024.0)
    else -> "$bytes B"
}
