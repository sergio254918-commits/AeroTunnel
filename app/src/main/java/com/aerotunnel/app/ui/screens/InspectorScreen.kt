package com.aerotunnel.app.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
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
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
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
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import com.aerotunnel.app.data.FirewallRule
import com.aerotunnel.app.data.FirewallRuleType
import com.aerotunnel.app.inspector.AppTrafficStat
import com.aerotunnel.app.inspector.CapturedConnection
import com.aerotunnel.app.inspector.CapturedHttpEntry
import com.aerotunnel.app.inspector.ConnectionStatus
import com.aerotunnel.app.inspector.TrafficSummary
import com.aerotunnel.app.network.NetworkTools
import com.aerotunnel.app.ui.components.AeroGlassCard
import com.aerotunnel.app.ui.components.AeroGlossyPill
import com.aerotunnel.app.ui.theme.AeroBorderBright
import com.aerotunnel.app.ui.theme.AeroCyanEnd
import com.aerotunnel.app.ui.theme.AeroCyanStart
import com.aerotunnel.app.ui.theme.AeroGreenEnd
import com.aerotunnel.app.ui.theme.AeroGreenStart
import com.aerotunnel.app.ui.theme.AeroOceanDeep
import com.aerotunnel.app.ui.theme.AeroTerminalGreen
import com.aerotunnel.app.ui.theme.AeroTextPrimary
import com.aerotunnel.app.ui.theme.AeroTextSecondary
import java.text.SimpleDateFormat
import java.util.Date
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
private fun ConnectionsSubTabContent(
    connections: List<CapturedConnection>,
    searchQuery: String,
    onSearchChange: (String) -> Unit,
    connFilter: String,
    onFilterChange: (String) -> Unit,
    onSelectConnection: (CapturedConnection) -> Unit,
    modifier: Modifier = Modifier
) {
    val filtered = remember(connections, searchQuery, connFilter) {
        val q = searchQuery.trim().lowercase(Locale.US)
        connections.filter { c ->
            val filterOk = when (connFilter) {
                "ACTIVAS" -> c.status == ConnectionStatus.ACTIVE
                "BLOQUEADAS" -> c.status == ConnectionStatus.BLOCKED
                "DNS" -> c.l7Proto == "DNS"
                "TLS" -> c.l7Proto == "TLS"
                "HTTP" -> c.l7Proto == "HTTP"
                else -> true
            }
            val queryOk = q.isEmpty() ||
                c.appName.lowercase(Locale.US).contains(q) ||
                c.packageName.lowercase(Locale.US).contains(q) ||
                c.hostInfo.lowercase(Locale.US).contains(q) ||
                c.sni.lowercase(Locale.US).contains(q) ||
                c.dstIp.contains(q) ||
                c.l7Proto.lowercase(Locale.US).contains(q)
            filterOk && queryOk
        }
    }

    Column(modifier = modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        InspectorSearchBox(
            value = searchQuery,
            onValueChange = onSearchChange,
            placeholder = "Buscar app, dominio, SNI o IP..."
        )

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            listOf("TODAS", "ACTIVAS", "BLOQUEADAS", "DNS", "TLS", "HTTP").forEach { tag ->
                val active = connFilter == tag
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(50))
                        .background(if (active) Color(0x665CE614) else Color(0x44001E3C))
                        .border(
                            1.dp,
                            if (active) AeroGreenStart else AeroBorderBright.copy(alpha = 0.45f),
                            RoundedCornerShape(50)
                        )
                        .clickable { onFilterChange(tag) }
                        .padding(horizontal = 10.dp, vertical = 4.dp)
                ) {
                    Text(
                        text = tag,
                        color = AeroTextPrimary,
                        fontSize = 10.sp,
                        fontWeight = FontWeight.Bold
                    )
                }
            }
        }

        if (filtered.isEmpty()) {
            AeroGlassCard(modifier = Modifier.fillMaxWidth(), cornerRadius = 18.dp) {
                Text(
                    text = "Sin conexiones capturadas aún. Conecta el túnel o activa el modo Monitor Local (PCAPdroid) y navega para inspeccionar paquetes en vivo.",
                    color = AeroTextSecondary,
                    fontSize = 12.sp
                )
            }
        } else {
            LazyColumn(
                modifier = Modifier.fillMaxSize(),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                items(filtered, key = { it.id }) { conn ->
                    val statusColor = when (conn.status) {
                        ConnectionStatus.ACTIVE -> AeroTerminalGreen
                        ConnectionStatus.BLOCKED -> Color(0xFFFF8A80)
                        ConnectionStatus.CLOSED -> AeroTextSecondary
                    }
                    val statusText = when (conn.status) {
                        ConnectionStatus.ACTIVE -> "ACTIVA"
                        ConnectionStatus.BLOCKED -> "BLOQ"
                        ConnectionStatus.CLOSED -> "CERRADA"
                    }
                    val destLabel = conn.hostInfo.ifBlank { conn.sni.ifBlank { conn.dstIp } }
                    AeroGlassCard(
                        modifier = Modifier.fillMaxWidth(),
                        cornerRadius = 16.dp,
                        contentPadding = PaddingValues(10.dp),
                        onClick = { onSelectConnection(conn) }
                    ) {
                        Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(
                                    text = "${conn.appName} • ${conn.l7Proto}",
                                    color = AeroTextPrimary,
                                    fontSize = 12.sp,
                                    fontWeight = FontWeight.ExtraBold,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.weight(1f)
                                )
                                Text(
                                    text = statusText,
                                    color = statusColor,
                                    fontSize = 10.sp,
                                    fontWeight = FontWeight.ExtraBold
                                )
                            }
                            Text(
                                text = "$destLabel:${conn.dstPort} (${conn.dstIp})",
                                color = AeroCyanEnd,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 11.sp,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Text(
                                    text = "↑ ${formatBytesCompact(conn.sentBytes)}  ↓ ${formatBytesCompact(conn.rcvdBytes)}",
                                    color = AeroTextSecondary,
                                    fontSize = 10.sp
                                )
                                Text(
                                    text = if (conn.blockReason.isNotBlank()) conn.blockReason else "${conn.sentPkts + conn.rcvdPkts} pkts",
                                    color = if (conn.blockReason.isNotBlank()) Color(0xFFFF8A80) else AeroTextSecondary,
                                    fontSize = 10.sp,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun AppsTrafficSubTabContent(
    appStats: List<AppTrafficStat>,
    firewallRules: List<FirewallRule>,
    onToggleAppBlock: (String, String) -> Unit,
    modifier: Modifier = Modifier
) {
    if (appStats.isEmpty()) {
        AeroGlassCard(modifier = modifier.fillMaxWidth(), cornerRadius = 18.dp) {
            Text(
                text = "Aún no hay estadísticas por aplicación. Inicia el túnel con el Inspector activo para ver consumo por app.",
                color = AeroTextSecondary,
                fontSize = 12.sp
            )
        }
        return
    }
    LazyColumn(
        modifier = modifier.fillMaxSize(),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        items(appStats, key = { it.packageName.ifBlank { it.appName } }) { stat ->
            val isBlocked = stat.packageName.isNotBlank() && firewallRules.any {
                it.enabled && it.type == FirewallRuleType.APP && it.value.equals(stat.packageName, ignoreCase = true)
            }
            AeroGlassCard(
                modifier = Modifier.fillMaxWidth(),
                cornerRadius = 16.dp,
                contentPadding = PaddingValues(12.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = stat.appName,
                            color = AeroTextPrimary,
                            fontSize = 13.sp,
                            fontWeight = FontWeight.ExtraBold,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        if (stat.packageName.isNotBlank()) {
                            Text(
                                text = stat.packageName,
                                color = AeroTextSecondary,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 9.5.sp,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        Text(
                            text = "↑ ${formatBytesCompact(stat.sentBytes)} • ↓ ${formatBytesCompact(stat.rcvdBytes)} • ${stat.totalConns} conns (${stat.blockedConns} bloq.)",
                            color = AeroCyanEnd,
                            fontSize = 10.sp
                        )
                    }
                    if (stat.packageName.isNotBlank()) {
                        Spacer(modifier = Modifier.width(8.dp))
                        Box(
                            modifier = Modifier
                                .clip(RoundedCornerShape(50))
                                .background(if (isBlocked) Color(0x88B71C1C) else Color(0x5500264D))
                                .border(
                                    1.dp,
                                    if (isBlocked) Color(0xFFFF8A80) else AeroCyanEnd,
                                    RoundedCornerShape(50)
                                )
                                .clickable { onToggleAppBlock(stat.packageName, stat.appName) }
                                .padding(horizontal = 10.dp, vertical = 6.dp)
                        ) {
                            Text(
                                text = if (isBlocked) "BLOQUEADA" else "BLOQUEAR",
                                color = AeroTextPrimary,
                                fontSize = 9.5.sp,
                                fontWeight = FontWeight.ExtraBold
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun HttpLogSubTabContent(
    entries: List<CapturedHttpEntry>,
    onExportHar: () -> Unit,
    onSelectHttp: (CapturedHttpEntry) -> Unit,
    modifier: Modifier = Modifier
) {
    Column(modifier = modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = "${entries.size} peticiones HTTP capturadas",
                color = AeroTextSecondary,
                fontSize = 11.sp,
                fontWeight = FontWeight.Bold
            )
            AeroGlossyPill(
                text = "EXPORTAR HAR 1.2",
                isGreen = true,
                onClick = onExportHar
            )
        }

        if (entries.isEmpty()) {
            AeroGlassCard(modifier = Modifier.fillMaxWidth(), cornerRadius = 18.dp) {
                Text(
                    text = "Sin cabeceras HTTP en texto claro capturadas todavía (tráfico TLS usa SNI en pestaña CONEXIONES).",
                    color = AeroTextSecondary,
                    fontSize = 12.sp
                )
            }
        } else {
            LazyColumn(
                modifier = Modifier.fillMaxSize(),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                items(entries, key = { it.id }) { entry ->
                    val statusColor = when {
                        entry.statusCode in 200..299 -> AeroTerminalGreen
                        entry.statusCode >= 400 -> Color(0xFFFF8A80)
                        else -> AeroCyanEnd
                    }
                    AeroGlassCard(
                        modifier = Modifier.fillMaxWidth(),
                        cornerRadius = 16.dp,
                        contentPadding = PaddingValues(10.dp),
                        onClick = { onSelectHttp(entry) }
                    ) {
                        Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Text(
                                    text = "${entry.method} • ${entry.appName}",
                                    color = AeroTextPrimary,
                                    fontSize = 11.5.sp,
                                    fontWeight = FontWeight.ExtraBold
                                )
                                Text(
                                    text = if (entry.statusCode > 0) "${entry.statusCode}" else "ENVIADA",
                                    color = statusColor,
                                    fontSize = 10.5.sp,
                                    fontWeight = FontWeight.ExtraBold
                                )
                            }
                            Text(
                                text = entry.url,
                                color = AeroCyanEnd,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 10.5.sp,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun FirewallSubTabContent(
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
private fun PcapSubTabContent(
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
private fun InspectorSearchBox(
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
private fun ConnectionDetailDialog(
    conn: CapturedConnection,
    onBlockApp: () -> Unit,
    onBlockDomain: () -> Unit,
    onBlockIp: () -> Unit,
    onDismiss: () -> Unit
) {
    val fmt = remember { SimpleDateFormat("HH:mm:ss", Locale.getDefault()) }
    Dialog(onDismissRequest = onDismiss) {
        AeroGlassCard(
            modifier = Modifier.fillMaxWidth(),
            cornerRadius = 24.dp,
            contentPadding = PaddingValues(16.dp)
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "DETALLE DE CONEXIÓN",
                        color = AeroCyanEnd,
                        fontSize = 14.sp,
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

                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 260.dp)
                        .verticalScroll(rememberScrollState())
                        .clip(RoundedCornerShape(14.dp))
                        .background(AeroOceanDeep.copy(alpha = 0.85f))
                        .padding(10.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    DetailLine("App", "${conn.appName} (UID ${conn.uid})")
                    if (conn.packageName.isNotBlank()) DetailLine("Paquete", conn.packageName)
                    DetailLine("Protocolo", "${conn.l7Proto} (IP proto ${conn.ipProtocol})")
                    DetailLine("Origen", "${conn.srcIp}:${conn.srcPort}")
                    DetailLine("Destino", "${conn.dstIp}:${conn.dstPort}")
                    if (conn.hostInfo.isNotBlank()) DetailLine("Host", conn.hostInfo)
                    if (conn.sni.isNotBlank()) DetailLine("SNI TLS", conn.sni)
                    if (conn.dnsQuery.isNotBlank()) DetailLine("DNS Query", conn.dnsQuery)
                    if (conn.url.isNotBlank()) DetailLine("URL", conn.url)
                    DetailLine("Estado", "${conn.status.name} ${conn.blockReason}")
                    DetailLine("Tráfico", "↑ ${conn.sentBytes} B (${conn.sentPkts} pkts) • ↓ ${conn.rcvdBytes} B (${conn.rcvdPkts} pkts)")
                    DetailLine("Última vez", fmt.format(Date(conn.lastSeenMs)))
                }

                if (conn.packageName.isNotBlank()) {
                    AeroGlossyPill(
                        text = "BLOQUEAR APP (${conn.appName})",
                        isGreen = false,
                        onClick = onBlockApp,
                        modifier = Modifier.fillMaxWidth()
                    )
                }
                if (conn.hostInfo.isNotBlank() || conn.sni.isNotBlank() || conn.dnsQuery.isNotBlank()) {
                    val dom = conn.hostInfo.ifBlank { conn.sni.ifBlank { conn.dnsQuery } }
                    AeroGlossyPill(
                        text = "BLOQUEAR DOMINIO ($dom)",
                        isGreen = false,
                        onClick = onBlockDomain,
                        modifier = Modifier.fillMaxWidth()
                    )
                }
                AeroGlossyPill(
                    text = "BLOQUEAR IP (${conn.dstIp})",
                    isGreen = false,
                    onClick = onBlockIp,
                    modifier = Modifier.fillMaxWidth()
                )
            }
        }
    }
}

@Composable
private fun HttpEntryDetailDialog(
    entry: CapturedHttpEntry,
    onDismiss: () -> Unit
) {
    Dialog(onDismissRequest = onDismiss) {
        AeroGlassCard(
            modifier = Modifier.fillMaxWidth(),
            cornerRadius = 24.dp,
            contentPadding = PaddingValues(16.dp)
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "INSPECCIÓN HTTP",
                        color = AeroCyanEnd,
                        fontSize = 14.sp,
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
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 320.dp)
                        .verticalScroll(rememberScrollState())
                        .clip(RoundedCornerShape(14.dp))
                        .background(AeroOceanDeep.copy(alpha = 0.85f))
                        .padding(10.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    DetailLine("App", entry.appName)
                    DetailLine("Método", "${entry.method} -> ${entry.statusCode} ${entry.statusReason}")
                    DetailLine("URL", entry.url)
                    DetailLine("Destino", "${entry.dstIp}:${entry.dstPort}")
                    if (entry.requestHeaders.isNotEmpty()) {
                        Text(text = "--- REQUEST HEADERS ---", color = AeroCyanEnd, fontSize = 10.sp, fontWeight = FontWeight.Bold)
                        entry.requestHeaders.forEach { (k, v) ->
                            DetailLine(k, v)
                        }
                    }
                    if (entry.responseHeaders.isNotEmpty()) {
                        Text(text = "--- RESPONSE HEADERS ---", color = AeroTerminalGreen, fontSize = 10.sp, fontWeight = FontWeight.Bold)
                        entry.responseHeaders.forEach { (k, v) ->
                            DetailLine(k, v)
                        }
                    }
                }
            }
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

@Composable
private fun DetailLine(label: String, value: String) {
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
