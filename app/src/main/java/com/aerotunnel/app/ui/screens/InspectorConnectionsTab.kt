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
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import com.aerotunnel.app.inspector.CapturedConnection
import com.aerotunnel.app.inspector.ConnectionStatus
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
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
@Composable
internal fun ConnectionsSubTabContent(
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
internal fun ConnectionDetailDialog(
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

