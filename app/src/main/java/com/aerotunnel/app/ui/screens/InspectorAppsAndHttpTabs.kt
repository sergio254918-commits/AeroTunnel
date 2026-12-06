package com.aerotunnel.app.ui.screens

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
import com.aerotunnel.app.data.FirewallRule
import com.aerotunnel.app.data.FirewallRuleType
import com.aerotunnel.app.inspector.AppTrafficStat
import com.aerotunnel.app.inspector.CapturedHttpEntry
import com.aerotunnel.app.ui.components.AeroGlassCard
import com.aerotunnel.app.ui.components.AeroGlossyPill
import com.aerotunnel.app.ui.theme.AeroBorderBright
import com.aerotunnel.app.ui.theme.AeroCyanEnd
import com.aerotunnel.app.ui.theme.AeroOceanDeep
import com.aerotunnel.app.ui.theme.AeroTerminalGreen
import com.aerotunnel.app.ui.theme.AeroTextPrimary
import com.aerotunnel.app.ui.theme.AeroTextSecondary
import java.util.Locale
@Composable
internal fun AppsTrafficSubTabContent(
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
internal fun HttpLogSubTabContent(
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
internal fun HttpEntryDetailDialog(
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

