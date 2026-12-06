package com.aerotunnel.app.ui.screens

import androidx.annotation.DrawableRes
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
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
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.aerotunnel.app.R
import com.aerotunnel.app.data.AeroServer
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
@Composable
fun HomeScreen(
    isConnected: Boolean,
    isConnecting: Boolean = false,
    selectedServer: AeroServer?,
    selectedTunnelMethod: String,
    activeEcosystem: String,
    connectionMode: String = "SSH_DIRECT",
    payloadText: String,
    isPayloadLocked: Boolean = false,
    isServerLocked: Boolean = false,
    isProxyLocked: Boolean = false,
    isSniLocked: Boolean = false,
    enablePayload: Boolean = true,
    enableSslSni: Boolean = false,
    enableRemoteProxy: Boolean = false,
    enablePacketInspector: Boolean = true,
    enableFirewall: Boolean = false,
    remoteProxyHost: String = "",
    remoteProxyPort: Int = 8080,
    remoteProxyUser: String = "",
    remoteProxyPass: String = "",
    sniHost: String = "cdn.aerotunnel.net",
    capturedConnsCount: Int = 0,
    blockedCount: Int = 0,
    speedText: String,
    upSpeedText: String = "0.0 KB/s",
    downSpeedText: String = "0.0 KB/s",
    pingText: String,
    dataText: String,
    lastError: String = "",
    onToggleConnect: () -> Unit,
    onCycleServer: () -> Unit,
    onOpenServerSelector: () -> Unit = onCycleServer,
    onSelectTunnelMethod: (String) -> Unit,
    onSelectConnectionMode: (String) -> Unit = {},
    onToggleQuickFlag: (String, Boolean) -> Unit = { _, _ -> },
    onUpdateProxyAndSni: (String, Int, String, String, String) -> Unit = { _, _, _, _, _ -> },
    onOpenMonitorTab: () -> Unit = {},
    onOpenLogs: () -> Unit = {},
    onOpenPayloadGenerator: () -> Unit,
    modifier: Modifier = Modifier
) {
    val pulseScale = if (isConnected || isConnecting) {
        val infiniteTransition = rememberInfiniteTransition(label = "orb_pulse")
        val animated by infiniteTransition.animateFloat(
            initialValue = 0.98f,
            targetValue = 1.05f,
            animationSpec = infiniteRepeatable(
                animation = tween(1600, easing = FastOutSlowInEasing),
                repeatMode = RepeatMode.Reverse
            ),
            label = "scale"
        )
        animated
    } else {
        1f
    }

    val isLocalMode = connectionMode == "LOCAL_INSPECTOR"
    val isSshMode = connectionMode.startsWith("SSH_") || connectionMode == "DIRECT_FRAGMENT"
    val primaryGroup = when {
        isLocalMode -> "LOCAL_INSPECTOR"
        connectionMode == "HYSTERIA2" -> "HYSTERIA2"
        connectionMode == "V2RAY_XRAY" -> "V2RAY_XRAY"
        else -> "SSH"
    }

    val statusPillText = when {
        isConnecting -> "VERIFICANDO TÚNEL..."
        isConnected -> when (primaryGroup) {
            "LOCAL_INSPECTOR" -> "MONITOR PCAP ACTIVO"
            "V2RAY_XRAY" -> "CONECTADO • V2RAY/XRAY"
            "HYSTERIA2" -> "CONECTADO • HYSTERIA2"
            else -> "CONECTADO • $connectionMode"
        }
        else -> "DESCONECTADO"
    }

    val primaryModes = remember {
        listOf(
            "V2RAY_XRAY" to "V2Ray/Xray",
            "SSH" to "SSH Túnel",
            "HYSTERIA2" to "Hysteria2",
            "LOCAL_INSPECTOR" to "Monitor"
        )
    }

    val sshSubModes = remember {
        listOf(
            "SSH_DIRECT" to "Directo",
            "SSH_PAYLOAD" to "Payload",
            "SSH_PROXY_PAYLOAD" to "Proxy+Pay",
            "SSH_SSL" to "SSL/TLS",
            "SSH_SSL_PAYLOAD" to "SSL+WS",
            "DIRECT_FRAGMENT" to "Fragment"
        )
    }

    var showProxySniEditor by remember { mutableStateOf(false) }
    var proxyHostInput by remember(remoteProxyHost) { mutableStateOf(remoteProxyHost) }
    var proxyPortInput by remember(remoteProxyPort) { mutableStateOf(remoteProxyPort.toString()) }
    var proxyUserInput by remember(remoteProxyUser) { mutableStateOf(remoteProxyUser) }
    var proxyPassInput by remember(remoteProxyPass) { mutableStateOf(remoteProxyPass) }
    var sniInput by remember(sniHost) { mutableStateOf(sniHost) }

    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState()),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Spacer(modifier = Modifier.height(2.dp))

        // Píldora de Estado (DESCONECTADO / VERIFICANDO TÚNEL... / CONECTADO)
        AeroGlossyPill(
            text = statusPillText,
            isGreen = isConnected,
            onClick = onToggleConnect
        )

        // Banner de Error REAL si la conexión falló (cero simulación)
        if (lastError.isNotBlank() && !isConnected && !isConnecting) {
            Spacer(modifier = Modifier.height(6.dp))
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(16.dp))
                    .background(Color(0xCC4A0A14))
                    .border(1.2.dp, Color(0xFFFF6B6B), RoundedCornerShape(16.dp))
                    .clickable { onOpenLogs() }
                    .padding(horizontal = 12.dp, vertical = 8.dp)
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = "ERROR DE CONEXIÓN REAL",
                            color = Color(0xFFFF8A80),
                            fontSize = 10.5.sp,
                            fontWeight = FontWeight.ExtraBold,
                            letterSpacing = 0.6.sp
                        )
                        Text(
                            text = "Ver Logs →",
                            color = AeroCyanEnd,
                            fontSize = 10.sp,
                            fontWeight = FontWeight.Bold
                        )
                    }
                    Text(
                        text = lastError,
                        color = Color.White,
                        fontSize = 11.sp,
                        lineHeight = 14.5.sp
                    )
                }
            }
        }

        Spacer(modifier = Modifier.height(6.dp))

        // Orbe Central CONECTAR
        Box(
            modifier = Modifier
                .size(148.dp)
                .scale(pulseScale)
                .clip(CircleShape)
                .clickable { onToggleConnect() },
            contentAlignment = Alignment.Center
        ) {
            Canvas(modifier = Modifier.fillMaxSize()) {
                drawCircle(
                    brush = Brush.radialGradient(
                        colors = listOf(
                            if (isConnected) Color(0x775CE614) else Color(0x7700F0FF),
                            Color.Transparent
                        )
                    )
                )
            }
            Image(
                painter = painterResource(id = R.drawable.orbe_conectar),
                contentDescription = "Orbe Conectar",
                modifier = Modifier.fillMaxSize(),
                contentScale = ContentScale.Fit
            )
            if (isConnected || isConnecting) {
                Box(
                    modifier = Modifier
                        .width(138.dp)
                        .shadow(8.dp, RoundedCornerShape(50))
                        .clip(RoundedCornerShape(50))
                        .background(if (isConnected) Color(0xF5044D29) else Color(0xF5023E73))
                        .border(
                            1.8.dp,
                            if (isConnected) AeroGreenStart else AeroCyanStart,
                            RoundedCornerShape(50)
                        )
                        .padding(horizontal = 10.dp, vertical = 5.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = if (isConnecting) "VERIFICANDO..." else "ACTIVO ✓",
                        color = AeroTextPrimary,
                        fontSize = 12.5.sp,
                        fontWeight = FontWeight.ExtraBold,
                        letterSpacing = 1.sp,
                        maxLines = 1
                    )
                }
            }
        }

        if (isConnected) {
            Spacer(modifier = Modifier.height(4.dp))
            Box(
                modifier = Modifier
                    .clip(RoundedCornerShape(50))
                    .background(Color(0x5500264D))
                    .border(1.dp, AeroCyanEnd.copy(alpha = 0.7f), RoundedCornerShape(50))
                    .clickable { onOpenMonitorTab() }
                    .padding(horizontal = 12.dp, vertical = 4.dp)
            ) {
                Text(
                    text = "$capturedConnsCount conns • $blockedCount bloq • Ver Monitor →",
                    color = AeroTerminalGreen,
                    fontSize = 10.5.sp,
                    fontWeight = FontWeight.ExtraBold
                )
            }
        }

        Spacer(modifier = Modifier.height(8.dp))

        // 4 Modos Principales (limpio, sin scroll oculto)
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            primaryModes.forEach { (groupId, label) ->
                val selected = primaryGroup == groupId
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .clip(RoundedCornerShape(50))
                        .background(if (selected) Color(0x7700F0FF) else Color(0x44001E3C))
                        .border(
                            1.2.dp,
                            if (selected) AeroCyanEnd else AeroBorderBright.copy(alpha = 0.45f),
                            RoundedCornerShape(50)
                        )
                        .clickable {
                            val targetMode = if (groupId == "SSH") {
                                if (isSshMode) connectionMode else "SSH_DIRECT"
                            } else {
                                groupId
                            }
                            onSelectConnectionMode(targetMode)
                        }
                        .padding(vertical = 7.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = label,
                        color = if (selected) Color.White else AeroTextSecondary,
                        fontSize = 10.5.sp,
                        fontWeight = FontWeight.ExtraBold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
        }

        // Sub-modos SSH (solo visibles cuando se elige SSH Túnel)
        if (isSshMode) {
            Spacer(modifier = Modifier.height(6.dp))
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                sshSubModes.forEach { (subId, label) ->
                    val active = connectionMode == subId
                    Box(
                        modifier = Modifier
                            .clip(RoundedCornerShape(50))
                            .background(if (active) Color(0x5500B862) else Color(0x33001E3C))
                            .border(
                                1.dp,
                                if (active) AeroGreenStart else AeroBorderBright.copy(alpha = 0.35f),
                                RoundedCornerShape(50)
                            )
                            .clickable { onSelectConnectionMode(subId) }
                            .padding(horizontal = 10.dp, vertical = 4.dp)
                    ) {
                        Text(
                            text = label,
                            color = if (active) AeroTerminalGreen else AeroTextSecondary,
                            fontSize = 10.sp,
                            fontWeight = FontWeight.Bold
                        )
                    }
                }
            }
        }

        Spacer(modifier = Modifier.height(8.dp))

        // Tarjeta SERVIDOR ACTIVO (Ancho completo, clara y directa)
        AeroGlassCard(
            modifier = Modifier.fillMaxWidth(),
            cornerRadius = 18.dp,
            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp),
            onClick = { if (!isLocalMode) onOpenServerSelector() }
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                if (!isLocalMode && selectedServer != null) {
                    AeroFlagBadge(
                        topHex = selectedServer.flagTopHex,
                        midHex = selectedServer.flagMidHex,
                        botHex = selectedServer.flagBotHex,
                        modifier = Modifier
                            .width(34.dp)
                            .height(22.dp)
                    )
                } else {
                    Image(
                        painter = painterResource(id = R.drawable.icono_globo_marca),
                        contentDescription = "Nodo",
                        modifier = Modifier.size(30.dp),
                        contentScale = ContentScale.Fit
                    )
                }

                Spacer(modifier = Modifier.width(10.dp))

                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = when {
                            isLocalMode -> "Monitor Local PCAPdroid"
                            isServerLocked && selectedServer != null -> "🔒 Nodo Protegido (.arg)"
                            selectedServer != null -> selectedServer.name
                            else -> "Sin servidor configurado"
                        },
                        color = AeroTextPrimary,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.ExtraBold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Spacer(modifier = Modifier.height(2.dp))
                    Text(
                        text = when {
                            isLocalMode -> "Inspección de paquetes y Firewall sin servidor remoto"
                            isServerLocked && selectedServer != null -> "${selectedServer.protocol} • Credenciales cifradas"
                            selectedServer != null -> "${selectedServer.protocol} • ${selectedServer.host}:${selectedServer.port}"
                            else -> "Toca para pegar tu cuenta SSHOcean, V2Ray o SSH"
                        },
                        color = if (selectedServer == null && !isLocalMode) Color(0xFFFFD54F) else AeroCyanEnd,
                        fontSize = 10.5.sp,
                        fontFamily = if (selectedServer != null && !isLocalMode) FontFamily.Monospace else FontFamily.Default,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }

                if (!isLocalMode) {
                    Spacer(modifier = Modifier.width(8.dp))
                    Box(
                        modifier = Modifier
                            .clip(RoundedCornerShape(50))
                            .background(
                                if (selectedServer == null) Color(0x6600B862) else Color(0x55004D73)
                            )
                            .border(
                                1.dp,
                                if (selectedServer == null) AeroGreenStart else AeroCyanEnd,
                                RoundedCornerShape(50)
                            )
                            .clickable { onOpenServerSelector() }
                            .padding(horizontal = 10.dp, vertical = 5.dp)
                    ) {
                        Text(
                            text = if (selectedServer == null) "+ AGREGAR" else "CAMBIAR",
                            color = Color.White,
                            fontSize = 10.sp,
                            fontWeight = FontWeight.ExtraBold
                        )
                    }
                }
            }
        }

        Spacer(modifier = Modifier.height(6.dp))

        // Opciones Rápidas contextuales
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            QuickToggleChip("Inspector", enablePacketInspector) {
                onToggleQuickFlag("inspector", !enablePacketInspector)
            }
            QuickToggleChip("Firewall", enableFirewall) {
                onToggleQuickFlag("firewall", !enableFirewall)
            }
            if (isSshMode) {
                QuickToggleChip("Payload", enablePayload) {
                    onToggleQuickFlag("payload", !enablePayload)
                }
                QuickToggleChip("SSL/SNI", enableSslSni) {
                    onToggleQuickFlag("ssl", !enableSslSni)
                }
                QuickToggleChip("Proxy", enableRemoteProxy) {
                    onToggleQuickFlag("proxy", !enableRemoteProxy)
                }
            } else if (!isLocalMode) {
                QuickToggleChip("SNI Custom", enableSslSni) {
                    onToggleQuickFlag("ssl", !enableSslSni)
                }
            }
        }

        if (!isLocalMode && (enableRemoteProxy || enableSslSni || showProxySniEditor)) {
            Spacer(modifier = Modifier.height(6.dp))
            AeroGlassCard(
                modifier = Modifier.fillMaxWidth(),
                cornerRadius = 18.dp,
                contentPadding = PaddingValues(10.dp),
                onClick = { showProxySniEditor = !showProxySniEditor }
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = "PROXY REMOTO / SNI",
                            color = AeroTextPrimary,
                            fontSize = 11.5.sp,
                            fontWeight = FontWeight.ExtraBold
                        )
                        Text(
                            text = if (showProxySniEditor) "OCULTAR ▴" else "EDITAR ▾",
                            color = AeroCyanEnd,
                            fontSize = 10.5.sp,
                            fontWeight = FontWeight.Bold
                        )
                    }
                    Text(
                        text = buildString {
                            if (enableRemoteProxy) {
                                append("Proxy: ")
                                append(if (isProxyLocked) "🔒 PROTEGIDO" else "${remoteProxyHost.ifBlank { "Sin definir" }}:$remoteProxyPort")
                            }
                            if (enableSslSni) {
                                if (isNotEmpty()) append("  •  ")
                                append("SNI: ")
                                append(if (isSniLocked) "🔒 PROTEGIDO" else sniHost)
                            }
                        }.ifBlank { "Toca para configurar Proxy / SNI" },
                        color = AeroTerminalGreen,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 10.5.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )

                    if (showProxySniEditor) {
                        if (!isProxyLocked && isSshMode) {
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                AeroDialogField(
                                    value = proxyHostInput,
                                    onValueChange = { proxyHostInput = it },
                                    placeholder = "Proxy IP / Host",
                                    modifier = Modifier.weight(2f)
                                )
                                AeroDialogField(
                                    value = proxyPortInput,
                                    onValueChange = { proxyPortInput = it.filter { c -> c.isDigit() } },
                                    placeholder = "8080",
                                    modifier = Modifier.weight(1f)
                                )
                            }
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                AeroDialogField(
                                    value = proxyUserInput,
                                    onValueChange = { proxyUserInput = it },
                                    placeholder = "Proxy User (opc.)",
                                    modifier = Modifier.weight(1f)
                                )
                                AeroDialogField(
                                    value = proxyPassInput,
                                    onValueChange = { proxyPassInput = it },
                                    placeholder = "Proxy Pass (opc.)",
                                    isSecret = true,
                                    modifier = Modifier.weight(1f)
                                )
                            }
                        }
                        if (!isSniLocked) {
                            AeroDialogField(
                                value = sniInput,
                                onValueChange = { sniInput = it },
                                placeholder = "SNI / Bug Host (ej. cdn.cloudflare.net)"
                            )
                        }
                        if (!isProxyLocked || !isSniLocked) {
                            AeroGlossyPill(
                                text = "APLICAR PROXY / SNI",
                                isGreen = true,
                                onClick = {
                                    onUpdateProxyAndSni(
                                        proxyHostInput.trim(),
                                        proxyPortInput.toIntOrNull()?.coerceIn(1, 65535) ?: 8080,
                                        proxyUserInput.trim(),
                                        proxyPassInput,
                                        sniInput.trim().ifBlank { "cdn.aerotunnel.net" }
                                    )
                                    showProxySniEditor = false
                                },
                                modifier = Modifier.fillMaxWidth()
                            )
                        }
                    }
                }
            }
        }

        // Tarjeta PAYLOAD (solo visible en modo SSH o cuando Payload está activo)
        if (isSshMode && enablePayload) {
            Spacer(modifier = Modifier.height(6.dp))
            AeroGlassCard(
                modifier = Modifier.fillMaxWidth(),
                cornerRadius = 18.dp,
                contentPadding = PaddingValues(10.dp),
                onClick = onOpenPayloadGenerator
            ) {
                Column(modifier = Modifier.fillMaxWidth()) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = "PAYLOAD HTTP",
                            color = AeroTextPrimary,
                            fontSize = 12.sp,
                            fontWeight = FontWeight.ExtraBold,
                            letterSpacing = 0.8.sp
                        )
                        Text(
                            text = if (isPayloadLocked) "🔒 BLOQUEADO" else "EDITAR ✎",
                            color = if (isPayloadLocked) Color(0xFFFFD54F) else AeroCyanEnd,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.Bold
                        )
                    }
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(
                        text = if (isPayloadLocked) {
                            "🔒 [PERFIL .ARG PROTEGIDO POR EL AUTOR]"
                        } else {
                            payloadText
                        },
                        color = if (isPayloadLocked) Color(0xFFFFD54F) else AeroTerminalGreen,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 10.5.sp,
                        lineHeight = 14.sp,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
        }

        Spacer(modifier = Modifier.height(8.dp))

        // Fila de 3 métricas: VELOCIDAD (↑/↓) | PING | DATOS
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            AeroMetricCard(
                title = "VELOCIDAD",
                value = if (isConnected) "↓ $downSpeedText\n↑ $upSpeedText" else "0.0 KB/s",
                iconRes = R.drawable.icono_velocidad,
                accentColor = AeroCyanStart,
                modifier = Modifier.weight(1f)
            )
            AeroMetricCard(
                title = "PING",
                value = if (isConnected) pingText else "-- ms",
                iconRes = R.drawable.icono_ping,
                accentColor = AeroGreenStart,
                modifier = Modifier.weight(1f)
            )
            AeroMetricCard(
                title = "DATOS",
                value = if (isConnected) dataText else "0.00 MB",
                iconRes = R.drawable.icono_datos,
                accentColor = AeroCyanEnd,
                modifier = Modifier.weight(1f)
            )
        }

        Spacer(modifier = Modifier.height(4.dp))
    }
}

@Composable
private fun QuickToggleChip(
    label: String,
    active: Boolean,
    onClick: () -> Unit
) {
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(50))
            .background(if (active) Color(0x5500B862) else Color(0x44001E3C))
            .border(
                1.dp,
                if (active) AeroGreenStart else AeroBorderBright.copy(alpha = 0.45f),
                RoundedCornerShape(50)
            )
            .clickable { onClick() }
            .padding(horizontal = 10.dp, vertical = 4.dp)
    ) {
        Text(
            text = "${if (active) "✓" else "○"} $label",
            color = if (active) AeroTerminalGreen else AeroTextSecondary,
            fontSize = 10.sp,
            fontWeight = FontWeight.Bold
        )
    }
}


@Composable
internal fun AeroFlagBadge(
    topHex: Long,
    midHex: Long,
    botHex: Long,
    modifier: Modifier = Modifier
) {
    Column(
        modifier = modifier
            .clip(RoundedCornerShape(4.dp))
            .border(1.dp, Color(0x88FFFFFF), RoundedCornerShape(4.dp))
    ) {
        Box(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
                .background(Color(topHex))
        )
        Box(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
                .background(Color(midHex))
        )
        Box(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
                .background(Color(botHex))
        )
    }
}

@Composable
private fun AeroMetricCard(
    title: String,
    value: String,
    @DrawableRes iconRes: Int,
    accentColor: Color,
    modifier: Modifier = Modifier
) {
    AeroGlassCard(
        modifier = modifier.height(92.dp),
        cornerRadius = 18.dp,
        contentPadding = PaddingValues(6.dp)
    ) {
        Column(
            modifier = Modifier.fillMaxSize(),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.SpaceBetween
        ) {
            Text(
                text = title,
                color = AeroTextPrimary,
                fontSize = 10.sp,
                fontWeight = FontWeight.ExtraBold,
                textAlign = TextAlign.Center
            )
            Image(
                painter = painterResource(id = iconRes),
                contentDescription = title,
                modifier = Modifier.size(30.dp),
                contentScale = ContentScale.Fit
            )
            Text(
                text = value,
                color = accentColor,
                fontSize = 10.5.sp,
                lineHeight = 12.5.sp,
                fontWeight = FontWeight.ExtraBold,
                textAlign = TextAlign.Center,
                maxLines = 2
            )
        }
    }
}
