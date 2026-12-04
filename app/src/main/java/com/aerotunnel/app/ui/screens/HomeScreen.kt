package com.aerotunnel.app.ui.screens

import android.content.ClipboardManager
import android.content.Context
import android.widget.Toast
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
import androidx.compose.foundation.layout.heightIn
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
import androidx.compose.runtime.rememberCoroutineScope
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import com.aerotunnel.app.R
import com.aerotunnel.app.data.AeroServer
import com.aerotunnel.app.data.AeroServerParser
import com.aerotunnel.app.data.AeroServerRepository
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
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.launch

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
    val infiniteTransition = rememberInfiniteTransition(label = "orb_pulse")
    val pulseScale by infiniteTransition.animateFloat(
        initialValue = 0.98f,
        targetValue = if (isConnected || isConnecting) 1.05f else 1.02f,
        animationSpec = infiniteRepeatable(
            animation = tween(1600, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse
        ),
        label = "scale"
    )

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
fun AeroServerSelectorDialog(
    servers: List<AeroServer>,
    selectedIndex: Int,
    customServerIds: Set<String> = emptySet(),
    onSelectServer: (Int) -> Unit,
    onAddCustomServer: (AeroServer) -> Unit,
    onImportMultipleServers: (List<AeroServer>) -> Unit = {},
    onDeleteCustomServer: (AeroServer) -> Unit = {},
    onDismiss: () -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var pingResults by remember { mutableStateOf<Map<String, Long>>(emptyMap()) }
    var isPinging by remember { mutableStateOf(false) }
    var showAddForm by remember { mutableStateOf(false) }

    var newProtocol by remember { mutableStateOf("VMESS") }
    var newName by remember { mutableStateOf("") }
    var newHost by remember { mutableStateOf("") }
    var newPort by remember { mutableStateOf("443") }
    var newMethod by remember { mutableStateOf("SSL") }
    var newUser by remember { mutableStateOf("") }
    var newPass by remember { mutableStateOf("") }
    var newUuid by remember { mutableStateOf("") }
    var newAlterId by remember { mutableStateOf("0") }
    var newNetwork by remember { mutableStateOf("ws") }
    var newPath by remember { mutableStateOf("/vmess") }
    var newSni by remember { mutableStateOf("") }
    var newTls by remember { mutableStateOf(true) }
    var newSecurity by remember { mutableStateOf("aes-256-gcm") }
    var newWgPriv by remember { mutableStateOf("") }
    var newWgPub by remember { mutableStateOf("") }
    var newWgAddr by remember { mutableStateOf("10.66.66.2/32") }
    var newNsDomain by remember { mutableStateOf("") }
    var newDnsPubKey by remember { mutableStateOf("") }
    var newRealityPbk by remember { mutableStateOf("") }
    var newRealitySid by remember { mutableStateOf("") }
    var newRealityFp by remember { mutableStateOf("chrome") }
    var newFlow by remember { mutableStateOf("") }
    var newObfsType by remember { mutableStateOf("") }
    var newObfsPwd by remember { mutableStateOf("") }
    var newPortHopping by remember { mutableStateOf("") }
    var newRemoteProxyHost by remember { mutableStateOf("") }
    var newRemoteProxyPort by remember { mutableStateOf("8080") }
    var newRemoteProxyUser by remember { mutableStateOf("") }
    var newRemoteProxyPass by remember { mutableStateOf("") }
    var newSshPrivateKey by remember { mutableStateOf("") }
    var newSshCompression by remember { mutableStateOf(false) }
    var newUdpgwPort by remember { mutableStateOf("7300") }
    var newHttpHostHeader by remember { mutableStateOf("") }
    var newRealitySpx by remember { mutableStateOf("") }
    var newAlpn by remember { mutableStateOf("h2,http/1.1") }
    var newMuxEnabled by remember { mutableStateOf(false) }
    var newCustomXrayJson by remember { mutableStateOf("") }

    fun applyParsedServerToForm(parsed: AeroServer) {
        newProtocol = parsed.protocol
        newName = parsed.name
        newHost = parsed.host
        newPort = parsed.port.toString()
        newMethod = parsed.recommendedMethod
        newUser = parsed.username
        newPass = parsed.password
        newUuid = parsed.uuid
        newAlterId = parsed.alterId.toString()
        newNetwork = parsed.network
        newPath = parsed.path
        newSni = parsed.sni
        newTls = parsed.tls
        newSecurity = parsed.security
        newWgPriv = parsed.wgPrivateKey
        newWgPub = parsed.wgPublicKey
        newWgAddr = parsed.wgAddress
        newNsDomain = parsed.nsDomain
        newDnsPubKey = parsed.dnsPublicKey
        newRealityPbk = parsed.realityPublicKey
        newRealitySid = parsed.realityShortId
        newRealityFp = parsed.realityFingerprint
        newFlow = parsed.flow
        newObfsType = parsed.obfsType
        newObfsPwd = parsed.obfsPassword
        newPortHopping = parsed.portHopping
        newRemoteProxyHost = parsed.remoteProxyHost
        newRemoteProxyPort = parsed.remoteProxyPort.toString()
        newRemoteProxyUser = parsed.remoteProxyUser
        newRemoteProxyPass = parsed.remoteProxyPass
        newSshPrivateKey = parsed.sshPrivateKey
        newSshCompression = parsed.sshCompression
        newUdpgwPort = parsed.udpgwPort.toString()
        newHttpHostHeader = parsed.httpHostHeader
        newRealitySpx = parsed.realitySpiderX
        newAlpn = parsed.alpn
        newMuxEnabled = parsed.muxEnabled
        newCustomXrayJson = parsed.customXrayJson
    }

    Dialog(onDismissRequest = onDismiss) {
        AeroGlassCard(
            modifier = Modifier.fillMaxWidth(),
            cornerRadius = 26.dp,
            contentPadding = PaddingValues(16.dp)
        ) {
            Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "NODOS DISPONIBLES",
                        color = AeroCyanEnd,
                        fontSize = 15.sp,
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
                        .heightIn(max = 270.dp)
                        .verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    if (servers.isEmpty()) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(16.dp))
                                .background(AeroOceanDeep.copy(alpha = 0.78f))
                                .border(1.dp, AeroCyanStart.copy(alpha = 0.45f), RoundedCornerShape(16.dp))
                                .padding(14.dp),
                            verticalArrangement = Arrangement.spacedBy(10.dp)
                        ) {
                            Text(
                                text = "Aún no tienes nodos guardados.\nCopia tu enlace vmess://, vless://, trojan://, ss://, hy2:// o ssh:// y pégalo con un toque:",
                                color = AeroTextSecondary,
                                fontSize = 11.5.sp,
                                lineHeight = 16.sp
                            )
                            AeroGlossyPill(
                                text = "📋 PEGAR CUENTA DEL PORTAPAPELES",
                                isGreen = true,
                                onClick = {
                                    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                    val clipText = cm.primaryClip
                                        ?.takeIf { it.itemCount > 0 }
                                        ?.getItemAt(0)
                                        ?.coerceToText(context)
                                        ?.toString()
                                        .orEmpty()
                                        .trim()
                                    if (clipText.isBlank()) {
                                        Toast.makeText(context, "El portapapeles está vacío", Toast.LENGTH_SHORT).show()
                                    } else {
                                        val multi = AeroServerParser.parseMultiple(clipText)
                                        if (multi.size > 1) {
                                            onImportMultipleServers(multi)
                                            Toast.makeText(context, "${multi.size} nodos importados [OK]", Toast.LENGTH_SHORT).show()
                                        } else if (multi.size == 1) {
                                            onAddCustomServer(multi.first())
                                            Toast.makeText(context, "Nodo '${multi.first().name}' agregado [OK]", Toast.LENGTH_SHORT).show()
                                        } else {
                                            Toast.makeText(context, "Formato no reconocido. Usa '+ AGREGAR NODO' manual.", Toast.LENGTH_LONG).show()
                                            showAddForm = true
                                        }
                                    }
                                },
                                modifier = Modifier.fillMaxWidth()
                            )
                        }
                    }
                    servers.forEachIndexed { idx, srv ->
                        val isSelected = idx == selectedIndex
                        val pingMs = pingResults[srv.id]
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(16.dp))
                                .background(
                                    if (isSelected) Color(0x66004D73) else AeroOceanDeep.copy(alpha = 0.72f)
                                )
                                .border(
                                    width = if (isSelected) 1.5.dp else 1.dp,
                                    color = if (isSelected) AeroCyanEnd else AeroCyanStart.copy(alpha = 0.35f),
                                    shape = RoundedCornerShape(16.dp)
                                )
                                .clickable { onSelectServer(idx) }
                                .padding(horizontal = 12.dp, vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            AeroFlagBadge(
                                topHex = srv.flagTopHex,
                                midHex = srv.flagMidHex,
                                botHex = srv.flagBotHex,
                                modifier = Modifier
                                    .width(30.dp)
                                    .height(20.dp)
                            )
                            Spacer(modifier = Modifier.width(10.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = srv.name,
                                    color = AeroTextPrimary,
                                    fontSize = 12.5.sp,
                                    fontWeight = FontWeight.Bold,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                                Text(
                                    text = "${srv.protocol} • ${srv.host}:${srv.port} • ${if (srv.protocol in listOf("VMESS", "VLESS", "TROJAN")) srv.network else srv.recommendedMethod}",
                                    color = AeroTextSecondary,
                                    fontSize = 10.sp,
                                    fontFamily = FontFamily.Monospace,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                            Spacer(modifier = Modifier.width(6.dp))
                            when {
                                pingMs != null && pingMs >= 0 -> {
                                    Text(
                                        text = "$pingMs ms",
                                        color = AeroTerminalGreen,
                                        fontSize = 11.sp,
                                        fontWeight = FontWeight.ExtraBold
                                    )
                                }
                                pingMs != null && pingMs < 0 -> {
                                    Text(
                                        text = "Timeout",
                                        color = Color(0xFFFF8A80),
                                        fontSize = 10.5.sp,
                                        fontWeight = FontWeight.Bold
                                    )
                                }
                                isSelected -> {
                                    Text(
                                        text = "ACTIVO",
                                        color = AeroCyanEnd,
                                        fontSize = 10.sp,
                                        fontWeight = FontWeight.ExtraBold
                                    )
                                }
                            }
                            if (srv.id in customServerIds) {
                                Spacer(modifier = Modifier.width(6.dp))
                                Text(
                                    text = "🗑",
                                    color = Color(0xFFFF8A80),
                                    fontSize = 13.sp,
                                    modifier = Modifier
                                        .clip(RoundedCornerShape(50))
                                        .clickable { onDeleteCustomServer(srv) }
                                        .padding(horizontal = 4.dp, vertical = 2.dp)
                                )
                            }
                        }
                    }
                }

                if (showAddForm) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(max = 285.dp)
                            .verticalScroll(rememberScrollState())
                            .clip(RoundedCornerShape(16.dp))
                            .background(AeroOceanDeep.copy(alpha = 0.88f))
                            .border(1.dp, AeroBorderBright, RoundedCornerShape(16.dp))
                            .padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = "NUEVO NODO / SSHOCEAN",
                                color = AeroCyanEnd,
                                fontSize = 11.5.sp,
                                fontWeight = FontWeight.ExtraBold
                            )
                            Box(
                                modifier = Modifier
                                    .clip(RoundedCornerShape(50))
                                    .background(Color(0x6600F0FF))
                                    .border(1.dp, AeroCyanEnd, RoundedCornerShape(50))
                                    .clickable {
                                        val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                        val clipText = clipboard.primaryClip
                                            ?.takeIf { it.itemCount > 0 }
                                            ?.getItemAt(0)
                                            ?.coerceToText(context)
                                            ?.toString()
                                            .orEmpty()
                                        val multi = AeroServerParser.parseMultiple(clipText)
                                        if (multi.size > 1) {
                                            onImportMultipleServers(multi)
                                            Toast.makeText(context, "${multi.size} nodos importados desde portapapeles", Toast.LENGTH_SHORT).show()
                                            showAddForm = false
                                        } else if (multi.size == 1) {
                                            applyParsedServerToForm(multi.first())
                                            Toast.makeText(context, "Datos ${multi.first().protocol} detectados y cargados", Toast.LENGTH_SHORT).show()
                                        } else {
                                            Toast.makeText(context, "Copia enlaces vmess://, vless://, trojan://, ssh://, JSON o Base64", Toast.LENGTH_SHORT).show()
                                        }
                                    }
                                    .padding(horizontal = 10.dp, vertical = 4.dp)
                            ) {
                                Text(
                                    text = "PEGAR LOTE / URI",
                                    color = AeroTextPrimary,
                                    fontSize = 10.sp,
                                    fontWeight = FontWeight.ExtraBold
                                )
                            }
                        }

                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            listOf(
                                "VMESS", "VLESS", "TROJAN",
                                "HYSTERIA2",
                                "SHADOWSOCKS", "WIREGUARD",
                                "SSH_STUNNEL", "SSH_WS", "SSH_UDP",
                                "NOOBZVPN", "SSH", "XRAY_JSON", "DIRECT"
                            ).forEach { proto ->
                                val selected = newProtocol == proto
                                Box(
                                    modifier = Modifier
                                        .clip(RoundedCornerShape(50))
                                        .background(if (selected) Color(0x6600F0FF) else Color(0x44001E3C))
                                        .border(
                                            1.dp,
                                            if (selected) AeroCyanEnd else AeroBorderBright.copy(alpha = 0.45f),
                                            RoundedCornerShape(50)
                                        )
                                        .clickable {
                                            newProtocol = proto
                                            when (proto) {
                                                "SSH_STUNNEL" -> { newMethod = "SSL"; newTls = true; newPort = "443" }
                                                "SSH_WS", "NOOBZVPN" -> { newMethod = "HTTP"; newPort = "80" }
                                                "SSH_SLOWDNS" -> { newMethod = "SSH"; newPort = "53"; newTls = false }
                                                "SSH_UDP" -> { newMethod = "SSH"; newPort = "36712"; newTls = false }
                                                "HYSTERIA2", "HYSTERIA1", "SLOWUDP" -> { newMethod = "SSL"; newPort = "443"; newTls = true }
                                                "WIREGUARD" -> { newPort = "51820"; newTls = false }
                                                "OPENVPN" -> { newPort = "1194"; newTls = false }
                                                "SHADOWSOCKS" -> { newPort = "443"; newTls = false }
                                                "VMESS", "VLESS", "TROJAN", "XRAY_JSON" -> { newPort = "443"; newTls = true }
                                            }
                                        }
                                        .padding(horizontal = 10.dp, vertical = 5.dp)
                                ) {
                                    Text(
                                        text = proto,
                                        color = AeroTextPrimary,
                                        fontSize = 10.5.sp,
                                        fontWeight = FontWeight.Bold
                                    )
                                }
                            }
                        }

                        AeroDialogField(
                            value = newName,
                            onValueChange = { newName = it },
                            placeholder = "Nombre (ej. FR1 • SSHOcean VMess)"
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            AeroDialogField(
                                value = newHost,
                                onValueChange = { newHost = it },
                                placeholder = "Hostname / IP (fr1.v2mess.online)",
                                modifier = Modifier.weight(2f)
                            )
                            AeroDialogField(
                                value = newPort,
                                onValueChange = { newPort = it.filter { ch -> ch.isDigit() } },
                                placeholder = "443",
                                modifier = Modifier.weight(1f)
                            )
                        }

                        if (newProtocol == "VMESS" || newProtocol == "VLESS") {
                            AeroDialogField(
                                value = newUuid,
                                onValueChange = { newUuid = it },
                                placeholder = "UUID (4f093ff9-40fa-5e1a-...)"
                            )
                        }

                        if (newProtocol in listOf("SSH", "SSH_STUNNEL", "SSH_WS", "SSH_SLOWDNS", "SSH_UDP", "NOOBZVPN", "OPENVPN")) {
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                AeroDialogField(
                                    value = newUser,
                                    onValueChange = { newUser = it },
                                    placeholder = "Usuario",
                                    modifier = Modifier.weight(1f)
                                )
                                AeroDialogField(
                                    value = newPass,
                                    onValueChange = { newPass = it },
                                    placeholder = "Contraseña",
                                    isSecret = true,
                                    modifier = Modifier.weight(1f)
                                )
                            }
                            if (newProtocol == "SSH_SLOWDNS") {
                                AeroDialogField(
                                    value = newNsDomain,
                                    onValueChange = { newNsDomain = it },
                                    placeholder = "Nameserver NS (ej. ns1.ocean.net)"
                                )
                                AeroDialogField(
                                    value = newDnsPubKey,
                                    onValueChange = { newDnsPubKey = it },
                                    placeholder = "Public Key (dnstt)"
                                )
                            }
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                listOf("SSH", "SSL", "HTTP").forEach { method ->
                                    val selected = newMethod == method
                                    Box(
                                        modifier = Modifier
                                            .weight(1f)
                                            .clip(RoundedCornerShape(50))
                                            .background(if (selected) Color(0x6600F0FF) else Color(0x44001E3C))
                                            .border(
                                                1.dp,
                                                if (selected) AeroCyanEnd else AeroBorderBright.copy(alpha = 0.5f),
                                                RoundedCornerShape(50)
                                            )
                                            .clickable { newMethod = method }
                                            .padding(vertical = 5.dp),
                                        contentAlignment = Alignment.Center
                                    ) {
                                        Text(
                                            text = method,
                                            color = AeroTextPrimary,
                                            fontSize = 10.5.sp,
                                            fontWeight = FontWeight.Bold
                                        )
                                    }
                                }
                            }
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                AeroDialogField(
                                    value = newRemoteProxyHost,
                                    onValueChange = { newRemoteProxyHost = it },
                                    placeholder = "Proxy Remoto (opc.)",
                                    modifier = Modifier.weight(2f)
                                )
                                AeroDialogField(
                                    value = newRemoteProxyPort,
                                    onValueChange = { newRemoteProxyPort = it.filter { c -> c.isDigit() } },
                                    placeholder = "8080",
                                    modifier = Modifier.weight(1f)
                                )
                            }
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                AeroDialogField(
                                    value = newRemoteProxyUser,
                                    onValueChange = { newRemoteProxyUser = it },
                                    placeholder = "Proxy User (opc.)",
                                    modifier = Modifier.weight(1f)
                                )
                                AeroDialogField(
                                    value = newRemoteProxyPass,
                                    onValueChange = { newRemoteProxyPass = it },
                                    placeholder = "Proxy Pass (opc.)",
                                    isSecret = true,
                                    modifier = Modifier.weight(1f)
                                )
                            }
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.End,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Box(
                                    modifier = Modifier
                                        .clip(RoundedCornerShape(50))
                                        .background(if (newSshCompression) Color(0x665CE614) else Color(0x44001E3C))
                                        .border(1.dp, if (newSshCompression) AeroGreenStart else AeroBorderBright, RoundedCornerShape(50))
                                        .clickable { newSshCompression = !newSshCompression }
                                        .padding(horizontal = 10.dp, vertical = 7.dp)
                                ) {
                                    Text(
                                        text = if (newSshCompression) "ZLIB ON" else "ZLIB OFF",
                                        color = AeroTextPrimary,
                                        fontSize = 10.sp,
                                        fontWeight = FontWeight.Bold
                                    )
                                }
                            }
                            AeroDialogField(
                                value = newSshPrivateKey,
                                onValueChange = { newSshPrivateKey = it },
                                placeholder = "Llave Privada PEM (opcional)",
                                isSecret = true
                            )
                        } else if (newProtocol == "XRAY_JSON") {
                            Box(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .heightIn(min = 90.dp, max = 140.dp)
                                    .clip(RoundedCornerShape(14.dp))
                                    .background(Color(0x66011C38))
                                    .border(1.dp, AeroBorderBright, RoundedCornerShape(14.dp))
                                    .padding(10.dp)
                            ) {
                                BasicTextField(
                                    value = newCustomXrayJson,
                                    onValueChange = { newCustomXrayJson = it },
                                    cursorBrush = SolidColor(AeroCyanEnd),
                                    textStyle = TextStyle(
                                        color = AeroTerminalGreen,
                                        fontSize = 10.5.sp,
                                        fontFamily = FontFamily.Monospace
                                    ),
                                    modifier = Modifier.fillMaxWidth(),
                                    decorationBox = { inner ->
                                        if (newCustomXrayJson.isEmpty()) {
                                            Text(
                                                text = "Pega aquí tu JSON completo de Xray/V2Ray...",
                                                color = AeroTextSecondary,
                                                fontSize = 11.sp
                                            )
                                        }
                                        inner()
                                    }
                                )
                            }
                        } else if (newProtocol == "TROJAN") {
                            AeroDialogField(
                                value = newPass,
                                onValueChange = { newPass = it },
                                placeholder = "Password Trojan",
                                isSecret = true
                            )
                        } else if (newProtocol == "SHADOWSOCKS") {
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                AeroDialogField(
                                    value = newSecurity,
                                    onValueChange = { newSecurity = it },
                                    placeholder = "Cipher (aes-256-gcm)",
                                    modifier = Modifier.weight(1f)
                                )
                                AeroDialogField(
                                    value = newPass,
                                    onValueChange = { newPass = it },
                                    placeholder = "Password",
                                    isSecret = true,
                                    modifier = Modifier.weight(1f)
                                )
                            }
                        } else if (newProtocol == "WIREGUARD") {
                            AeroDialogField(
                                value = newWgPriv,
                                onValueChange = { newWgPriv = it },
                                placeholder = "PrivateKey (Base64)",
                                isSecret = true
                            )
                            AeroDialogField(
                                value = newWgPub,
                                onValueChange = { newWgPub = it },
                                placeholder = "PublicKey del Servidor"
                            )
                            AeroDialogField(
                                value = newWgAddr,
                                onValueChange = { newWgAddr = it },
                                placeholder = "Address (10.66.66.2/32)"
                            )
                        }

                        if (newProtocol in listOf("VMESS", "VLESS", "TROJAN")) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .horizontalScroll(rememberScrollState()),
                                horizontalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                listOf("ws", "httpupgrade", "xhttp", "grpc", "kcp", "tcp").forEach { net ->
                                    val selected = newNetwork == net
                                    Box(
                                        modifier = Modifier
                                            .clip(RoundedCornerShape(50))
                                            .background(if (selected) Color(0x665CE614) else Color(0x44001E3C))
                                            .border(
                                                1.dp,
                                                if (selected) AeroGreenStart else AeroBorderBright.copy(alpha = 0.45f),
                                                RoundedCornerShape(50)
                                            )
                                            .clickable {
                                                newNetwork = net
                                                if (net == "grpc" && newPath.startsWith("/")) {
                                                    newPath = "vmess-grpc"
                                                } else if (net == "ws" && !newPath.startsWith("/")) {
                                                    newPath = "/vmess"
                                                } else if (net == "httpupgrade" && newPath == "/vmess") {
                                                    newPath = "/vmess-httpupgrade"
                                                }
                                            }
                                            .padding(horizontal = 10.dp, vertical = 4.dp)
                                    ) {
                                        Text(
                                            text = net,
                                            color = AeroTextPrimary,
                                            fontSize = 10.sp,
                                            fontWeight = FontWeight.Bold
                                        )
                                    }
                                }
                            }
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                AeroDialogField(
                                    value = newPath,
                                    onValueChange = { newPath = it },
                                    placeholder = if (newNetwork == "grpc") "serviceName (vmess-grpc)" else "Path (/vmess)",
                                    modifier = Modifier.weight(2f)
                                )
                                if (newProtocol == "VMESS") {
                                    AeroDialogField(
                                        value = newAlterId,
                                        onValueChange = { newAlterId = it.filter { ch -> ch.isDigit() } },
                                        placeholder = "AlterId",
                                        modifier = Modifier.weight(1f)
                                    )
                                }
                            }
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                AeroDialogField(
                                    value = newHttpHostHeader,
                                    onValueChange = { newHttpHostHeader = it },
                                    placeholder = "Host Header HTTP/WS (opc.)",
                                    modifier = Modifier.weight(2f)
                                )
                                AeroDialogField(
                                    value = newAlpn,
                                    onValueChange = { newAlpn = it },
                                    placeholder = "ALPN (h2,http/1.1)",
                                    modifier = Modifier.weight(1f)
                                )
                            }
                            Row(
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                AeroDialogField(
                                    value = newFlow,
                                    onValueChange = { newFlow = it },
                                    placeholder = "Flow (xtls-rprx-vision)",
                                    modifier = Modifier.weight(1f)
                                )
                                Box(
                                    modifier = Modifier
                                        .clip(RoundedCornerShape(50))
                                        .background(if (newMuxEnabled) Color(0x665CE614) else Color(0x44001E3C))
                                        .border(1.dp, if (newMuxEnabled) AeroGreenStart else AeroBorderBright, RoundedCornerShape(50))
                                        .clickable { newMuxEnabled = !newMuxEnabled }
                                        .padding(horizontal = 10.dp, vertical = 7.dp)
                                ) {
                                    Text(
                                        text = if (newMuxEnabled) "MUX ON" else "MUX OFF",
                                        color = AeroTextPrimary,
                                        fontSize = 10.sp,
                                        fontWeight = FontWeight.Bold
                                    )
                                }
                            }
                            if (newProtocol == "VLESS") {
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    AeroDialogField(
                                        value = newRealityPbk,
                                        onValueChange = { newRealityPbk = it },
                                        placeholder = "REALITY PublicKey (pbk, opc.)",
                                        modifier = Modifier.weight(2f)
                                    )
                                    AeroDialogField(
                                        value = newRealitySid,
                                        onValueChange = { newRealitySid = it },
                                        placeholder = "ShortId (sid)",
                                        modifier = Modifier.weight(1f)
                                    )
                                }
                                AeroDialogField(
                                    value = newRealitySpx,
                                    onValueChange = { newRealitySpx = it },
                                    placeholder = "SpiderX (spx, opc.)"
                                )
                            }
                        }

                        if (newProtocol in listOf("HYSTERIA2", "HYSTERIA1", "SLOWUDP")) {
                            AeroDialogField(
                                value = newPass,
                                onValueChange = { newPass = it },
                                placeholder = "Auth / Password Hysteria",
                                isSecret = true
                            )
                            AeroDialogField(
                                value = newObfsPwd,
                                onValueChange = { newObfsPwd = it },
                                placeholder = "Obfs Salamander/Param (opc.)",
                                isSecret = true
                            )
                        }

                        Row(
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            AeroDialogField(
                                value = newSni,
                                onValueChange = { newSni = it },
                                placeholder = "SNI / Bug Host (opcional)",
                                modifier = Modifier.weight(1f)
                            )
                            Box(
                                modifier = Modifier
                                    .clip(RoundedCornerShape(50))
                                    .background(if (newTls) Color(0x665CE614) else Color(0x44001E3C))
                                    .border(
                                        1.dp,
                                        if (newTls) AeroGreenStart else AeroBorderBright,
                                        RoundedCornerShape(50)
                                    )
                                    .clickable { newTls = !newTls }
                                    .padding(horizontal = 12.dp, vertical = 8.dp)
                            ) {
                                Text(
                                    text = if (newTls) "TLS ON" else "TLS OFF",
                                    color = AeroTextPrimary,
                                    fontSize = 10.5.sp,
                                    fontWeight = FontWeight.ExtraBold
                                )
                            }
                        }

                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(38.dp)
                                .clip(RoundedCornerShape(50))
                                .background(
                                    Brush.horizontalGradient(
                                        listOf(AeroGreenStart, Color(0xFF14B866), AeroGreenEnd)
                                    )
                                )
                                .border(1.2.dp, Color.White, RoundedCornerShape(50))
                                .clickable {
                                    val cleanHost = if (newProtocol == "XRAY_JSON" && newHost.isBlank()) "127.0.0.1" else newHost.trim()
                                    if (cleanHost.isNotEmpty()) {
                                        val cleanName = newName.trim().ifBlank { "$newProtocol • $cleanHost" }
                                        val portNum = newPort.toIntOrNull()?.coerceIn(1, 65535) ?: 443
                                        onAddCustomServer(
                                            AeroServer(
                                                id = "custom_${System.currentTimeMillis()}",
                                                name = cleanName,
                                                host = cleanHost,
                                                port = portNum,
                                                recommendedMethod = if (newProtocol in listOf("SSH", "SSH_STUNNEL", "SSH_WS", "SSH_SLOWDNS", "SSH_UDP", "NOOBZVPN", "OPENVPN")) newMethod else if (newTls) "SSL" else "HTTP",
                                                flagTopHex = 0xFF00D4FF,
                                                flagMidHex = 0xFFFFFFFF,
                                                flagBotHex = 0xFF006A44,
                                                protocol = newProtocol,
                                                username = newUser.trim(),
                                                password = newPass,
                                                uuid = newUuid.trim(),
                                                alterId = newAlterId.toIntOrNull() ?: 0,
                                                security = newSecurity.trim().ifBlank { "auto" },
                                                network = newNetwork,
                                                path = newPath.trim().ifBlank { "/vmess" },
                                                tls = newTls,
                                                sni = newSni.trim().ifBlank { cleanHost },
                                                allowInsecure = false,
                                                wgPrivateKey = newWgPriv.trim(),
                                                wgPublicKey = newWgPub.trim(),
                                                wgAddress = newWgAddr.trim().ifBlank { "10.66.66.2/32" },
                                                nsDomain = newNsDomain.trim(),
                                                dnsPublicKey = newDnsPubKey.trim(),
                                                realityPublicKey = newRealityPbk.trim(),
                                                realityShortId = newRealitySid.trim(),
                                                realityFingerprint = newRealityFp.trim().ifBlank { "chrome" },
                                                flow = newFlow.trim(),
                                                obfsType = newObfsType.trim().ifBlank {
                                                    if (newObfsPwd.isNotBlank()) "salamander" else ""
                                                },
                                                obfsPassword = newObfsPwd.trim(),
                                                portHopping = newPortHopping.trim(),
                                                alpn = newAlpn.trim().ifBlank { "h2,http/1.1" },
                                                remoteProxyHost = newRemoteProxyHost.trim(),
                                                remoteProxyPort = newRemoteProxyPort.toIntOrNull()?.coerceIn(1, 65535) ?: 8080,
                                                remoteProxyUser = newRemoteProxyUser.trim(),
                                                remoteProxyPass = newRemoteProxyPass,
                                                sshPrivateKey = newSshPrivateKey.trim(),
                                                sshCompression = newSshCompression,
                                                udpgwPort = newUdpgwPort.toIntOrNull()?.coerceIn(1, 65535) ?: 7300,
                                                httpHostHeader = newHttpHostHeader.trim(),
                                                realitySpiderX = newRealitySpx.trim(),
                                                muxEnabled = newMuxEnabled,
                                                customXrayJson = newCustomXrayJson.trim()
                                            )
                                        )
                                        newName = ""
                                        newHost = ""
                                        newPort = "443"
                                        newUser = ""
                                        newPass = ""
                                        newUuid = ""
                                        newSni = ""
                                        newRealityPbk = ""
                                        newRealitySid = ""
                                        newObfsPwd = ""
                                        newPortHopping = ""
                                        newRemoteProxyHost = ""
                                        newCustomXrayJson = ""
                                        showAddForm = false
                                    }
                                },
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                text = "GUARDAR NODO",
                                color = AeroTextPrimary,
                                fontSize = 12.sp,
                                fontWeight = FontWeight.ExtraBold
                            )
                        }
                    }
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .height(42.dp)
                            .clip(RoundedCornerShape(50))
                            .background(
                                Brush.horizontalGradient(listOf(Color(0xFF0A6C82), Color(0xFF14A8B8)))
                            )
                            .border(1.2.dp, Color.White, RoundedCornerShape(50))
                            .clickable(enabled = !isPinging) {
                                isPinging = true
                                scope.launch {
                                    val measured = servers.map { srv ->
                                        async {
                                            srv.id to AeroServerRepository.measureServerPing(srv.host, srv.port)
                                        }
                                    }.awaitAll().toMap()
                                    pingResults = measured
                                    isPinging = false
                                }
                            },
                        contentAlignment = Alignment.Center
                    ) {
                        Text(
                            text = if (isPinging) "MIDIENDO..." else "MEDIR PING",
                            color = AeroTextPrimary,
                            fontSize = 11.5.sp,
                            fontWeight = FontWeight.ExtraBold
                        )
                    }

                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .height(42.dp)
                            .clip(RoundedCornerShape(50))
                            .background(
                                Brush.horizontalGradient(
                                    listOf(AeroGreenStart, Color(0xFF14B866), AeroGreenEnd)
                                )
                            )
                            .border(1.2.dp, Color.White, RoundedCornerShape(50))
                            .clickable { showAddForm = !showAddForm },
                        contentAlignment = Alignment.Center
                    ) {
                        Text(
                            text = if (showAddForm) "CANCELAR" else "+ AGREGAR NODO",
                            color = AeroTextPrimary,
                            fontSize = 11.5.sp,
                            fontWeight = FontWeight.ExtraBold
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun AeroDialogField(
    value: String,
    onValueChange: (String) -> Unit,
    placeholder: String,
    modifier: Modifier = Modifier,
    isSecret: Boolean = false
) {
    var reveal by remember { mutableStateOf(false) }
    Box(
        modifier = modifier
            .fillMaxWidth()
            .height(36.dp)
            .clip(RoundedCornerShape(50))
            .background(Color(0x66011C38))
            .border(1.dp, AeroBorderBright, RoundedCornerShape(50))
            .padding(horizontal = 12.dp),
        contentAlignment = Alignment.CenterStart
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {
            BasicTextField(
                value = value,
                onValueChange = onValueChange,
                singleLine = true,
                visualTransformation = if (isSecret && !reveal) PasswordVisualTransformation() else VisualTransformation.None,
                cursorBrush = SolidColor(AeroCyanEnd),
                textStyle = TextStyle(
                    color = AeroTextPrimary,
                    fontSize = 12.sp,
                    fontFamily = FontFamily.Monospace
                ),
                modifier = Modifier.weight(1f),
                decorationBox = { inner ->
                    if (value.isEmpty()) {
                        Text(
                            text = placeholder,
                            color = AeroTextSecondary,
                            fontSize = 11.5.sp
                        )
                    }
                    inner()
                }
            )
            if (isSecret) {
                Spacer(modifier = Modifier.width(6.dp))
                Text(
                    text = if (reveal) "🙈" else "👁",
                    color = AeroCyanEnd,
                    fontSize = 12.sp,
                    modifier = Modifier
                        .clip(RoundedCornerShape(50))
                        .clickable { reveal = !reveal }
                        .padding(horizontal = 4.dp, vertical = 2.dp)
                )
            }
        }
    }
}

@Composable
private fun AeroFlagBadge(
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
