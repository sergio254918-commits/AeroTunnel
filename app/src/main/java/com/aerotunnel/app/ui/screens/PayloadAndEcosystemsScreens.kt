package com.aerotunnel.app.ui.screens

import androidx.annotation.DrawableRes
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
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.aerotunnel.app.R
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

private fun buildTemplatePayload(
    template: String,
    injectionMode: String,
    method: String,
    host: String,
    onlineHost: Boolean,
    keepAlive: Boolean,
    forwardHost: Boolean,
    injectUa: Boolean,
    delaySplit: Boolean,
    reverseProxy: Boolean,
    webSocketUpgrade: Boolean,
    proxyAuth: Boolean,
    rotateHosts: Boolean
): String {
    val cleanHost = host.trim().ifBlank { "cdn.aerotunnel.net" }
    val hostToken = if (rotateHosts && cleanHost.contains(";")) {
        "[rotate=$cleanHost]"
    } else if (rotateHosts) {
        "[rotate=$cleanHost;edge.$cleanHost]"
    } else {
        cleanHost
    }

    val targetExpr = when (injectionMode) {
        "Front Query" -> "$hostToken@[host_port]"
        "Back Query" -> "[host_port]?host=$hostToken"
        else -> "[host_port]"
    }

    val headersBlock = buildString {
        append("\nHost: $hostToken[crlf]")
        if (onlineHost) append("\nX-Online-Host: $hostToken[crlf]")
        if (forwardHost) append("\nX-Forward-Host: $hostToken[crlf]")
        if (reverseProxy) append("\nX-Forwarded-For: [host][crlf]")
        if (webSocketUpgrade || template == "WebSocket") {
            append("\nUpgrade: websocket[crlf]\nConnection: Upgrade[crlf]")
        }
        if (injectUa) append("\nUser-Agent: [ua][crlf]")
        if (proxyAuth) append("\n[auth]")
        if (keepAlive) append("\nConnection: Keep-Alive[crlf]")
        append("[crlf]")
    }

    val primaryLine = when (template) {
        "SSL/SNI" -> "$method $targetExpr [protocol][crlf]\nHost: [sni][crlf]" +
            (if (onlineHost) "\nX-Online-Host: $hostToken[crlf]" else "") +
            (if (injectUa) "\nUser-Agent: [ua][crlf]" else "") +
            (if (keepAlive) "\nConnection: Keep-Alive[crlf][crlf]" else "[crlf]")
        else -> "$method $targetExpr [protocol][crlf]$headersBlock"
    }

    val splitTag = if (delaySplit || injectionMode == "Delay Split") "[delay_split]" else "[split]"

    return when (injectionMode) {
        "Split", "Delay Split" ->
            "GET / [protocol][crlf]\nHost: $hostToken[crlf]\n$splitTag$primaryLine"
        "Front Inject" ->
            "GET http://$hostToken/ [protocol][crlf]\nHost: $hostToken[crlf]\n$splitTag$primaryLine"
        "Back Inject" ->
            "$primaryLine$splitTag$method [host_port] [protocol][crlf]\nHost: $hostToken[crlf][crlf]"
        "Dual Connect" ->
            "CONNECT [host_port] [protocol][crlf]\nHost: $hostToken[crlf][crlf]$splitTag" +
                "CONNECT [host_port] [protocol][crlf]$headersBlock"
        else -> {
            if (template == "Fronting") {
                "GET / [protocol][crlf]\nHost: $hostToken[crlf]\n$splitTag$method [host_port] [protocol][crlf]\nHost: [host][crlf][crlf]"
            } else {
                if (delaySplit) "GET / [protocol][crlf]\nHost: $hostToken[crlf][delay_split]$primaryLine"
                else primaryLine
            }
        }
    }
}

@Composable
fun PayloadGeneratorScreen(
    initialHost: String = "cdn.aerotunnel.net",
    currentPayload: String = "",
    onGeneratePayload: (String) -> Unit,
    onBack: () -> Unit,
    modifier: Modifier = Modifier
) {
    var hostInput by remember { mutableStateOf(initialHost) }
    val methods = listOf("CONNECT", "GET", "POST", "PUT", "HEAD", "OPTIONS", "PATCH")
    var methodIndex by remember { mutableStateOf(0) }
    val injectionModes = listOf(
        "Normal", "Split", "Delay Split", "Front Inject", "Back Inject", "Front Query", "Back Query", "Dual Connect"
    )
    var selectedInjectionMode by remember { mutableStateOf("Normal") }
    val templates = listOf("WebSocket", "Directo", "Fronting", "SSL/SNI")
    var selectedTemplate by remember { mutableStateOf("Directo") }

    var onlineHost by remember { mutableStateOf(true) }
    var keepAlive by remember { mutableStateOf(true) }
    var forwardHost by remember { mutableStateOf(false) }
    var injectUa by remember { mutableStateOf(false) }
    var delaySplit by remember { mutableStateOf(false) }
    var reverseProxy by remember { mutableStateOf(false) }
    var webSocketUpgrade by remember { mutableStateOf(false) }
    var proxyAuth by remember { mutableStateOf(false) }
    var rotateHosts by remember { mutableStateOf(false) }

    val quickTags = listOf(
        "[auth]", "[lfcr]", "[random]", "[netData]", "[delay_split]",
        "[split]", "[rotate=a.com;b.com]", "[host_port]", "[crlf]", "[sni]", "[ua]"
    )

    var previewText by remember {
        mutableStateOf(
            currentPayload.ifBlank {
                buildTemplatePayload(
                    template = selectedTemplate,
                    injectionMode = selectedInjectionMode,
                    method = methods[methodIndex],
                    host = initialHost,
                    onlineHost = onlineHost,
                    keepAlive = keepAlive,
                    forwardHost = forwardHost,
                    injectUa = injectUa,
                    delaySplit = delaySplit,
                    reverseProxy = reverseProxy,
                    webSocketUpgrade = webSocketUpgrade,
                    proxyAuth = proxyAuth,
                    rotateHosts = rotateHosts
                )
            }
        )
    }

    fun regeneratePreview(
        template: String = selectedTemplate,
        injMode: String = selectedInjectionMode,
        method: String = methods[methodIndex],
        host: String = hostInput,
        online: Boolean = onlineHost,
        alive: Boolean = keepAlive,
        fwd: Boolean = forwardHost,
        ua: Boolean = injectUa,
        dSplit: Boolean = delaySplit,
        revProxy: Boolean = reverseProxy,
        wsUp: Boolean = webSocketUpgrade,
        pAuth: Boolean = proxyAuth,
        rotate: Boolean = rotateHosts
    ) {
        previewText = buildTemplatePayload(
            template, injMode, method, host, online, alive, fwd, ua, dSplit, revProxy, wsUp, pAuth, rotate
        )
    }

    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState()),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Spacer(modifier = Modifier.height(4.dp))

        AeroGlossyPill(
            text = "GENERADOR DE PAYLOAD",
            isGreen = true,
            onClick = onBack
        )

        Spacer(modifier = Modifier.height(10.dp))

        AeroGlassCard(
            modifier = Modifier.fillMaxWidth(),
            cornerRadius = 24.dp,
            contentPadding = PaddingValues(16.dp)
        ) {
            Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Text(
                    text = "GENERADOR DE PAYLOAD PRO",
                    color = AeroTextPrimary,
                    fontSize = 15.5.sp,
                    fontWeight = FontWeight.ExtraBold,
                    textAlign = TextAlign.Center,
                    modifier = Modifier.fillMaxWidth()
                )

                // Plantillas rápidas
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    templates.forEach { tpl ->
                        val active = selectedTemplate == tpl
                        Box(
                            modifier = Modifier
                                .clip(RoundedCornerShape(50))
                                .background(if (active) Color(0x6600F0FF) else Color(0x44001E3C))
                                .border(
                                    1.dp,
                                    if (active) AeroCyanEnd else AeroBorderBright.copy(alpha = 0.45f),
                                    RoundedCornerShape(50)
                                )
                                .clickable {
                                    selectedTemplate = tpl
                                    regeneratePreview(template = tpl)
                                }
                                .padding(horizontal = 12.dp, vertical = 5.dp)
                        ) {
                            Text(
                                text = tpl,
                                color = if (active) AeroCyanEnd else AeroTextPrimary,
                                fontSize = 11.sp,
                                fontWeight = FontWeight.Bold
                            )
                        }
                    }
                }

                // Modos de Inyección (HTTP Injector)
                Text(
                    text = "MODO DE INYECCIÓN",
                    color = AeroCyanEnd,
                    fontSize = 10.5.sp,
                    fontWeight = FontWeight.ExtraBold
                )
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    injectionModes.forEach { mode ->
                        val active = selectedInjectionMode == mode
                        Box(
                            modifier = Modifier
                                .clip(RoundedCornerShape(50))
                                .background(if (active) Color(0x665CE614) else Color(0x44001E3C))
                                .border(
                                    1.dp,
                                    if (active) AeroGreenStart else AeroBorderBright.copy(alpha = 0.45f),
                                    RoundedCornerShape(50)
                                )
                                .clickable {
                                    selectedInjectionMode = mode
                                    regeneratePreview(injMode = mode)
                                }
                                .padding(horizontal = 10.dp, vertical = 5.dp)
                        ) {
                            Text(
                                text = mode,
                                color = AeroTextPrimary,
                                fontSize = 10.5.sp,
                                fontWeight = FontWeight.Bold
                            )
                        }
                    }
                }

                // Campo URL/Host
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(44.dp)
                        .clip(RoundedCornerShape(50))
                        .background(Color(0x55001E3C))
                        .border(1.5.dp, AeroBorderBright, RoundedCornerShape(50))
                        .padding(horizontal = 16.dp),
                    contentAlignment = Alignment.CenterStart
                ) {
                    BasicTextField(
                        value = hostInput,
                        onValueChange = {
                            hostInput = it
                            regeneratePreview(host = it)
                        },
                        singleLine = true,
                        cursorBrush = SolidColor(AeroCyanEnd),
                        textStyle = TextStyle(
                            color = AeroTextPrimary,
                            fontSize = 13.5.sp,
                            fontWeight = FontWeight.SemiBold
                        ),
                        modifier = Modifier.fillMaxWidth(),
                        decorationBox = { innerTextField ->
                            if (hostInput.isEmpty()) {
                                Text(
                                    text = "URL/Host (separa varios con ;)",
                                    color = AeroTextSecondary,
                                    fontSize = 13.sp
                                )
                            }
                            innerTextField()
                        }
                    )
                }

                // Selector Método HTTP
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text(
                        text = "Método:",
                        color = AeroTextPrimary,
                        fontSize = 14.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                    Spacer(modifier = Modifier.width(12.dp))
                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .height(40.dp)
                            .clip(RoundedCornerShape(50))
                            .background(Color(0x5500264D))
                            .border(1.2.dp, AeroBorderBright, RoundedCornerShape(50))
                            .clickable {
                                methodIndex = (methodIndex + 1) % methods.size
                                regeneratePreview(method = methods[methodIndex])
                            }
                            .padding(horizontal = 16.dp),
                        contentAlignment = Alignment.CenterStart
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = methods[methodIndex],
                                color = AeroTextPrimary,
                                fontSize = 14.sp,
                                fontWeight = FontWeight.Bold
                            )
                            Text(
                                text = "⌄",
                                color = AeroCyanEnd,
                                fontSize = 16.sp,
                                fontWeight = FontWeight.ExtraBold
                            )
                        }
                    }
                }

                // Checkboxes
                AeroCheckboxRow("Online Host (X-Online-Host)", onlineHost) {
                    onlineHost = it; regeneratePreview(online = it)
                }
                AeroCheckboxRow("Keep-Alive", keepAlive) {
                    keepAlive = it; regeneratePreview(alive = it)
                }
                AeroCheckboxRow("Forward Host (X-Forward-Host)", forwardHost) {
                    forwardHost = it; regeneratePreview(fwd = it)
                }
                AeroCheckboxRow("Reverse Proxy (X-Forwarded-For)", reverseProxy) {
                    reverseProxy = it; regeneratePreview(revProxy = it)
                }
                AeroCheckboxRow("WebSocket Upgrade", webSocketUpgrade) {
                    webSocketUpgrade = it; regeneratePreview(wsUp = it)
                }
                AeroCheckboxRow("User-Agent ([ua])", injectUa) {
                    injectUa = it; regeneratePreview(ua = it)
                }
                AeroCheckboxRow("Proxy Auth ([auth])", proxyAuth) {
                    proxyAuth = it; regeneratePreview(pAuth = it)
                }
                AeroCheckboxRow("Rotate Hosts ([rotate=...])", rotateHosts) {
                    rotateHosts = it; regeneratePreview(rotate = it)
                }
                AeroCheckboxRow("Delay Split ([delay_split])", delaySplit) {
                    delaySplit = it; regeneratePreview(dSplit = it)
                }

                // Chips para insertar etiquetas
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    quickTags.forEach { tag ->
                        Box(
                            modifier = Modifier
                                .clip(RoundedCornerShape(10.dp))
                                .background(Color(0x55011C38))
                                .border(1.dp, AeroCyanStart.copy(alpha = 0.55f), RoundedCornerShape(10.dp))
                                .clickable { previewText += tag }
                                .padding(horizontal = 8.dp, vertical = 4.dp)
                        ) {
                            Text(
                                text = tag,
                                color = AeroTerminalGreen,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 10.5.sp,
                                fontWeight = FontWeight.Bold
                            )
                        }
                    }
                }

                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(
                        text = "VISTA PREVIA EDITABLE EN VIVO",
                        color = AeroCyanEnd,
                        fontSize = 10.5.sp,
                        fontWeight = FontWeight.ExtraBold,
                        letterSpacing = 0.8.sp
                    )
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 76.dp, max = 120.dp)
                            .clip(RoundedCornerShape(14.dp))
                            .background(AeroOceanDeep.copy(alpha = 0.82f))
                            .border(1.dp, AeroCyanStart.copy(alpha = 0.5f), RoundedCornerShape(14.dp))
                            .padding(10.dp)
                    ) {
                        BasicTextField(
                            value = previewText,
                            onValueChange = { previewText = it },
                            cursorBrush = SolidColor(AeroCyanEnd),
                            textStyle = TextStyle(
                                color = AeroTerminalGreen,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 11.sp,
                                lineHeight = 15.sp
                            ),
                            modifier = Modifier.fillMaxWidth()
                        )
                    }
                }

                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(50.dp)
                        .clip(RoundedCornerShape(50))
                        .background(
                            brush = Brush.verticalGradient(
                                colors = listOf(AeroGreenStart, Color(0xFF14B866), AeroGreenEnd)
                            )
                        )
                        .border(1.8.dp, Color(0xDDFFFFFF), RoundedCornerShape(50))
                        .clickable {
                            val finalPayload = previewText.trim().ifBlank {
                                buildTemplatePayload(
                                    template = selectedTemplate,
                                    injectionMode = selectedInjectionMode,
                                    method = methods[methodIndex],
                                    host = hostInput,
                                    onlineHost = onlineHost,
                                    keepAlive = keepAlive,
                                    forwardHost = forwardHost,
                                    injectUa = injectUa,
                                    delaySplit = delaySplit,
                                    reverseProxy = reverseProxy,
                                    webSocketUpgrade = webSocketUpgrade,
                                    proxyAuth = proxyAuth,
                                    rotateHosts = rotateHosts
                                )
                            }
                            onGeneratePayload(finalPayload)
                        },
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = "GENERAR",
                        color = AeroTextPrimary,
                        fontSize = 18.sp,
                        fontWeight = FontWeight.ExtraBold,
                        letterSpacing = 1.5.sp
                    )
                }
            }
        }
    }
}

@Composable
private fun AeroCheckboxRow(
    label: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable { onCheckedChange(!checked) }
            .padding(vertical = 2.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            text = label,
            color = AeroTextPrimary,
            fontSize = 13.sp,
            fontWeight = FontWeight.Medium
        )
        Box(
            modifier = Modifier
                .size(24.dp)
                .clip(RoundedCornerShape(7.dp))
                .background(if (checked) Color(0x5500B862) else Color(0x44001E3C))
                .border(
                    1.5.dp,
                    if (checked) AeroGreenStart else AeroBorderBright,
                    RoundedCornerShape(7.dp)
                ),
            contentAlignment = Alignment.Center
        ) {
            if (checked) {
                Text(
                    text = "✓",
                    color = AeroGreenStart,
                    fontSize = 16.sp,
                    fontWeight = FontWeight.ExtraBold
                )
            }
        }
    }
}

private data class EcosystemCardData(
    val id: String,
    val title: String,
    val subtitle: String,
    @param:DrawableRes val iconRes: Int
)

@Composable
fun EcosystemsScreen(
    activeEcosystem: String,
    onSelectEcosystem: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    val ecosystems = listOf(
        EcosystemCardData(
            id = "SSH",
            title = "ECOSISTEMA\nSSH",
            subtitle = "Túnel Directo, Proxy+Payload, SSL/TLS & SlowDNS",
            iconRes = R.drawable.herramienta_payload
        ),
        EcosystemCardData(
            id = "V2RAY & XRAY",
            title = "ECOSISTEMA\nV2RAY & XRAY",
            subtitle = "VMess, VLESS, Reality, XHTTP, Trojan & WireGuard",
            iconRes = R.drawable.herramienta_dns
        ),
        EcosystemCardData(
            id = "UDP Y HYSTERIA",
            title = "UDP Y\nHYSTERIA",
            subtitle = "QUIC Hysteria2, Salamander & Gaming Baja Latencia",
            iconRes = R.drawable.herramienta_speedtest
        ),
        EcosystemCardData(
            id = "LOCAL_INSPECTOR",
            title = "MONITOR LOCAL\n(PCAPDROID)",
            subtitle = "Inspección de tráfico, Firewall y .PCAP/.HAR sin servidor VPN remoto",
            iconRes = R.drawable.herramienta_escaner_sni
        )
    )

    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState()),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text(
            text = "ECOSISTEMAS DE CONEXIÓN",
            color = AeroTextPrimary,
            fontSize = 18.sp,
            fontWeight = FontWeight.ExtraBold,
            letterSpacing = 1.sp,
            textAlign = TextAlign.Center
        )

        ecosystems.forEach { item ->
            val isSelected = activeEcosystem == item.id
            AeroGlassCard(
                modifier = Modifier.fillMaxWidth(),
                cornerRadius = 22.dp,
                contentPadding = PaddingValues(14.dp),
                onClick = { onSelectEcosystem(item.id) }
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Image(
                        painter = painterResource(id = item.iconRes),
                        contentDescription = item.title,
                        modifier = Modifier.size(80.dp),
                        contentScale = ContentScale.Fit
                    )
                    Spacer(modifier = Modifier.width(12.dp))
                    Column(
                        modifier = Modifier.weight(1f),
                        horizontalAlignment = Alignment.End
                    ) {
                        Text(
                            text = item.title,
                            color = AeroTextPrimary,
                            fontSize = 16.sp,
                            fontWeight = FontWeight.ExtraBold,
                            textAlign = TextAlign.End,
                            lineHeight = 19.sp
                        )
                        Spacer(modifier = Modifier.height(4.dp))
                        Text(
                            text = item.subtitle,
                            color = AeroTextSecondary,
                            fontSize = 11.sp,
                            textAlign = TextAlign.End
                        )
                        Spacer(modifier = Modifier.height(10.dp))
                        AeroGlossyPill(
                            text = if (isSelected) "ACTIVO ✓" else "SELECCIONAR",
                            isGreen = isSelected,
                            onClick = { onSelectEcosystem(item.id) }
                        )
                    }
                }
            }
        }
    }
}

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
                subtitle = "Tráfico privado geoip:private directo sin pasar por proxy remoto",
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
            // Perfil .ARG v5 AES-256-GCM
            if (isLocked) {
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
                    title = "Bloquear Perfil .ARG v5 (AES-256-GCM)",
                    subtitle = "Cifra Payload, Servidor, Proxy y SNI al exportar (.arg)",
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
