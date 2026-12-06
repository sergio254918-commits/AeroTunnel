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
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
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
    var methodIndex by remember { mutableIntStateOf(0) }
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
internal fun AeroCheckboxRow(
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
