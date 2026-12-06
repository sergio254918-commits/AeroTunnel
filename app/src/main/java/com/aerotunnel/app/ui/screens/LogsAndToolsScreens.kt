package com.aerotunnel.app.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.widget.Toast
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
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import com.aerotunnel.app.R
import com.aerotunnel.app.data.AeroServer
import com.aerotunnel.app.data.AeroServerParser
import com.aerotunnel.app.network.NetworkScanResult
import com.aerotunnel.app.network.NetworkTools
import com.aerotunnel.app.ui.components.AeroGlassCard
import com.aerotunnel.app.ui.theme.AeroBorderBright
import com.aerotunnel.app.ui.theme.AeroCyanEnd
import com.aerotunnel.app.ui.theme.AeroCyanStart
import com.aerotunnel.app.ui.theme.AeroGreenEnd
import com.aerotunnel.app.ui.theme.AeroGreenStart
import com.aerotunnel.app.ui.theme.AeroOceanDeep
import com.aerotunnel.app.ui.theme.AeroTerminalGreen
import com.aerotunnel.app.ui.theme.AeroTextPrimary
import com.aerotunnel.app.ui.theme.AeroTextSecondary
import com.aerotunnel.app.vpn.AeroVpnService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

internal fun filterLogLines(logs: List<String>, selectedFilter: String): List<String> {
    if (selectedFilter == "TODO") return logs
    return logs.filter { line ->
        when (selectedFilter) {
            "VPN" -> line.contains("VPN", true) ||
                line.contains("TUN", true) ||
                line.contains("Handshake", true) ||
                line.contains("Auto-Reconexión", true) ||
                line.contains("SISTEMA", true)
            "XRAY" -> line.contains("Xray", true)
            "SSH" -> line.contains("SSH", true) || line.contains("SlowDNS", true)
            "FIREWALL" -> line.contains("Firewall", true) || line.contains("AdBlock", true)
            "PCAP" -> line.contains("PCAP", true) || line.contains("TapBridge", true)
            else -> true
        }
    }
}

@Composable
fun LogsScreen(
    logs: List<String>,
    onClearLogs: () -> Unit,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    val listState = rememberLazyListState()
    var selectedFilter by remember { mutableStateOf("TODO") }

    val filteredLogs = remember(logs, selectedFilter) {
        filterLogLines(logs, selectedFilter)
    }

    LaunchedEffect(filteredLogs.size, filteredLogs.lastOrNull()) {
        if (filteredLogs.isNotEmpty()) {
            listState.animateScrollToItem(filteredLogs.lastIndex)
        }
    }

    Column(
        modifier = modifier.fillMaxSize(),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Spacer(modifier = Modifier.height(2.dp))

        // Filtros rápidos de logs
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            listOf("TODO", "VPN", "XRAY", "SSH", "FIREWALL", "PCAP").forEach { tag ->
                val active = selectedFilter == tag
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(50))
                        .background(if (active) Color(0x7700F0FF) else Color(0x44001E3C))
                        .border(
                            1.dp,
                            if (active) AeroCyanEnd else AeroBorderBright.copy(alpha = 0.45f),
                            RoundedCornerShape(50)
                        )
                        .clickable { selectedFilter = tag }
                        .padding(horizontal = 10.dp, vertical = 4.dp)
                ) {
                    Text(
                        text = tag,
                        color = if (active) Color.White else AeroTextSecondary,
                        fontSize = 10.5.sp,
                        fontWeight = FontWeight.ExtraBold
                    )
                }
            }
        }

        Spacer(modifier = Modifier.height(6.dp))

        // Consola Aero Glass de Logs
        AeroGlassCard(
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f),
            cornerRadius = 22.dp,
            contentPadding = PaddingValues(14.dp)
        ) {
            if (filteredLogs.isEmpty()) {
                Text(
                    text = "[SISTEMA] Sin registros para el filtro '$selectedFilter'.",
                    color = AeroTextSecondary,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 12.sp
                )
            } else {
                LazyColumn(
                    state = listState,
                    modifier = Modifier.fillMaxSize(),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    itemsIndexed(filteredLogs, key = { idx, line -> "${idx}_${line.hashCode()}" }) { _, line ->
                        Text(
                            text = line,
                            color = when {
                                line.contains("CONECTADO") || line.contains("OK") || line.contains("✓") -> AeroTerminalGreen
                                line.contains("✗") || line.contains("Error") || line.contains("Bloqueado") || line.contains("revocado") -> Color(0xFFFF8A80)
                                else -> AeroTextPrimary
                            },
                            fontFamily = FontFamily.Monospace,
                            fontSize = 11.5.sp,
                            lineHeight = 16.sp
                        )
                    }
                }
            }
        }

        Spacer(modifier = Modifier.height(10.dp))

        // Botones LIMPIAR y COPIAR
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            AeroGlassCard(
                modifier = Modifier
                    .weight(1f)
                    .height(50.dp),
                cornerRadius = 26.dp,
                contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                onClick = onClearLogs
            ) {
                Row(
                    modifier = Modifier.fillMaxSize(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.Center
                ) {
                    Text(
                        text = "🗑",
                        color = AeroCyanEnd,
                        fontSize = 16.sp
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = "LIMPIAR",
                        color = AeroTextPrimary,
                        fontWeight = FontWeight.ExtraBold,
                        fontSize = 14.sp,
                        letterSpacing = 1.sp
                    )
                }
            }

            AeroGlassCard(
                modifier = Modifier
                    .weight(1f)
                    .height(50.dp),
                cornerRadius = 26.dp,
                contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                onClick = {
                    val clipboard =
                        context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                    val clip = ClipData.newPlainText("AeroTunnel Logs", filteredLogs.joinToString("\n"))
                    clipboard.setPrimaryClip(clip)
                    Toast.makeText(context, "Logs copiados al portapapeles", Toast.LENGTH_SHORT)
                        .show()
                }
            ) {
                Row(
                    modifier = Modifier.fillMaxSize(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.Center
                ) {
                    Image(
                        painter = painterResource(id = R.drawable.icono_logs),
                        contentDescription = "Copiar",
                        modifier = Modifier.size(22.dp),
                        contentScale = ContentScale.Fit
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = "COPIAR",
                        color = AeroTextPrimary,
                        fontWeight = FontWeight.ExtraBold,
                        fontSize = 14.sp,
                        letterSpacing = 1.sp
                    )
                }
            }
        }

        Spacer(modifier = Modifier.height(6.dp))
    }
}

private data class AeroToolItem(
    val id: String,
    val title: String,
    @param:DrawableRes val iconRes: Int
)

private data class DnsPreset(
    val label: String,
    val primary: String,
    val secondary: String
)

private val dnsPresets = listOf(
    DnsPreset("Cloudflare", "1.1.1.1", "1.0.0.1"),
    DnsPreset("Google", "8.8.8.8", "8.8.4.4"),
    DnsPreset("Quad9", "9.9.9.9", "149.112.112.112"),
    DnsPreset("AdGuard", "94.140.14.14", "94.140.15.15")
)

@Composable
fun ToolsScreen(
    activeDnsPrimary: String = "1.1.1.1",
    activeDnsSecondary: String = "1.0.0.1",
    activeDnsMode: String = "UDP",
    activeProxyPort: Int = 8080,
    onOpenPayloadGenerator: () -> Unit,
    onToolLog: (String) -> Unit,
    onApplyCleanIp: (String) -> Unit = {},
    onApplySniHost: (String) -> Unit = {},
    onApplyDns: (String, String) -> Unit = { _, _ -> },
    onChangeDnsMode: (String) -> Unit = {},
    onImportServers: (List<AeroServer>) -> Unit = {},
    modifier: Modifier = Modifier
) {
    val tools = listOf(
        AeroToolItem("payload", "GENERADOR\nDE PAYLOAD", R.drawable.herramienta_payload),
        AeroToolItem("host_checker", "HOST CHECKER\nHTTP", R.drawable.herramienta_escaner_sni),
        AeroToolItem("ip_hunter", "CAZADOR\nDE IP", R.drawable.herramienta_cazador_ip),
        AeroToolItem("sni_scanner", "ESCÁNER\nSNI / TLS", R.drawable.herramienta_escaner_sni),
        AeroToolItem("dns_changer", "CAMBIADOR\nDNS / DoH", R.drawable.herramienta_dns),
        AeroToolItem("wifi_zone", "ZONA WI-FI\n(HOTSHARE)", R.drawable.herramienta_wifi),
        AeroToolItem("speedtest", "SPEEDTEST\nAERO", R.drawable.herramienta_speedtest),
        AeroToolItem("subscription", "SUSCRIPCIÓN\n/ LOTE", R.drawable.herramienta_dns)
    )

    var activeTool by remember { mutableStateOf<AeroToolItem?>(null) }

    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Spacer(modifier = Modifier.height(4.dp))

        tools.chunked(2).forEach { rowItems ->
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                rowItems.forEach { item ->
                    AeroGlassCard(
                        modifier = Modifier
                            .weight(1f)
                            .height(146.dp),
                        cornerRadius = 22.dp,
                        contentPadding = PaddingValues(12.dp),
                        onClick = {
                            if (item.id == "payload") {
                                onOpenPayloadGenerator()
                            } else {
                                activeTool = item
                            }
                        }
                    ) {
                        Column(
                            modifier = Modifier.fillMaxSize(),
                            horizontalAlignment = Alignment.CenterHorizontally,
                            verticalArrangement = Arrangement.SpaceBetween
                        ) {
                            Spacer(modifier = Modifier.height(2.dp))
                            Image(
                                painter = painterResource(id = item.iconRes),
                                contentDescription = item.title,
                                modifier = Modifier.size(72.dp),
                                contentScale = ContentScale.Fit
                            )
                            Text(
                                text = item.title,
                                color = AeroTextPrimary,
                                fontSize = 12.5.sp,
                                fontWeight = FontWeight.ExtraBold,
                                textAlign = TextAlign.Center,
                                lineHeight = 15.sp
                            )
                        }
                    }
                }
            }
        }

        Spacer(modifier = Modifier.height(8.dp))
    }

    activeTool?.let { tool ->
        AeroNetworkToolDialog(
            tool = tool,
            activeDnsPrimary = activeDnsPrimary,
            activeDnsSecondary = activeDnsSecondary,
            activeDnsMode = activeDnsMode,
            activeProxyPort = activeProxyPort,
            onDismiss = { activeTool = null },
            onLog = onToolLog,
            onApplyCleanIp = onApplyCleanIp,
            onApplySniHost = onApplySniHost,
            onApplyDns = onApplyDns,
            onChangeDnsMode = onChangeDnsMode,
            onImportServers = onImportServers
        )
    }
}

@Composable
private fun AeroNetworkToolDialog(
    tool: AeroToolItem,
    activeDnsPrimary: String,
    activeDnsSecondary: String,
    activeDnsMode: String,
    activeProxyPort: Int,
    onDismiss: () -> Unit,
    onLog: (String) -> Unit,
    onApplyCleanIp: (String) -> Unit,
    onApplySniHost: (String) -> Unit,
    onApplyDns: (String, String) -> Unit,
    onChangeDnsMode: (String) -> Unit,
    onImportServers: (List<AeroServer>) -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val defaultInput = when (tool.id) {
        "sni_scanner", "host_checker" -> "www.google.com"
        "ip_hunter" -> "10.;100.80.;192.168."
        "dns_changer" -> "cloudflare.com"
        "wifi_zone" -> activeProxyPort.toString()
        "subscription" -> "https://"
        else -> "speed.cloudflare.com"
    }
    var inputText by remember(tool.id) { mutableStateOf(defaultInput) }
    var ipHunterMode by remember(tool.id) { mutableStateOf("LOCAL") }
    var hostCheckMethod by remember(tool.id) { mutableStateOf("HEAD") }
    var hostCheckProxy by remember(tool.id) { mutableStateOf("") }
    var hostCheckTls by remember(tool.id) { mutableStateOf(false) }

    var selectedDnsPrimary by remember(tool.id) { mutableStateOf(activeDnsPrimary) }
    var selectedDnsSecondary by remember(tool.id) { mutableStateOf(activeDnsSecondary) }
    var selectedDnsMode by remember(tool.id) { mutableStateOf(activeDnsMode) }

    var isRunning by remember(tool.id) { mutableStateOf(false) }
    var lastResult by remember(tool.id) { mutableStateOf<NetworkScanResult?>(null) }

    val proxyRunning by NetworkTools.AeroWifiProxyServer.isRunning.collectAsState()
    val proxyPortLive by NetworkTools.AeroWifiProxyServer.activePort.collectAsState()
    val proxyClients by NetworkTools.AeroWifiProxyServer.connectedClients.collectAsState()
    val proxyBindIps by NetworkTools.AeroWifiProxyServer.bindAddresses.collectAsState()
    val proxyAuthUser by NetworkTools.AeroWifiProxyServer.sessionUser.collectAsState()
    val proxyAuthPass by NetworkTools.AeroWifiProxyServer.sessionPass.collectAsState()
    val vpnStatus by AeroVpnService.vpnState.collectAsState()

    var outputLines by remember(tool.id) {
        mutableStateOf(
            if (tool.id == "wifi_zone" && NetworkTools.AeroWifiProxyServer.isRunning.value) {
                buildList {
                    add("✓ Proxy HTTP/CONNECT ACTIVO en puerto :${NetworkTools.AeroWifiProxyServer.activePort.value}")
                    if (vpnStatus.isConnected && AeroVpnService.activeLocalHttpProxyPort > 0) {
                        add("✓ Compartiendo TÚNEL VPN activo (127.0.0.1:${AeroVpnService.activeLocalHttpProxyPort})")
                    }
                    NetworkTools.AeroWifiProxyServer.bindAddresses.value.forEach { ip ->
                        add("→ IP Compartida: $ip:${NetworkTools.AeroWifiProxyServer.activePort.value}")
                    }
                }
            } else {
                listOf("Listo para ejecutar ${tool.title.replace("\n", " ")}.")
            }
        )
    }

    Dialog(onDismissRequest = onDismiss) {
        AeroGlassCard(
            modifier = Modifier.fillMaxWidth(),
            cornerRadius = 26.dp,
            contentPadding = PaddingValues(18.dp)
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = tool.title.replace("\n", " "),
                        color = AeroCyanEnd,
                        fontSize = 14.5.sp,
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

                Image(
                    painter = painterResource(id = tool.iconRes),
                    contentDescription = tool.title,
                    modifier = Modifier
                        .size(54.dp)
                        .align(Alignment.CenterHorizontally),
                    contentScale = ContentScale.Fit
                )

                if (tool.id == "ip_hunter") {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        listOf("LOCAL" to "IP LOCAL PREFIJO", "CDN" to "CDN LIMPIAS").forEach { (id, lbl) ->
                            val active = ipHunterMode == id
                            Box(
                                modifier = Modifier
                                    .weight(1f)
                                    .clip(RoundedCornerShape(50))
                                    .background(if (active) Color(0x6600F0FF) else Color(0x44001E3C))
                                    .border(1.dp, if (active) AeroCyanEnd else AeroBorderBright, RoundedCornerShape(50))
                                    .clickable {
                                        ipHunterMode = id
                                        inputText = if (id == "LOCAL") {
                                            "10.;100.80.;192.168."
                                        } else {
                                            "1.1.1.1, 104.18.32.149, 104.16.132.229"
                                        }
                                    }
                                    .padding(vertical = 5.dp),
                                contentAlignment = Alignment.Center
                            ) {
                                Text(text = lbl, color = AeroTextPrimary, fontSize = 10.sp, fontWeight = FontWeight.Bold)
                            }
                        }
                    }
                }

                if (tool.id == "host_checker") {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        listOf("HEAD", "GET", "CONNECT").forEach { m ->
                            val active = hostCheckMethod == m
                            Box(
                                modifier = Modifier
                                    .weight(1f)
                                    .clip(RoundedCornerShape(50))
                                    .background(if (active) Color(0x6600F0FF) else Color(0x44001E3C))
                                    .border(1.dp, if (active) AeroCyanEnd else AeroBorderBright, RoundedCornerShape(50))
                                    .clickable { hostCheckMethod = m }
                                    .padding(vertical = 5.dp),
                                contentAlignment = Alignment.Center
                            ) {
                                Text(text = m, color = AeroTextPrimary, fontSize = 10.sp, fontWeight = FontWeight.Bold)
                            }
                        }
                        Box(
                            modifier = Modifier
                                .clip(RoundedCornerShape(50))
                                .background(if (hostCheckTls) Color(0x665CE614) else Color(0x44001E3C))
                                .border(1.dp, if (hostCheckTls) AeroGreenStart else AeroBorderBright, RoundedCornerShape(50))
                                .clickable { hostCheckTls = !hostCheckTls }
                                .padding(horizontal = 10.dp, vertical = 5.dp),
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                text = if (hostCheckTls) "TLS" else "HTTP",
                                color = AeroTextPrimary,
                                fontSize = 10.sp,
                                fontWeight = FontWeight.Bold
                            )
                        }
                    }
                    AeroToolTextBox(
                        value = hostCheckProxy,
                        onValueChange = { hostCheckProxy = it },
                        placeholder = "Proxy opcional (host:puerto)"
                    )
                }

                if (tool.id == "dns_changer") {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        dnsPresets.forEach { preset ->
                            val selected = selectedDnsPrimary == preset.primary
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
                                        selectedDnsPrimary = preset.primary
                                        selectedDnsSecondary = preset.secondary
                                    }
                                    .padding(horizontal = 10.dp, vertical = 5.dp)
                            ) {
                                Text(
                                    text = "${preset.label} (${preset.primary})",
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
                        listOf("UDP" to "UDP :53", "DOH" to "DoH HTTPS").forEach { (id, lbl) ->
                            val active = selectedDnsMode.equals(id, ignoreCase = true)
                            Box(
                                modifier = Modifier
                                    .weight(1f)
                                    .clip(RoundedCornerShape(50))
                                    .background(if (active) Color(0x665CE614) else Color(0x44001E3C))
                                    .border(1.dp, if (active) AeroGreenStart else AeroBorderBright, RoundedCornerShape(50))
                                    .clickable {
                                        selectedDnsMode = id
                                        onChangeDnsMode(id)
                                    }
                                    .padding(vertical = 5.dp),
                                contentAlignment = Alignment.Center
                            ) {
                                Text(text = lbl, color = AeroTextPrimary, fontSize = 10.sp, fontWeight = FontWeight.Bold)
                            }
                        }
                    }
                }

                if (tool.id == "wifi_zone") {
                    val vpnLinked = vpnStatus.isConnected && AeroVpnService.activeLocalHttpProxyPort > 0
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(12.dp))
                            .background(if (proxyRunning) Color(0x55044D29) else Color(0x44002244))
                            .border(
                                1.dp,
                                if (proxyRunning) AeroGreenStart else AeroCyanStart.copy(alpha = 0.5f),
                                RoundedCornerShape(12.dp)
                            )
                            .padding(horizontal = 10.dp, vertical = 6.dp)
                    ) {
                        Text(
                            text = buildString {
                                append(if (proxyRunning) "Proxy ACTIVO :$proxyPortLive • Clientes: $proxyClients" else "Hotshare detenido")
                                if (proxyRunning && proxyAuthPass.isNotBlank()) {
                                    append("\nAuth Basic → Usuario: $proxyAuthUser • Clave: $proxyAuthPass")
                                }
                                append("\n")
                                append(
                                    if (vpnLinked) "✓ Enlazado al TÚNEL VPN activo (127.0.0.1:${AeroVpnService.activeLocalHttpProxyPort})"
                                    else "• Modo directo (conecta la VPN primero para compartir túnel)"
                                )
                            },
                            color = if (proxyRunning) AeroTerminalGreen else AeroTextSecondary,
                            fontSize = 10.5.sp,
                            fontWeight = FontWeight.Bold
                        )
                    }
                }

                if (tool.id != "speedtest") {
                    AeroToolTextBox(
                        value = inputText,
                        onValueChange = { inputText = it },
                        placeholder = when (tool.id) {
                            "wifi_zone" -> "Puerto Proxy (ej. 8080)"
                            "subscription" -> "URL https://... o pega enlaces / Base64"
                            "ip_hunter" -> if (ipHunterMode == "LOCAL") "Prefijos (10.;100.80.)" else "IPs CDN separadas por coma"
                            else -> "Host / Dominio (ej. www.google.com)"
                        }
                    )
                }

                if (tool.id == "subscription") {
                    AeroActionPillButton(
                        text = "PEGAR E IMPORTAR DEL PORTAPAPELES",
                        isGreen = false,
                        onClick = {
                            val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                            val clip = cm.primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(context)?.toString().orEmpty()
                            if (clip.startsWith("http://", true) || clip.startsWith("https://", true)) {
                                inputText = clip
                            } else {
                                val parsed = AeroServerParser.parseMultiple(clip)
                                if (parsed.isNotEmpty()) {
                                    onImportServers(parsed)
                                    outputLines = listOf("✓ ${parsed.size} nodos importados desde portapapeles [OK]")
                                    Toast.makeText(context, "${parsed.size} nodos importados", Toast.LENGTH_SHORT).show()
                                } else {
                                    outputLines = listOf("✗ No se detectaron nodos válidos en el portapapeles.")
                                }
                            }
                        }
                    )
                }

                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(124.dp)
                        .clip(RoundedCornerShape(16.dp))
                        .background(AeroOceanDeep.copy(alpha = 0.78f))
                        .border(1.dp, AeroCyanStart.copy(alpha = 0.4f), RoundedCornerShape(16.dp))
                        .padding(10.dp)
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxSize()
                            .verticalScroll(rememberScrollState()),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        outputLines.forEach { line ->
                            Text(
                                text = line,
                                color = when {
                                    line.contains("✓") || line.contains("OK") || line.contains("Mbps") || line.contains("★") -> AeroTerminalGreen
                                    line.contains("✗") -> Color(0xFFFF8A80)
                                    else -> AeroTextPrimary
                                },
                                fontFamily = FontFamily.Monospace,
                                fontSize = 11.sp
                            )
                        }
                    }
                }

                if (isRunning) {
                    LinearProgressIndicator(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(4.dp)
                            .clip(RoundedCornerShape(50)),
                        color = AeroGreenStart,
                        trackColor = Color(0x44002244)
                    )
                }

                val targetVal = lastResult?.targetValue
                if (tool.id == "ip_hunter" && ipHunterMode == "CDN" && lastResult?.success == true && !targetVal.isNullOrBlank()) {
                    AeroActionPillButton(
                        text = "APLICAR MEJOR IP AL SERVIDOR ($targetVal)",
                        isGreen = false,
                        onClick = {
                            onApplyCleanIp(targetVal)
                            Toast.makeText(context, "IP limpia $targetVal aplicada al servidor", Toast.LENGTH_SHORT).show()
                            onDismiss()
                        }
                    )
                }

                if ((tool.id == "sni_scanner" || tool.id == "host_checker") &&
                    lastResult?.success == true && !targetVal.isNullOrBlank()
                ) {
                    AeroActionPillButton(
                        text = "USAR EN SNI / PAYLOAD ($targetVal)",
                        isGreen = false,
                        onClick = {
                            onApplySniHost(targetVal)
                            Toast.makeText(context, "Host $targetVal aplicado al payload", Toast.LENGTH_SHORT).show()
                            onDismiss()
                        }
                    )
                }

                if (tool.id == "dns_changer") {
                    AeroActionPillButton(
                        text = "APLICAR DNS ($selectedDnsPrimary • $selectedDnsMode)",
                        isGreen = false,
                        onClick = {
                            onChangeDnsMode(selectedDnsMode)
                            onApplyDns(selectedDnsPrimary, selectedDnsSecondary)
                            Toast.makeText(context, "DNS $selectedDnsPrimary ($selectedDnsMode) aplicado", Toast.LENGTH_SHORT).show()
                            onDismiss()
                        }
                    )
                }

                val primaryButtonLabel = when {
                    tool.id == "wifi_zone" && proxyRunning -> "DETENER PROXY WI-FI"
                    tool.id == "wifi_zone" -> "INICIAR PROXY WI-FI"
                    tool.id == "subscription" && !isRunning -> "DESCARGAR / IMPORTAR"
                    isRunning -> "ANALIZANDO..."
                    else -> "EJECUTAR AHORA"
                }

                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(46.dp)
                        .clip(RoundedCornerShape(50))
                        .background(
                            brush = if (tool.id == "wifi_zone" && proxyRunning) {
                                Brush.horizontalGradient(listOf(Color(0xFFB71C1C), Color(0xFFE53935)))
                            } else {
                                Brush.horizontalGradient(
                                    listOf(AeroGreenStart, Color(0xFF14B866), AeroGreenEnd)
                                )
                            }
                        )
                        .border(1.5.dp, Color.White, RoundedCornerShape(50))
                        .clickable(enabled = !isRunning) {
                            if (tool.id == "wifi_zone") {
                                if (proxyRunning) {
                                    isRunning = true
                                    scope.launch {
                                        val res = withContext(Dispatchers.IO) {
                                            NetworkTools.AeroWifiProxyServer.stop { l ->
                                                onLog("[Zona Wi-Fi] $l")
                                            }
                                        }
                                        outputLines = res.lines
                                        lastResult = res
                                        isRunning = false
                                    }
                                } else {
                                    val port = inputText.substringAfter(":").trim().toIntOrNull()
                                        ?.coerceIn(1024, 65535) ?: 8080
                                    isRunning = true
                                    scope.launch {
                                        val res = withContext(Dispatchers.IO) {
                                            NetworkTools.AeroWifiProxyServer.start(port) { l ->
                                                onLog("[Zona Wi-Fi] $l")
                                            }
                                        }
                                        val ifaceCheck = NetworkTools.inspectWifiZone(":$port")
                                        outputLines = (res.lines + ifaceCheck.lines).distinct()
                                        lastResult = res
                                        isRunning = false
                                    }
                                }
                            } else {
                                isRunning = true
                                outputLines = listOf("Ejecutando prueba de red en vivo...")
                                scope.launch {
                                    val res = when (tool.id) {
                                        "host_checker" -> {
                                            val pHost = hostCheckProxy.substringBefore(":").trim()
                                            val pPort = hostCheckProxy.substringAfter(":", "8080")
                                                .toIntOrNull()?.coerceIn(1, 65535) ?: 8080
                                            NetworkTools.checkHttpHost(
                                                targetHost = inputText,
                                                port = if (hostCheckTls) 443 else 80,
                                                method = hostCheckMethod,
                                                proxyHost = pHost,
                                                proxyPort = pPort,
                                                useTls = hostCheckTls
                                            )
                                        }
                                        "sni_scanner" -> NetworkTools.scanSni(inputText)
                                        "ip_hunter" -> {
                                            if (ipHunterMode == "LOCAL") {
                                                NetworkTools.huntLocalIpPrefixes(inputText)
                                            } else {
                                                val ips = inputText.split(",").map { it.trim() }.filter { it.isNotEmpty() }
                                                NetworkTools.huntCleanIps(ips.ifEmpty { listOf("1.1.1.1", "104.18.32.149") })
                                            }
                                        }
                                        "dns_changer" -> NetworkTools.benchmarkDns(
                                            selectedDnsPrimary,
                                            selectedDnsSecondary,
                                            inputText
                                        )
                                        "subscription" -> {
                                            val trimmed = inputText.trim()
                                            if (trimmed.startsWith("http://", true) || trimmed.startsWith("https://", true)) {
                                                val dl = NetworkTools.fetchSubscriptionText(trimmed)
                                                if (dl.success && !dl.targetValue.isNullOrBlank()) {
                                                    val parsed = AeroServerParser.parseMultiple(dl.targetValue)
                                                    if (parsed.isNotEmpty()) {
                                                        onImportServers(parsed)
                                                        NetworkScanResult(
                                                            success = true,
                                                            lines = dl.lines + "✓ ${parsed.size} nodos importados al catálogo [OK]",
                                                            latencyMs = dl.latencyMs,
                                                            targetValue = "${parsed.size}"
                                                        )
                                                    } else {
                                                        NetworkScanResult(false, dl.lines + "✗ La suscripción no contiene URIs válidos.")
                                                    }
                                                } else {
                                                    dl
                                                }
                                            } else {
                                                val parsed = AeroServerParser.parseMultiple(trimmed)
                                                if (parsed.isNotEmpty()) {
                                                    onImportServers(parsed)
                                                    NetworkScanResult(true, listOf("✓ ${parsed.size} nodos importados [OK]"))
                                                } else {
                                                    NetworkScanResult(false, listOf("✗ Pega una URL http(s):// o nodos válidos."))
                                                }
                                            }
                                        }
                                        else -> NetworkTools.runSpeedtest(useActiveVpnProxy = true)
                                    }
                                    outputLines = res.lines
                                    lastResult = res
                                    res.lines.forEach { l -> onLog("[${tool.title.replace("\n", " ")}] $l") }
                                    isRunning = false
                                }
                            }
                        },
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = primaryButtonLabel,
                        color = AeroTextPrimary,
                        fontWeight = FontWeight.ExtraBold,
                        fontSize = 14.sp,
                        letterSpacing = 1.sp
                    )
                }
            }
        }
    }
}

@Composable
private fun AeroToolTextBox(
    value: String,
    onValueChange: (String) -> Unit,
    placeholder: String
) {
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .height(40.dp)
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
                fontSize = 12.5.sp,
                fontFamily = FontFamily.Monospace
            ),
            modifier = Modifier.fillMaxWidth(),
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
    }
}

@Composable
private fun AeroActionPillButton(
    text: String,
    isGreen: Boolean,
    onClick: () -> Unit
) {
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .height(38.dp)
            .clip(RoundedCornerShape(50))
            .background(
                brush = if (isGreen) {
                    Brush.horizontalGradient(listOf(AeroGreenStart, AeroGreenEnd))
                } else {
                    Brush.horizontalGradient(listOf(Color(0xFF0A6C82), Color(0xFF14A8B8)))
                }
            )
            .border(1.2.dp, AeroCyanEnd, RoundedCornerShape(50))
            .clickable { onClick() },
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = text,
            color = AeroTextPrimary,
            fontSize = 11.sp,
            fontWeight = FontWeight.ExtraBold,
            maxLines = 1
        )
    }
}
