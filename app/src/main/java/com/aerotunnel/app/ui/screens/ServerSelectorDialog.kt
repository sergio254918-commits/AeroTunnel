package com.aerotunnel.app.ui.screens

import android.content.ClipboardManager
import android.content.Context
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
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
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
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
                                                "HYSTERIA2", "HYSTERIA1", "SLOWUDP" -> {
                                                    newMethod = "SSL"
                                                    newPort = "443"
                                                    newTls = true
                                                    newNetwork = "udp"
                                                    newAlpn = "h3"
                                                }
                                                "WIREGUARD" -> {
                                                    newPort = "51820"
                                                    newTls = false
                                                    newNetwork = "udp"
                                                }
                                                "OPENVPN" -> { newPort = "1194"; newTls = false }
                                                "SHADOWSOCKS" -> { newPort = "443"; newTls = false; newNetwork = "tcp" }
                                                "VMESS", "VLESS", "TROJAN", "XRAY_JSON" -> {
                                                    newPort = "443"
                                                    newTls = true
                                                    if (newAlpn == "h3") newAlpn = "h2,http/1.1"
                                                    if (newNetwork == "udp") newNetwork = "ws"
                                                }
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
                            Box(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .heightIn(min = 64.dp, max = 110.dp)
                                    .clip(RoundedCornerShape(14.dp))
                                    .background(Color(0x66011C38))
                                    .border(1.dp, AeroBorderBright, RoundedCornerShape(14.dp))
                                    .padding(10.dp)
                            ) {
                                BasicTextField(
                                    value = newSshPrivateKey,
                                    onValueChange = { newSshPrivateKey = it },
                                    singleLine = false,
                                    cursorBrush = SolidColor(AeroCyanEnd),
                                    textStyle = TextStyle(
                                        color = AeroTextPrimary,
                                        fontSize = 10.5.sp,
                                        fontFamily = FontFamily.Monospace
                                    ),
                                    modifier = Modifier.fillMaxWidth(),
                                    decorationBox = { inner ->
                                        if (newSshPrivateKey.isEmpty()) {
                                            Text(
                                                text = "Llave Privada PEM multilínea (opcional)",
                                                color = AeroTextSecondary,
                                                fontSize = 11.sp
                                            )
                                        }
                                        inner()
                                    }
                                )
                            }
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
                                                network = when (newProtocol) {
                                                    "HYSTERIA2", "WIREGUARD" -> "udp"
                                                    else -> newNetwork
                                                },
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
                                                alpn = when (newProtocol) {
                                                    "HYSTERIA2" -> newAlpn.trim().ifBlank { "h3" }
                                                    else -> newAlpn.trim().ifBlank { "h2,http/1.1" }
                                                },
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
                                    val pingSemaphore = Semaphore(4)
                                    val measured = servers.map { srv ->
                                        async {
                                            pingSemaphore.withPermit {
                                                srv.id to AeroServerRepository.measureServerPing(srv)
                                            }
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
internal fun AeroDialogField(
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
