package com.aerotunnel.app

import android.Manifest
import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Scaffold
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalInspectionMode
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import com.aerotunnel.app.data.AeroPrefs
import com.aerotunnel.app.data.AeroProfile
import com.aerotunnel.app.data.AeroServer
import com.aerotunnel.app.data.AeroServerRepository
import com.aerotunnel.app.data.FirewallRule
import com.aerotunnel.app.data.FirewallRuleType
import com.aerotunnel.app.inspector.AeroFirewallEngine
import com.aerotunnel.app.inspector.AeroHarWriter
import com.aerotunnel.app.inspector.AeroPcapOverIpServer
import com.aerotunnel.app.inspector.AeroPcapWriter
import com.aerotunnel.app.inspector.AeroTrafficRepository
import com.aerotunnel.app.ui.components.AeroBackground
import com.aerotunnel.app.ui.components.AeroBottomNavBar
import com.aerotunnel.app.ui.components.AeroTab
import com.aerotunnel.app.ui.components.AeroTopBar
import com.aerotunnel.app.ui.screens.AeroServerSelectorDialog
import com.aerotunnel.app.ui.screens.EcosystemsScreen
import com.aerotunnel.app.ui.screens.HomeScreen
import com.aerotunnel.app.ui.screens.InspectorScreen
import com.aerotunnel.app.ui.screens.InstalledAppItem
import com.aerotunnel.app.ui.screens.LogsScreen
import com.aerotunnel.app.ui.screens.PayloadGeneratorScreen
import com.aerotunnel.app.ui.screens.SettingsScreen
import com.aerotunnel.app.ui.screens.ToolsScreen
import com.aerotunnel.app.ui.theme.AeroTunnelTheme
import com.aerotunnel.app.vpn.AeroVpnService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

private enum class SubScreen {
    NONE,
    PAYLOAD_GENERATOR,
    ECOSYSTEMS
}

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            AeroTunnelTheme {
                AeroTunnelApp()
            }
        }
    }
}

@Composable
fun AeroTunnelApp() {
    val context = LocalContext.current
    val isPreview = LocalInspectionMode.current
    val scope = rememberCoroutineScope()
    val prefs = remember { AeroPrefs(context) }
    val savedProfile = remember { prefs.loadProfile() }

    var selectedTab by remember { mutableStateOf(AeroTab.INICIO) }
    var activeSubScreen by remember { mutableStateOf(SubScreen.NONE) }
    var showServerSelector by remember { mutableStateOf(false) }

    var remoteServers by remember { mutableStateOf(AeroServerRepository.defaultServers) }
    var customServers by remember { mutableStateOf(prefs.loadCustomServers()) }
    val servers = remember(remoteServers, customServers) {
        (remoteServers + customServers).distinctBy { it.id }
    }
    val customServerIds = remember(customServers) {
        customServers.map { it.id }.toSet()
    }

    var serverIndex by remember {
        mutableIntStateOf(if (servers.isEmpty()) 0 else savedProfile.serverIndex.coerceIn(0, servers.lastIndex))
    }
    var selectedTunnelMethod by remember { mutableStateOf(savedProfile.tunnelMethod) }
    var activeEcosystem by remember { mutableStateOf(savedProfile.ecosystem) }
    var connectionMode by remember { mutableStateOf(savedProfile.connectionMode) }
    var payloadText by remember { mutableStateOf(savedProfile.payload) }

    var autoReconnect by remember { mutableStateOf(savedProfile.autoReconnect) }
    var customDns by remember { mutableStateOf(savedProfile.customDns) }
    var udpForwarding by remember { mutableStateOf(savedProfile.udpForwarding) }
    var wakeLock by remember { mutableStateOf(savedProfile.wakeLock) }
    var dnsPrimary by remember { mutableStateOf(savedProfile.dnsPrimary) }
    var dnsSecondary by remember { mutableStateOf(savedProfile.dnsSecondary) }
    var sniHost by remember { mutableStateOf(savedProfile.sniHost) }
    var proxyPort by remember { mutableIntStateOf(savedProfile.proxyPort) }

    var remoteProxyHost by remember { mutableStateOf(savedProfile.remoteProxyHost) }
    var remoteProxyPort by remember { mutableIntStateOf(savedProfile.remoteProxyPort) }
    var remoteProxyUser by remember { mutableStateOf(savedProfile.remoteProxyUser) }
    var remoteProxyPass by remember { mutableStateOf(savedProfile.remoteProxyPass) }
    var enablePayload by remember { mutableStateOf(savedProfile.enablePayload) }
    var enableSslSni by remember { mutableStateOf(savedProfile.enableSslSni) }
    var enableRemoteProxy by remember { mutableStateOf(savedProfile.enableRemoteProxy) }
    var enableTlsFragment by remember { mutableStateOf(savedProfile.enableTlsFragment) }
    var enableIpv6 by remember { mutableStateOf(savedProfile.enableIpv6) }
    var bypassLan by remember { mutableStateOf(savedProfile.bypassLan) }
    var mtu by remember { mutableIntStateOf(savedProfile.mtu) }
    var dnsMode by remember { mutableStateOf(savedProfile.dnsMode) }
    var splitTunnelMode by remember { mutableStateOf(savedProfile.splitTunnelMode) }
    var splitTunnelPackages by remember { mutableStateOf(savedProfile.splitTunnelPackages) }

    var enablePacketInspector by remember { mutableStateOf(savedProfile.enablePacketInspector) }
    var enableFirewall by remember { mutableStateOf(savedProfile.enableFirewall) }
    var enableAdBlocklist by remember { mutableStateOf(savedProfile.enableAdBlocklist) }
    var recordPcap by remember { mutableStateOf(savedProfile.recordPcap) }
    var pcapOverIpEnabled by remember { mutableStateOf(savedProfile.pcapOverIpEnabled) }
    var pcapOverIpPort by remember { mutableIntStateOf(savedProfile.pcapOverIpPort) }

    var isLocked by remember { mutableStateOf(savedProfile.isLocked) }
    var lockPayload by remember { mutableStateOf(savedProfile.lockPayload) }
    var lockServer by remember { mutableStateOf(savedProfile.lockServer) }
    var lockProxy by remember { mutableStateOf(savedProfile.lockProxy) }
    var lockSni by remember { mutableStateOf(savedProfile.lockSni) }
    var expiryDate by remember { mutableStateOf(savedProfile.expiryDate) }
    var authorNote by remember { mutableStateOf(savedProfile.authorNote) }

    var firewallRules by remember { mutableStateOf(prefs.loadFirewallRules()) }
    var installedApps by remember { mutableStateOf<List<InstalledAppItem>>(emptyList()) }

    val vpnStatus by AeroVpnService.vpnState.collectAsState()
    val connections by AeroTrafficRepository.connections.collectAsState()
    val appStats by AeroTrafficRepository.appStats.collectAsState()
    val httpEntries by AeroTrafficRepository.httpEntries.collectAsState()
    val trafficSummary by AeroTrafficRepository.summary.collectAsState()
    val pcapOverIpRunning by AeroPcapOverIpServer.isRunning.collectAsState()
    val pcapOverIpClients by AeroPcapOverIpServer.connectedClients.collectAsState()

    BackHandler(enabled = activeSubScreen != SubScreen.NONE) {
        activeSubScreen = SubScreen.NONE
    }

    fun currentProfile(embeddedSrv: AeroServer? = null): AeroProfile = AeroProfile(
        serverIndex = serverIndex,
        tunnelMethod = selectedTunnelMethod,
        ecosystem = activeEcosystem,
        payload = payloadText,
        autoReconnect = autoReconnect,
        customDns = customDns,
        udpForwarding = udpForwarding,
        wakeLock = wakeLock,
        dnsPrimary = dnsPrimary,
        dnsSecondary = dnsSecondary,
        sniHost = sniHost,
        proxyPort = proxyPort,
        isLocked = isLocked,
        authorNote = authorNote,
        connectionMode = connectionMode,
        remoteProxyHost = remoteProxyHost,
        remoteProxyPort = remoteProxyPort,
        remoteProxyUser = remoteProxyUser,
        remoteProxyPass = remoteProxyPass,
        enablePayload = enablePayload,
        enableSslSni = enableSslSni,
        enableRemoteProxy = enableRemoteProxy,
        enableTlsFragment = enableTlsFragment,
        enableIpv6 = enableIpv6,
        bypassLan = bypassLan,
        mtu = mtu,
        dnsMode = dnsMode,
        splitTunnelMode = splitTunnelMode,
        splitTunnelPackages = splitTunnelPackages,
        enablePacketInspector = enablePacketInspector,
        enableFirewall = enableFirewall,
        enableAdBlocklist = enableAdBlocklist,
        recordPcap = recordPcap,
        pcapOverIpEnabled = pcapOverIpEnabled,
        pcapOverIpPort = pcapOverIpPort,
        lockPayload = lockPayload,
        lockServer = lockServer,
        lockProxy = lockProxy,
        lockSni = lockSni,
        expiryDate = expiryDate,
        embeddedServer = embeddedSrv
    )

    fun persistProfile() {
        prefs.saveProfile(currentProfile())
    }

    val logs = remember {
        mutableStateListOf(
            "[SISTEMA] AeroTunnel Pro inicializado [OK]",
            "[SISTEMA] Perfil .arg cargado (${savedProfile.ecosystem} / ${savedProfile.connectionMode}) [OK]"
        )
    }

    fun addLog(message: String) {
        val time = SimpleDateFormat("HH:mm:ss", Locale.getDefault()).format(Date())
        logs.add("[$time] $message")
        if (logs.size > 500) {
            logs.removeAt(0)
        }
    }

    fun loadInstalledAppsAsync() {
        if (isPreview) return
        scope.launch {
            val loaded = withContext(Dispatchers.IO) {
                runCatching {
                    val pm = context.packageManager
                    @Suppress("DEPRECATION")
                    val apps = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        pm.getInstalledApplications(PackageManager.ApplicationInfoFlags.of(0L))
                    } else {
                        pm.getInstalledApplications(0)
                    }
                    apps.filter { it.packageName != context.packageName }
                        .map { info ->
                            val label = runCatching { pm.getApplicationLabel(info).toString() }
                                .getOrDefault(info.packageName)
                            AeroFirewallEngine.setPackageUidMapping(info.packageName, info.uid)
                            InstalledAppItem(label = label, packageName = info.packageName, uid = info.uid)
                        }
                        .sortedBy { it.label.lowercase(Locale.getDefault()) }
                }.getOrDefault(emptyList())
            }
            installedApps = loaded
        }
    }

    val notificationPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission()
    ) { granted ->
        if (!granted) {
            addLog("[Sistema] Permiso de notificaciones denegado (la VPN seguirá operando).")
        }
    }

    LaunchedEffect(Unit) {
        if (!isPreview) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                val granted = ContextCompat.checkSelfPermission(
                    context,
                    Manifest.permission.POST_NOTIFICATIONS
                ) == PackageManager.PERMISSION_GRANTED
                if (!granted) {
                    notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                }
            }
            withContext(Dispatchers.IO) {
                AeroTrafficRepository.initAppResolver(context)
            }
            loadInstalledAppsAsync()
        }
    }

    LaunchedEffect(enableFirewall, enableAdBlocklist, firewallRules) {
        AeroFirewallEngine.configure(enableFirewall, enableAdBlocklist, firewallRules)
    }

    LaunchedEffect(Unit) {
        if (!isPreview) {
            val loaded = AeroServerRepository.syncServersFromFirestore { msg -> addLog(msg) }
            if (loaded.isNotEmpty()) {
                val previousId = servers.getOrNull(serverIndex)?.id
                remoteServers = loaded
                val combined = (loaded + customServers).distinctBy { it.id }
                serverIndex = when {
                    combined.isEmpty() -> 0
                    previousId != null -> combined.indexOfFirst { it.id == previousId }
                        .takeIf { it >= 0 } ?: serverIndex.coerceIn(0, combined.lastIndex)
                    else -> serverIndex.coerceIn(0, combined.lastIndex)
                }
            }
        }
    }

    LaunchedEffect(Unit) {
        AeroVpnService.vpnLogs.collect { vpnMsg ->
            addLog(vpnMsg)
        }
    }

    fun launchVpnServiceConnect() {
        val srv = servers.getOrNull(serverIndex) ?: AeroServer(
            id = "local_inspector",
            name = "Monitor Local PCAPdroid",
            host = "127.0.0.1",
            port = 443,
            protocol = "DIRECT"
        )
        val intent = Intent(context, AeroVpnService::class.java).apply {
            action = AeroVpnService.ACTION_CONNECT
            putExtra(AeroVpnService.EXTRA_SERVER_NAME, srv.name)
            putExtra(AeroVpnService.EXTRA_SERVER_HOST, srv.host)
            putExtra(AeroVpnService.EXTRA_SERVER_PORT, srv.port)
            putExtra(AeroVpnService.EXTRA_TUNNEL_METHOD, selectedTunnelMethod)
            putExtra(AeroVpnService.EXTRA_ECOSYSTEM, activeEcosystem)
            putExtra(AeroVpnService.EXTRA_CONNECTION_MODE, connectionMode)
            putExtra(AeroVpnService.EXTRA_PAYLOAD, payloadText)
            putExtra(AeroVpnService.EXTRA_CUSTOM_DNS, customDns)
            putExtra(AeroVpnService.EXTRA_SNI_HOST, sniHost)
            putExtra(AeroVpnService.EXTRA_DNS_PRIMARY, dnsPrimary)
            putExtra(AeroVpnService.EXTRA_DNS_SECONDARY, dnsSecondary)
            putExtra(AeroVpnService.EXTRA_AUTO_RECONNECT, autoReconnect)
            putExtra(AeroVpnService.EXTRA_UDP_FORWARDING, udpForwarding)
            putExtra(AeroVpnService.EXTRA_WAKE_LOCK, wakeLock)
            putExtra(AeroVpnService.EXTRA_PROTOCOL, srv.protocol)
            putExtra(AeroVpnService.EXTRA_USERNAME, srv.username)
            putExtra(AeroVpnService.EXTRA_PASSWORD, srv.password)
            putExtra(AeroVpnService.EXTRA_UUID, srv.uuid)
            putExtra(AeroVpnService.EXTRA_ALTER_ID, srv.alterId)
            putExtra(AeroVpnService.EXTRA_SECURITY, srv.security)
            putExtra(AeroVpnService.EXTRA_NETWORK, srv.network)
            putExtra(AeroVpnService.EXTRA_PATH, srv.path)
            putExtra(AeroVpnService.EXTRA_GRPC_MODE, srv.grpcMode)
            putExtra(AeroVpnService.EXTRA_TLS, srv.tls)
            putExtra(AeroVpnService.EXTRA_SERVER_SNI, srv.sni)
            putExtra(AeroVpnService.EXTRA_ALLOW_INSECURE, srv.allowInsecure)
            putExtra(AeroVpnService.EXTRA_WG_PRIVATE_KEY, srv.wgPrivateKey)
            putExtra(AeroVpnService.EXTRA_WG_PUBLIC_KEY, srv.wgPublicKey)
            putExtra(AeroVpnService.EXTRA_WG_ADDRESS, srv.wgAddress)
            putExtra(AeroVpnService.EXTRA_NS_DOMAIN, srv.nsDomain)
            putExtra(AeroVpnService.EXTRA_DNS_PUBLIC_KEY, srv.dnsPublicKey)
            putExtra(AeroVpnService.EXTRA_OVPN_CONFIG, srv.ovpnConfig)
            putExtra(AeroVpnService.EXTRA_REALITY_PBK, srv.realityPublicKey)
            putExtra(AeroVpnService.EXTRA_REALITY_SID, srv.realityShortId)
            putExtra(AeroVpnService.EXTRA_REALITY_FP, srv.realityFingerprint)
            putExtra(AeroVpnService.EXTRA_FLOW, srv.flow)
            putExtra(AeroVpnService.EXTRA_OBFS_TYPE, srv.obfsType)
            putExtra(AeroVpnService.EXTRA_OBFS_PWD, srv.obfsPassword)
            putExtra(AeroVpnService.EXTRA_PORT_HOPPING, srv.portHopping)
            putExtra(AeroVpnService.EXTRA_UP_MBPS, srv.upMbps)
            putExtra(AeroVpnService.EXTRA_DOWN_MBPS, srv.downMbps)
            putExtra(AeroVpnService.EXTRA_ALPN, srv.alpn)
            putExtra(AeroVpnService.EXTRA_REMOTE_PROXY_HOST, srv.remoteProxyHost)
            putExtra(AeroVpnService.EXTRA_REMOTE_PROXY_PORT, srv.remoteProxyPort)
            putExtra(AeroVpnService.EXTRA_REMOTE_PROXY_USER, srv.remoteProxyUser)
            putExtra(AeroVpnService.EXTRA_REMOTE_PROXY_PASS, srv.remoteProxyPass)
            putExtra(AeroVpnService.EXTRA_SSH_PRIVATE_KEY, srv.sshPrivateKey)
            putExtra(AeroVpnService.EXTRA_SSH_COMPRESSION, srv.sshCompression)
            putExtra(AeroVpnService.EXTRA_UDPGW_PORT, srv.udpgwPort)
            putExtra(AeroVpnService.EXTRA_HTTP_HOST_HEADER, srv.httpHostHeader)
            putExtra(AeroVpnService.EXTRA_REALITY_SPX, srv.realitySpiderX)
            putExtra(AeroVpnService.EXTRA_MUX_ENABLED, srv.muxEnabled)
            putExtra(AeroVpnService.EXTRA_MUX_CONCURRENCY, srv.muxConcurrency)
            putExtra(AeroVpnService.EXTRA_CUSTOM_XRAY_JSON, srv.customXrayJson)
            putExtra(AeroVpnService.EXTRA_PROFILE_PROXY_HOST, remoteProxyHost)
            putExtra(AeroVpnService.EXTRA_PROFILE_PROXY_PORT, remoteProxyPort)
            putExtra(AeroVpnService.EXTRA_PROFILE_PROXY_USER, remoteProxyUser)
            putExtra(AeroVpnService.EXTRA_PROFILE_PROXY_PASS, remoteProxyPass)
            putExtra(AeroVpnService.EXTRA_ENABLE_PAYLOAD, enablePayload)
            putExtra(AeroVpnService.EXTRA_ENABLE_SSL_SNI, enableSslSni)
            putExtra(AeroVpnService.EXTRA_ENABLE_REMOTE_PROXY, enableRemoteProxy)
            putExtra(AeroVpnService.EXTRA_ENABLE_TLS_FRAGMENT, enableTlsFragment)
            putExtra(AeroVpnService.EXTRA_ENABLE_IPV6, enableIpv6)
            putExtra(AeroVpnService.EXTRA_BYPASS_LAN, bypassLan)
            putExtra(AeroVpnService.EXTRA_MTU, mtu)
            putExtra(AeroVpnService.EXTRA_DNS_MODE, dnsMode)
            putExtra(AeroVpnService.EXTRA_SPLIT_TUNNEL_MODE, splitTunnelMode)
            putStringArrayListExtra(AeroVpnService.EXTRA_SPLIT_TUNNEL_PACKAGES, ArrayList(splitTunnelPackages))
            putExtra(AeroVpnService.EXTRA_ENABLE_PACKET_INSPECTOR, enablePacketInspector)
            putExtra(AeroVpnService.EXTRA_ENABLE_FIREWALL, enableFirewall)
            putExtra(AeroVpnService.EXTRA_ENABLE_ADBLOCK, enableAdBlocklist)
            putExtra(AeroVpnService.EXTRA_RECORD_PCAP, recordPcap)
            putExtra(AeroVpnService.EXTRA_PCAP_OVER_IP_ENABLED, pcapOverIpEnabled)
            putExtra(AeroVpnService.EXTRA_PCAP_OVER_IP_PORT, pcapOverIpPort)
            putExtra(AeroVpnService.EXTRA_MASK_SENSITIVE_LOGS, isLocked || lockServer || lockProxy || lockSni)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            context.startForegroundService(intent)
        } else {
            context.startService(intent)
        }
    }

    fun reconnectIfActive(reason: String) {
        if (vpnStatus.isConnected || vpnStatus.isConnecting) {
            addLog("Aplicando $reason en el túnel activo...")
            launchVpnServiceConnect()
        }
    }

    fun stopVpnService() {
        val intent = Intent(context, AeroVpnService::class.java).apply {
            action = AeroVpnService.ACTION_DISCONNECT
        }
        context.startService(intent)
    }

    fun syncEcosystemForServer(srv: AeroServer) {
        when {
            srv.protocol == "HYSTERIA2" -> {
                activeEcosystem = "UDP Y HYSTERIA"
                connectionMode = "HYSTERIA2"
                selectedTunnelMethod = "SSL"
            }
            srv.protocol in listOf("VMESS", "VLESS", "TROJAN", "SHADOWSOCKS", "WIREGUARD", "XRAY_JSON") -> {
                activeEcosystem = "V2RAY & XRAY"
                connectionMode = "V2RAY_XRAY"
                selectedTunnelMethod = if (srv.tls) "SSL" else "HTTP"
            }
            srv.protocol in listOf("HYSTERIA1", "SLOWUDP", "SSH_UDP") -> {
                activeEcosystem = "UDP Y HYSTERIA"
                selectedTunnelMethod = srv.recommendedMethod
            }
            srv.protocol == "SSH_SLOWDNS" -> {
                activeEcosystem = "SSH"
                connectionMode = "SLOWDNS"
                selectedTunnelMethod = "SSH"
            }
            srv.protocol.startsWith("SSH") || srv.protocol == "NOOBZVPN" -> {
                activeEcosystem = "SSH"
                selectedTunnelMethod = srv.recommendedMethod
                connectionMode = when {
                    srv.remoteProxyHost.isNotBlank() && srv.tls -> "SSH_SSL_PAYLOAD"
                    srv.remoteProxyHost.isNotBlank() -> "SSH_PROXY_PAYLOAD"
                    srv.tls || srv.protocol == "SSH_STUNNEL" -> "SSH_SSL"
                    srv.protocol == "SSH_WS" || srv.protocol == "NOOBZVPN" -> "SSH_PAYLOAD"
                    else -> "SSH_DIRECT"
                }
            }
        }
    }

    fun importBatchServers(newList: List<AeroServer>, selectFirst: Boolean = true) {
        if (newList.isEmpty()) return
        val existingMap = customServers.associateBy { it.id }.toMutableMap()
        newList.forEach { existingMap[it.id] = it }
        val updatedCustom = existingMap.values.toList()
        customServers = updatedCustom
        prefs.saveCustomServers(updatedCustom)
        val combined = (remoteServers + updatedCustom).distinctBy { it.id }
        if (selectFirst) {
            val first = newList.first()
            serverIndex = combined.indexOfFirst { it.id == first.id }.coerceAtLeast(0)
            syncEcosystemForServer(first)
            persistProfile()
            reconnectIfActive("nodos importados")
        }
        addLog("[Nodos] ${newList.size} nodo(s) guardados en catálogo local [OK]")
        val insecureCount = newList.count { it.allowInsecure }
        if (insecureCount > 0) {
            addLog("[Seguridad] Advertencia: $insecureCount nodo(s) importado(s) tienen allowInsecure=true (TLS sin validar).")
            Toast.makeText(context, "Aviso: $insecureCount nodo(s) con TLS sin validación (allowInsecure)", Toast.LENGTH_LONG).show()
        }
    }

    fun applyImportedProfile(imported: AeroProfile, sourceLabel: String) {
        if (imported.isExpired()) {
            addLog("[Perfil .arg] Rechazado: el perfil expiró el ${imported.expiryDate}")
            Toast.makeText(context, "Perfil .arg expirado (${imported.expiryDate})", Toast.LENGTH_LONG).show()
            return
        }

        val emb = imported.embeddedServer
        if (emb != null) {
            val updatedCustom = customServers.filterNot { it.id == emb.id } + emb
            customServers = updatedCustom
            prefs.saveCustomServers(updatedCustom)
            val combined = (remoteServers + updatedCustom).distinctBy { it.id }
            serverIndex = combined.indexOfFirst { it.id == emb.id }.coerceAtLeast(0)
        } else {
            serverIndex = if (servers.isEmpty()) 0 else imported.serverIndex.coerceIn(0, servers.lastIndex)
        }

        selectedTunnelMethod = imported.tunnelMethod
        activeEcosystem = imported.ecosystem
        connectionMode = imported.connectionMode
        payloadText = imported.payload
        autoReconnect = imported.autoReconnect
        customDns = imported.customDns
        udpForwarding = imported.udpForwarding
        wakeLock = imported.wakeLock
        dnsPrimary = imported.dnsPrimary
        dnsSecondary = imported.dnsSecondary
        sniHost = imported.sniHost
        proxyPort = imported.proxyPort
        remoteProxyHost = imported.remoteProxyHost
        remoteProxyPort = imported.remoteProxyPort
        remoteProxyUser = imported.remoteProxyUser
        remoteProxyPass = imported.remoteProxyPass
        enablePayload = imported.enablePayload
        enableSslSni = imported.enableSslSni
        enableRemoteProxy = imported.enableRemoteProxy
        enableTlsFragment = imported.enableTlsFragment
        enableIpv6 = imported.enableIpv6
        bypassLan = imported.bypassLan
        mtu = imported.mtu
        dnsMode = imported.dnsMode
        splitTunnelMode = imported.splitTunnelMode
        splitTunnelPackages = imported.splitTunnelPackages
        enablePacketInspector = imported.enablePacketInspector
        enableFirewall = imported.enableFirewall
        enableAdBlocklist = imported.enableAdBlocklist
        recordPcap = imported.recordPcap
        pcapOverIpEnabled = imported.pcapOverIpEnabled
        pcapOverIpPort = imported.pcapOverIpPort
        isLocked = imported.isLocked
        lockPayload = imported.lockPayload
        lockServer = imported.lockServer
        lockProxy = imported.lockProxy
        lockSni = imported.lockSni
        expiryDate = imported.expiryDate
        authorNote = imported.authorNote

        persistProfile()
        addLog("[Perfil .arg] Importado ($sourceLabel: ${imported.ecosystem} / ${imported.connectionMode}) [OK]")
        if (imported.authorNote.isNotBlank()) {
            addLog("[Nota del autor] ${imported.authorNote}")
        }
        if (emb?.allowInsecure == true) {
            addLog("[Seguridad] Advertencia: el nodo del perfil tiene allowInsecure=true (TLS sin validar).")
        }
        Toast.makeText(context, "Perfil .arg importado con éxito", Toast.LENGTH_SHORT).show()
        reconnectIfActive("perfil .arg importado")
    }

    fun openPayloadEditor() {
        if (isLocked || lockPayload) {
            Toast.makeText(context, "Payload bloqueado por el autor (importa otro perfil o restablece en Ajustes → Perfiles .ARG)", Toast.LENGTH_SHORT).show()
        } else {
            activeSubScreen = SubScreen.PAYLOAD_GENERATOR
        }
    }

    fun addOrUpdateFirewallRule(type: FirewallRuleType, value: String, note: String) {
        val clean = value.trim()
        if (clean.isEmpty()) return
        val duplicate = firewallRules.any {
            it.type == type && it.value.equals(clean, ignoreCase = true)
        }
        if (duplicate) {
            Toast.makeText(context, "Ya existe regla para $clean", Toast.LENGTH_SHORT).show()
            return
        }
        val next = listOf(
            FirewallRule(
                id = "fw_${System.currentTimeMillis()}",
                type = type,
                value = clean,
                enabled = true,
                note = note
            )
        ) + firewallRules
        firewallRules = next
        prefs.saveFirewallRules(next)
        if (!enableFirewall) {
            enableFirewall = true
            persistProfile()
        }
        AeroFirewallEngine.configure(true, enableAdBlocklist, next)
        addLog("[Firewall] Regla agregada: ${type.name} -> $clean [OK]")
        if ((vpnStatus.isConnected || vpnStatus.isConnecting) && !vpnStatus.tapBridgeActive) {
            reconnectIfActive("nueva regla Firewall")
        }
    }

    val vpnPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            addLog("Permiso de VPN concedido por Android [OK]")
            launchVpnServiceConnect()
        } else {
            addLog("Permiso de VPN cancelado por el usuario.")
        }
    }

    val exportArgFileLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri ->
        if (uri != null) {
            val activeSrv = servers.getOrNull(serverIndex)
            val savedOk = runCatching {
                context.contentResolver.openOutputStream(uri)?.use { stream ->
                    stream.write(currentProfile(activeSrv).toArgJson().toByteArray(Charsets.UTF_8))
                } != null
            }.getOrDefault(false)
            if (savedOk) {
                addLog("[Perfil .arg] Archivo exportado en almacenamiento del dispositivo [OK]")
                Toast.makeText(context, "Archivo .arg guardado", Toast.LENGTH_SHORT).show()
            } else {
                Toast.makeText(context, "No se pudo guardar el archivo .arg", Toast.LENGTH_SHORT).show()
            }
        }
    }

    val importArgFileLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            val raw = runCatching {
                context.contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText() }
            }.getOrNull()
            val imported = raw?.let { AeroProfile.fromArgJson(it) }
            if (imported != null) {
                applyImportedProfile(imported, "archivo")
            } else {
                Toast.makeText(context, "El archivo seleccionado no es un perfil .arg válido", Toast.LENGTH_SHORT).show()
            }
        }
    }

    val exportPcapLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/vnd.tcpdump.pcap")
    ) { uri ->
        if (uri != null) {
            scope.launch {
                val copied = withContext(Dispatchers.IO) {
                    runCatching {
                        context.contentResolver.openOutputStream(uri)?.use { out ->
                            AeroPcapWriter.copyCaptureTo(out)
                        } ?: 0L
                    }.getOrDefault(0L)
                }
                if (copied > 0L) {
                    addLog("[PCAP] Exportado .pcap ($copied bytes) [OK]")
                    Toast.makeText(context, "Archivo .pcap guardado ($copied B)", Toast.LENGTH_SHORT).show()
                } else {
                    Toast.makeText(context, "No hay paquetes .pcap grabados todavía", Toast.LENGTH_SHORT).show()
                }
            }
        }
    }

    val exportHarLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/json")
    ) { uri ->
        if (uri != null) {
            scope.launch {
                val harText = AeroHarWriter.toHarJson(httpEntries, "2.0")
                val ok = withContext(Dispatchers.IO) {
                    runCatching {
                        context.contentResolver.openOutputStream(uri)?.use { out ->
                            out.write(harText.toByteArray(Charsets.UTF_8))
                            out.flush()
                        } != null
                    }.getOrDefault(false)
                }
                if (ok) {
                    addLog("[HAR] Exportado registro HTTP (${httpEntries.size} entradas) [OK]")
                    Toast.makeText(context, "Archivo .har guardado", Toast.LENGTH_SHORT).show()
                } else {
                    Toast.makeText(context, "No se pudo exportar archivo .har", Toast.LENGTH_SHORT).show()
                }
            }
        }
    }

    val topTitleOverride: String? = when {
        activeSubScreen == SubScreen.PAYLOAD_GENERATOR -> null
        activeSubScreen == SubScreen.ECOSYSTEMS -> null
        selectedTab == AeroTab.MONITOR -> "MONITOR DE TRÁFICO"
        selectedTab == AeroTab.LOGS -> "PANTALLA DE LOGS"
        selectedTab == AeroTab.HERRAMIENTAS -> "HERRAMIENTAS"
        selectedTab == AeroTab.AJUSTES -> "AJUSTES"
        else -> null
    }

    val activeServer = servers.getOrNull(serverIndex)

    AeroBackground {
        Scaffold(
            modifier = Modifier.fillMaxSize(),
            containerColor = Color.Transparent
        ) { innerPadding ->
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding)
                    .padding(horizontal = 14.dp, vertical = 8.dp)
            ) {
                AeroTopBar(
                    titleOverride = topTitleOverride,
                    onMenuClick = {
                        activeSubScreen = if (activeSubScreen == SubScreen.ECOSYSTEMS) {
                            SubScreen.NONE
                        } else {
                            SubScreen.ECOSYSTEMS
                        }
                    },
                    onSettingsClick = {
                        activeSubScreen = SubScreen.NONE
                        selectedTab = AeroTab.AJUSTES
                    }
                )

                Spacer(modifier = Modifier.height(8.dp))

                val contentModifier = Modifier.weight(1f)

                when (activeSubScreen) {
                    SubScreen.PAYLOAD_GENERATOR -> {
                        PayloadGeneratorScreen(
                            initialHost = sniHost,
                            currentPayload = payloadText,
                            onGeneratePayload = { generated ->
                                payloadText = generated
                                enablePayload = true
                                persistProfile()
                                addLog("Payload generado y guardado [OK]")
                                activeSubScreen = SubScreen.NONE
                                selectedTab = AeroTab.INICIO
                                reconnectIfActive("nuevo payload")
                            },
                            onBack = { activeSubScreen = SubScreen.NONE },
                            modifier = contentModifier
                        )
                    }

                    SubScreen.ECOSYSTEMS -> {
                        EcosystemsScreen(
                            activeEcosystem = activeEcosystem,
                            onSelectEcosystem = { chosen ->
                                activeEcosystem = chosen
                                if (chosen == "LOCAL_INSPECTOR") {
                                    connectionMode = "LOCAL_INSPECTOR"
                                    enablePacketInspector = true
                                } else if (chosen == "V2RAY & XRAY") {
                                    connectionMode = "V2RAY_XRAY"
                                } else if (chosen == "UDP Y HYSTERIA") {
                                    connectionMode = "HYSTERIA2"
                                } else if (chosen == "SSH" && connectionMode in listOf("LOCAL_INSPECTOR", "V2RAY_XRAY", "HYSTERIA2")) {
                                    connectionMode = "SSH_DIRECT"
                                }
                                persistProfile()
                                addLog("Ecosistema guardado: $chosen ($connectionMode) [OK]")
                                activeSubScreen = SubScreen.NONE
                                selectedTab = AeroTab.INICIO
                                reconnectIfActive("ecosistema $chosen")
                            },
                            modifier = contentModifier
                        )
                    }

                    SubScreen.NONE -> {
                        when (selectedTab) {
                            AeroTab.INICIO -> {
                                HomeScreen(
                                    isConnected = vpnStatus.isConnected,
                                    isConnecting = vpnStatus.isConnecting,
                                    selectedServer = activeServer,
                                    selectedTunnelMethod = selectedTunnelMethod,
                                    activeEcosystem = activeEcosystem,
                                    connectionMode = connectionMode,
                                    payloadText = payloadText,
                                    isPayloadLocked = isLocked || lockPayload,
                                    isServerLocked = isLocked || lockServer,
                                    isProxyLocked = isLocked || lockProxy,
                                    isSniLocked = isLocked || lockSni,
                                    enablePayload = enablePayload,
                                    enableSslSni = enableSslSni,
                                    enableRemoteProxy = enableRemoteProxy,
                                    enablePacketInspector = enablePacketInspector,
                                    enableFirewall = enableFirewall,
                                    remoteProxyHost = remoteProxyHost,
                                    remoteProxyPort = remoteProxyPort,
                                    remoteProxyUser = remoteProxyUser,
                                    remoteProxyPass = remoteProxyPass,
                                    sniHost = sniHost,
                                    capturedConnsCount = trafficSummary.totalConnections,
                                    blockedCount = trafficSummary.blockedCount,
                                    speedText = vpnStatus.speedText,
                                    upSpeedText = vpnStatus.upSpeedText,
                                    downSpeedText = vpnStatus.downSpeedText,
                                    pingText = vpnStatus.pingText,
                                    dataText = vpnStatus.dataText,
                                    lastError = vpnStatus.lastError,
                                    onToggleConnect = {
                                        if (vpnStatus.isConnected || vpnStatus.isConnecting) {
                                            stopVpnService()
                                        } else if (activeServer == null && connectionMode != "LOCAL_INSPECTOR") {
                                            Toast.makeText(
                                                context,
                                                "Agrega o importa un nodo primero (o usa Monitor PCAP)",
                                                Toast.LENGTH_SHORT
                                            ).show()
                                            showServerSelector = true
                                        } else {
                                            val prepareResult = runCatching {
                                                VpnService.prepare(context)
                                            }
                                            if (prepareResult.isFailure) {
                                                val msg = "✗ El sistema bloqueó VpnService.prepare: ${prepareResult.exceptionOrNull()?.message ?: "no disponible"}"
                                                addLog(msg)
                                                Toast.makeText(context, msg, Toast.LENGTH_LONG).show()
                                            } else {
                                                val prepareIntent = prepareResult.getOrNull()
                                                if (prepareIntent != null) {
                                                    addLog("Solicitando autorización VpnService del sistema...")
                                                    vpnPermissionLauncher.launch(prepareIntent)
                                                } else {
                                                    launchVpnServiceConnect()
                                                }
                                            }
                                        }
                                    },
                                    onCycleServer = {
                                        if (isLocked || lockServer) {
                                            Toast.makeText(context, "Servidor bloqueado por el autor", Toast.LENGTH_SHORT).show()
                                        } else if (servers.isEmpty()) {
                                            showServerSelector = true
                                        } else {
                                            serverIndex = (serverIndex + 1) % servers.size
                                            val nextSrv = servers[serverIndex]
                                            syncEcosystemForServer(nextSrv)
                                            persistProfile()
                                            val srvLabel = if (isLocked || lockServer) "🔒 Nodo Protegido" else "${nextSrv.name} (${nextSrv.host}:${nextSrv.port})"
                                            addLog("Servidor seleccionado: $srvLabel [OK]")
                                            reconnectIfActive("cambio de servidor")
                                        }
                                    },
                                    onOpenServerSelector = {
                                        if (isLocked || lockServer) {
                                            Toast.makeText(context, "Servidor bloqueado por el autor", Toast.LENGTH_SHORT).show()
                                        } else {
                                            showServerSelector = true
                                        }
                                    },
                                    onSelectTunnelMethod = { method ->
                                        selectedTunnelMethod = method
                                        persistProfile()
                                        addLog("Método de túnel guardado: $method [OK]")
                                        reconnectIfActive("método $method")
                                    },
                                    onSelectConnectionMode = { mode ->
                                        connectionMode = mode
                                        when (mode) {
                                            "LOCAL_INSPECTOR" -> {
                                                activeEcosystem = "LOCAL_INSPECTOR"
                                                enablePacketInspector = true
                                            }
                                            "V2RAY_XRAY" -> activeEcosystem = "V2RAY & XRAY"
                                            "HYSTERIA2" -> activeEcosystem = "UDP Y HYSTERIA"
                                            "DIRECT_FRAGMENT" -> {
                                                enableTlsFragment = true
                                                activeEcosystem = "SSH"
                                            }
                                            "SSH_PAYLOAD" -> {
                                                activeEcosystem = "SSH"
                                                enablePayload = true
                                                selectedTunnelMethod = "HTTP"
                                            }
                                            "SSH_PROXY_PAYLOAD" -> {
                                                activeEcosystem = "SSH"
                                                enablePayload = true
                                                enableRemoteProxy = true
                                                selectedTunnelMethod = "HTTP"
                                            }
                                            "SSH_SSL" -> {
                                                activeEcosystem = "SSH"
                                                enableSslSni = true
                                                selectedTunnelMethod = "SSL"
                                            }
                                            "SSH_SSL_PAYLOAD" -> {
                                                activeEcosystem = "SSH"
                                                enablePayload = true
                                                enableSslSni = true
                                                selectedTunnelMethod = "SSL"
                                            }
                                            else -> {
                                                activeEcosystem = "SSH"
                                                selectedTunnelMethod = "SSH"
                                            }
                                        }
                                        persistProfile()
                                        addLog("Modo de conexión: $mode [OK]")
                                        reconnectIfActive("modo $mode")
                                    },
                                    onToggleQuickFlag = { flag, state ->
                                        when (flag) {
                                            "payload" -> enablePayload = state
                                            "ssl" -> enableSslSni = state
                                            "proxy" -> enableRemoteProxy = state
                                            "inspector" -> enablePacketInspector = state
                                            "firewall" -> {
                                                enableFirewall = state
                                                AeroFirewallEngine.configure(state, enableAdBlocklist, firewallRules)
                                            }
                                        }
                                        persistProfile()
                                        addLog("Ajuste rápido $flag = ${if (state) "ON" else "OFF"}")
                                        reconnectIfActive("ajuste $flag")
                                    },
                                    onUpdateProxyAndSni = { pHost, pPort, pUser, pPass, newSni ->
                                        remoteProxyHost = pHost
                                        remoteProxyPort = pPort
                                        remoteProxyUser = pUser
                                        remoteProxyPass = pPass
                                        sniHost = newSni
                                        persistProfile()
                                        val proxySummary = if (isLocked || lockProxy) "🔒" else "$pHost:$pPort"
                                        val sniSummary = if (isLocked || lockSni) "🔒" else newSni
                                        addLog("[Proxy/SNI] Actualizado ($proxySummary • SNI=$sniSummary) [OK]")
                                        Toast.makeText(context, "Proxy/SNI aplicado", Toast.LENGTH_SHORT).show()
                                        reconnectIfActive("Proxy/SNI")
                                    },
                                    onOpenMonitorTab = {
                                        selectedTab = AeroTab.MONITOR
                                    },
                                    onOpenLogs = {
                                        selectedTab = AeroTab.LOGS
                                    },
                                    onOpenPayloadGenerator = {
                                        openPayloadEditor()
                                    },
                                    modifier = contentModifier
                                )
                            }

                            AeroTab.MONITOR -> {
                                InspectorScreen(
                                    isVpnConnected = vpnStatus.isConnected,
                                    connections = connections,
                                    appStats = appStats,
                                    httpEntries = httpEntries,
                                    summary = trafficSummary,
                                    firewallEnabled = enableFirewall,
                                    adBlockEnabled = enableAdBlocklist,
                                    firewallRules = firewallRules,
                                    recordPcap = recordPcap,
                                    pcapOverIpEnabled = pcapOverIpEnabled,
                                    pcapOverIpPort = pcapOverIpPort,
                                    pcapOverIpRunning = pcapOverIpRunning,
                                    pcapOverIpClients = pcapOverIpClients,
                                    installedApps = installedApps,
                                    onToggleFirewall = { enabled ->
                                        enableFirewall = enabled
                                        persistProfile()
                                        AeroFirewallEngine.configure(enabled, enableAdBlocklist, firewallRules)
                                        addLog("[Firewall] ${if (enabled) "ACTIVO" else "DESACTIVADO"}")
                                        reconnectIfActive("Firewall")
                                    },
                                    onToggleAdBlock = { enabled ->
                                        enableAdBlocklist = enabled
                                        persistProfile()
                                        AeroFirewallEngine.configure(enableFirewall, enabled, firewallRules)
                                        addLog("[AdBlock] ${if (enabled) "ACTIVO" else "DESACTIVADO"}")
                                        reconnectIfActive("AdBlock")
                                    },
                                    onAddFirewallRule = { type, value, note ->
                                        addOrUpdateFirewallRule(type, value, note)
                                    },
                                    onToggleFirewallRule = { ruleId ->
                                        val next = firewallRules.map {
                                            if (it.id == ruleId) it.copy(enabled = !it.enabled) else it
                                        }
                                        firewallRules = next
                                        prefs.saveFirewallRules(next)
                                        AeroFirewallEngine.configure(enableFirewall, enableAdBlocklist, next)
                                    },
                                    onDeleteFirewallRule = { ruleId ->
                                        val next = firewallRules.filterNot { it.id == ruleId }
                                        firewallRules = next
                                        prefs.saveFirewallRules(next)
                                        AeroFirewallEngine.configure(enableFirewall, enableAdBlocklist, next)
                                    },
                                    onToggleRecordPcap = { enabled ->
                                        recordPcap = enabled
                                        persistProfile()
                                        if (vpnStatus.isConnected) {
                                            if (enabled) {
                                                val pcapFile = File(context.getExternalFilesDir(null) ?: context.filesDir, "aerotunnel_capture.pcap")
                                                AeroPcapWriter.start(pcapFile)
                                                addLog("[PCAP] Grabando en ${pcapFile.name} [OK]")
                                                if (!vpnStatus.tapBridgeActive) {
                                                    reconnectIfActive("grabación PCAP")
                                                }
                                            } else {
                                                AeroPcapWriter.stop()
                                                addLog("[PCAP] Grabación detenida [OK]")
                                            }
                                        }
                                    },
                                    onTogglePcapOverIp = { enabled ->
                                        pcapOverIpEnabled = enabled
                                        persistProfile()
                                        if (vpnStatus.isConnected) {
                                            if (enabled) {
                                                AeroPcapOverIpServer.start(pcapOverIpPort) { msg -> addLog(msg) }
                                                if (!vpnStatus.tapBridgeActive) {
                                                    reconnectIfActive("PCAP-over-IP")
                                                }
                                            } else {
                                                AeroPcapOverIpServer.stop()
                                                addLog("[PCAP-over-IP] Servidor detenido")
                                            }
                                        }
                                    },
                                    onUpdatePcapOverIpPort = { newPort ->
                                        pcapOverIpPort = newPort
                                        persistProfile()
                                        if (vpnStatus.isConnected && pcapOverIpEnabled) {
                                            AeroPcapOverIpServer.start(newPort) { msg -> addLog(msg) }
                                        }
                                    },
                                    onExportPcap = {
                                        exportPcapLauncher.launch("aerotunnel_capture.pcap")
                                    },
                                    onExportHar = {
                                        if (httpEntries.isEmpty()) {
                                            Toast.makeText(context, "No hay peticiones HTTP capturadas aún", Toast.LENGTH_SHORT).show()
                                        } else {
                                            exportHarLauncher.launch("aerotunnel_http.har")
                                        }
                                    },
                                    onClearCapture = {
                                        AeroTrafficRepository.clearAll()
                                        AeroPcapWriter.clearCapture()
                                        addLog("[Monitor] Captura y métricas limpiadas [OK]")
                                    },
                                    onRefreshApps = {
                                        loadInstalledAppsAsync()
                                    },
                                    modifier = contentModifier
                                )
                            }

                            AeroTab.LOGS -> {
                                LogsScreen(
                                    logs = logs,
                                    onClearLogs = { logs.clear() },
                                    modifier = contentModifier
                                )
                            }

                            AeroTab.HERRAMIENTAS -> {
                                ToolsScreen(
                                    activeDnsPrimary = dnsPrimary,
                                    activeDnsSecondary = dnsSecondary,
                                    activeDnsMode = dnsMode,
                                    activeProxyPort = proxyPort,
                                    onOpenPayloadGenerator = {
                                        openPayloadEditor()
                                    },
                                    onToolLog = { line ->
                                        addLog(line)
                                    },
                                    onApplyCleanIp = { cleanIp ->
                                        val currentSrv = servers.getOrNull(serverIndex)
                                        val existingIdx = servers.indexOfFirst { it.host == cleanIp }
                                        if (existingIdx >= 0 && (currentSrv == null || currentSrv.protocol.equals("DIRECT", ignoreCase = true))) {
                                            serverIndex = existingIdx
                                        } else {
                                            val cleanNode = if (currentSrv != null && !currentSrv.protocol.equals("DIRECT", ignoreCase = true)) {
                                                currentSrv.copy(
                                                    id = "custom_ip_${System.currentTimeMillis()}",
                                                    name = "${currentSrv.name} • $cleanIp",
                                                    host = cleanIp
                                                )
                                            } else {
                                                AeroServer(
                                                    id = "custom_ip_${System.currentTimeMillis()}",
                                                    name = "IP Limpia • $cleanIp",
                                                    host = cleanIp,
                                                    port = 443,
                                                    recommendedMethod = selectedTunnelMethod,
                                                    flagTopHex = 0xFF00F0FF,
                                                    flagMidHex = 0xFFFFFFFF,
                                                    flagBotHex = 0xFF089E45
                                                )
                                            }
                                            val updatedCustom = customServers + cleanNode
                                            customServers = updatedCustom
                                            prefs.saveCustomServers(updatedCustom)
                                            val combined = (remoteServers + updatedCustom).distinctBy { it.id }
                                            serverIndex = combined.indexOfFirst { it.id == cleanNode.id }
                                                .coerceAtLeast(0)
                                        }
                                        persistProfile()
                                        addLog("[Cazador de IP] Servidor activo actualizado a $cleanIp [OK]")
                                        reconnectIfActive("IP limpia $cleanIp")
                                    },
                                    onApplySniHost = { newSni ->
                                        sniHost = newSni
                                        payloadText = if (payloadText.contains("Host:", ignoreCase = true)) {
                                            payloadText.replace(
                                                Regex("Host:\\s*[^\\r\\n\\[]+", RegexOption.IGNORE_CASE),
                                                "Host: $newSni"
                                            )
                                        } else {
                                            "CONNECT [host_port] HTTP/1.1[crlf]\nHost: $newSni[crlf]\nConnection: Keep-Alive[crlf][crlf]"
                                        }
                                        persistProfile()
                                        val sniLog = if (isLocked || lockSni) "🔒" else newSni
                                        addLog("[Escáner SNI] SNI aplicado al payload: $sniLog [OK]")
                                        reconnectIfActive("SNI $sniLog")
                                    },
                                    onApplyDns = { primary, secondary ->
                                        dnsPrimary = primary
                                        dnsSecondary = secondary
                                        customDns = true
                                        persistProfile()
                                        addLog("[Cambiador DNS] DNS activo configurado: $primary / $secondary ($dnsMode) [OK]")
                                        reconnectIfActive("DNS $primary")
                                    },
                                    onChangeDnsMode = { mode ->
                                        dnsMode = mode
                                        persistProfile()
                                    },
                                    onImportServers = { importedList ->
                                        importBatchServers(importedList, selectFirst = true)
                                    },
                                    modifier = contentModifier
                                )
                            }

                            AeroTab.AJUSTES -> {
                                SettingsScreen(
                                    activeEcosystem = activeEcosystem,
                                    autoReconnect = autoReconnect,
                                    customDns = customDns,
                                    udpForwarding = udpForwarding,
                                    wakeLock = wakeLock,
                                    dnsPrimary = dnsPrimary,
                                    dnsSecondary = dnsSecondary,
                                    isLocked = isLocked,
                                    lockPayload = lockPayload,
                                    lockServer = lockServer,
                                    lockProxy = lockProxy,
                                    lockSni = lockSni,
                                    expiryDate = expiryDate,
                                    authorNote = authorNote,
                                    bypassLan = bypassLan,
                                    enableIpv6 = enableIpv6,
                                    enableTlsFragment = enableTlsFragment,
                                    dnsMode = dnsMode,
                                    mtu = mtu,
                                    splitTunnelMode = splitTunnelMode,
                                    splitTunnelPackages = splitTunnelPackages,
                                    installedApps = installedApps,
                                    onToggleAutoReconnect = {
                                        autoReconnect = it
                                        persistProfile()
                                        addLog("Auto-Reconexión: ${if (it) "ACTIVA" else "INACTIVA"}")
                                        reconnectIfActive("auto-reconexión")
                                    },
                                    onToggleCustomDns = {
                                        customDns = it
                                        persistProfile()
                                        addLog("DNS Cloud Aero ($dnsPrimary): ${if (it) "ACTIVO" else "INACTIVO"}")
                                        reconnectIfActive("ajuste DNS")
                                    },
                                    onToggleUdpForwarding = {
                                        udpForwarding = it
                                        persistProfile()
                                        addLog("Reenvío UDP: ${if (it) "ACTIVO" else "INACTIVO"}")
                                        reconnectIfActive("reenvío UDP")
                                    },
                                    onToggleWakeLock = {
                                        wakeLock = it
                                        persistProfile()
                                        addLog("CPU WakeLock: ${if (it) "ACTIVO" else "INACTIVO"}")
                                        reconnectIfActive("WakeLock")
                                    },
                                    onToggleBypassLan = {
                                        bypassLan = it
                                        persistProfile()
                                        reconnectIfActive("Bypass LAN")
                                    },
                                    onToggleIpv6 = {
                                        enableIpv6 = it
                                        persistProfile()
                                        reconnectIfActive("IPv6")
                                    },
                                    onToggleTlsFragment = {
                                        enableTlsFragment = it
                                        persistProfile()
                                        reconnectIfActive("Fragmentación TLS")
                                    },
                                    onChangeDnsMode = { mode ->
                                        dnsMode = mode
                                        persistProfile()
                                        addLog("[DNS] Modo cambiado a $mode [OK]")
                                        reconnectIfActive("DNS $mode")
                                    },
                                    onChangeMtu = { newMtu ->
                                        mtu = newMtu
                                        persistProfile()
                                        addLog("[TUN] MTU configurado a $newMtu [OK]")
                                        reconnectIfActive("MTU $newMtu")
                                    },
                                    onChangeSplitTunnelMode = { mode ->
                                        splitTunnelMode = mode
                                        persistProfile()
                                        addLog("[Split Tunnel] Modo: $mode")
                                        reconnectIfActive("Split Tunneling")
                                    },
                                    onToggleSplitTunnelPackage = { pkg ->
                                        val next = if (pkg in splitTunnelPackages) {
                                            splitTunnelPackages - pkg
                                        } else {
                                            splitTunnelPackages + pkg
                                        }
                                        splitTunnelPackages = next
                                        persistProfile()
                                    },
                                    onRefreshApps = {
                                        loadInstalledAppsAsync()
                                    },
                                    onToggleLockProfile = {
                                        isLocked = it
                                        persistProfile()
                                        addLog("[Perfil .arg v5] Bloqueo AES-256-GCM: ${if (it) "ACTIVO" else "DESACTIVADO"}")
                                    },
                                    onToggleGranularLock = { lockField, state ->
                                        when (lockField) {
                                            "payload" -> lockPayload = state
                                            "server" -> lockServer = state
                                            "proxy" -> lockProxy = state
                                            "sni" -> lockSni = state
                                        }
                                        persistProfile()
                                    },
                                    onExpiryDateChange = {
                                        expiryDate = it
                                        persistProfile()
                                    },
                                    onAuthorNoteChange = {
                                        authorNote = it
                                        persistProfile()
                                    },
                                    onExportArg = {
                                        val profile = currentProfile(activeServer)
                                        val file = prefs.exportArgFile(profile)
                                        val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                        clipboard.setPrimaryClip(ClipData.newPlainText("AeroTunnel .arg", profile.toArgJson()))
                                        addLog("[Perfil .arg] Exportado en ${file.name} y copiado al portapapeles [OK]")
                                        Toast.makeText(context, "Perfil .arg exportado y copiado", Toast.LENGTH_SHORT).show()
                                    },
                                    onImportArg = {
                                        val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                        val clipText = clipboard.primaryClip
                                            ?.takeIf { it.itemCount > 0 }
                                            ?.getItemAt(0)
                                            ?.text
                                            ?.toString()
                                        val imported = (if (!clipText.isNullOrBlank()) AeroProfile.fromArgJson(clipText) else null)
                                            ?: runCatching { prefs.readExportedArgFile() }.getOrNull()
                                        if (imported != null) {
                                            applyImportedProfile(imported, "portapapeles/local")
                                        } else {
                                            Toast.makeText(context, "No se encontró perfil .arg para importar", Toast.LENGTH_SHORT).show()
                                        }
                                    },
                                    onExportArgFile = {
                                        exportArgFileLauncher.launch("aerotunnel_profile.arg")
                                    },
                                    onImportArgFile = {
                                        importArgFileLauncher.launch(arrayOf("*/*"))
                                    },
                                    onResetLockedProfile = {
                                        if (vpnStatus.isConnected || vpnStatus.isConnecting) {
                                            stopVpnService()
                                        }
                                        val currentLockedServerId = if (isLocked || lockServer) servers.getOrNull(serverIndex)?.id else null
                                        if (currentLockedServerId != null && currentLockedServerId in customServerIds) {
                                            val cleaned = customServers.filterNot { it.id == currentLockedServerId }
                                            customServers = cleaned
                                            prefs.saveCustomServers(cleaned)
                                            serverIndex = 0
                                        }
                                        prefs.resetProfileToDefaults()
                                        isLocked = false
                                        lockPayload = false
                                        lockServer = false
                                        lockProxy = false
                                        lockSni = false
                                        expiryDate = ""
                                        authorNote = ""
                                        payloadText = "CONNECT [host_port] HTTP/1.1[crlf]\nHost: cdn.aerotunnel.net[crlf]\nConnection: Keep-Alive[crlf][crlf]"
                                        remoteProxyHost = ""
                                        remoteProxyPort = 8080
                                        remoteProxyUser = ""
                                        remoteProxyPass = ""
                                        sniHost = "cdn.aerotunnel.net"
                                        persistProfile()
                                        addLog("[Perfil .arg] Perfil bloqueado restablecido a valores por defecto [OK]")
                                        Toast.makeText(context, "Perfil restablecido y desbloqueado", Toast.LENGTH_SHORT).show()
                                    },
                                    onClearKnownSshHosts = {
                                        prefs.clearAll()
                                        addLog("[SSH TOFU] Huellas de servidores conocidas borradas [OK]")
                                        Toast.makeText(context, "Huellas SSH borradas", Toast.LENGTH_SHORT).show()
                                    },
                                    onOpenEcosystems = {
                                        activeSubScreen = SubScreen.ECOSYSTEMS
                                    },
                                    modifier = contentModifier
                                )
                            }
                        }
                    }
                }

                Spacer(modifier = Modifier.height(8.dp))

                AeroBottomNavBar(
                    selectedTab = selectedTab,
                    onTabSelected = { tab ->
                        activeSubScreen = SubScreen.NONE
                        selectedTab = tab
                    }
                )
            }
        }
    }

    if (showServerSelector) {
        AeroServerSelectorDialog(
            servers = servers,
            selectedIndex = serverIndex,
            customServerIds = customServerIds,
            onSelectServer = { idx ->
                if (servers.isNotEmpty()) {
                    serverIndex = idx.coerceIn(0, servers.lastIndex)
                    val chosen = servers[serverIndex]
                    syncEcosystemForServer(chosen)
                    persistProfile()
                    showServerSelector = false
                    val chosenLog = if (isLocked || lockServer) "🔒 Nodo Protegido" else "${chosen.name} [${chosen.protocol}] (${chosen.host}:${chosen.port})"
                    addLog("Servidor seleccionado: $chosenLog [OK]")
                    reconnectIfActive("servidor ${if (isLocked || lockServer) "protegido" else chosen.name}")
                }
            },
            onAddCustomServer = { newSrv ->
                val updatedCustom = customServers + newSrv
                customServers = updatedCustom
                prefs.saveCustomServers(updatedCustom)
                val combined = (remoteServers + updatedCustom).distinctBy { it.id }
                serverIndex = combined.indexOfFirst { it.id == newSrv.id }.coerceAtLeast(0)
                syncEcosystemForServer(newSrv)
                persistProfile()
                showServerSelector = false
                addLog("[Nodos] Nodo ${newSrv.protocol} agregado en almacenamiento local: ${newSrv.name} (${newSrv.host}:${newSrv.port}) [OK]")
                if (newSrv.allowInsecure) {
                    addLog("[Seguridad] Advertencia: ${newSrv.name} tiene allowInsecure=true (TLS sin validar).")
                    Toast.makeText(context, "Aviso: nodo con TLS sin validación (allowInsecure)", Toast.LENGTH_LONG).show()
                }
                reconnectIfActive("nuevo nodo ${newSrv.name}")
            },
            onImportMultipleServers = { importedBatch ->
                importBatchServers(importedBatch, selectFirst = true)
                showServerSelector = false
            },
            onDeleteCustomServer = { toDelete ->
                val updatedCustom = customServers.filterNot { it.id == toDelete.id }
                customServers = updatedCustom
                prefs.saveCustomServers(updatedCustom)
                val combined = (remoteServers + updatedCustom).distinctBy { it.id }
                serverIndex = if (combined.isEmpty()) 0 else serverIndex.coerceIn(0, combined.lastIndex)
                persistProfile()
                addLog("[Nodos] Nodo eliminado: ${toDelete.name}")
            },
            onDismiss = { showServerSelector = false }
        )
    }
}

@Preview(showBackground = true, widthDp = 390, heightDp = 844)
@Composable
fun AeroTunnelPreview() {
    AeroTunnelTheme {
        AeroTunnelApp()
    }
}
