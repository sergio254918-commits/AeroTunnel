package com.aerotunnel.app.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.TrafficStats
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import androidx.core.app.NotificationCompat
import com.aerotunnel.app.MainActivity
import com.aerotunnel.app.R
import com.aerotunnel.app.data.AeroPrefs
import com.aerotunnel.app.data.AeroServer
import com.aerotunnel.app.inspector.AeroFirewallEngine
import com.aerotunnel.app.inspector.AeroPacketParser
import com.aerotunnel.app.inspector.AeroPacketTapBridge
import com.aerotunnel.app.inspector.AeroPcapOverIpServer
import com.aerotunnel.app.inspector.AeroPcapWriter
import com.aerotunnel.app.inspector.AeroTrafficRepository
import com.aerotunnel.app.network.AeroRelayPool
import com.aerotunnel.app.network.NetworkTools
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.cancel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import libv2ray.CoreCallbackHandler
import libv2ray.CoreController
import libv2ray.Libv2ray
import libv2ray.ProcessFinder
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.URI
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.atomic.AtomicLong
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import kotlin.math.max
import kotlin.system.measureTimeMillis

data class AeroVpnStatus(
    val isConnected: Boolean = false,
    val isConnecting: Boolean = false,
    val serverName: String = "Sin nodo",
    val ecosystem: String = "SSH",
    val tunnelMethod: String = "SSH",
    val speedText: String = "0.0 KB/s",
    val upSpeedText: String = "0.0 KB/s",
    val downSpeedText: String = "0.0 KB/s",
    val pingText: String = "-- ms",
    val dataText: String = "0.00 MB",
    val activeModeLabel: String = "SSH_DIRECT",
    val blockedCount: Int = 0,
    val capturedConnsCount: Int = 0,
    val tapBridgeActive: Boolean = false,
    val lastError: String = ""
)

class AeroVpnService : VpnService() {

    private data class TunnelConnectConfig(
        val server: AeroServer,
        val tunnelMethod: String,
        val ecosystem: String,
        val connectionMode: String,
        val payload: String,
        val customDns: Boolean,
        val sniHost: String,
        val dnsPrimary: String,
        val dnsSecondary: String,
        val autoReconnect: Boolean,
        val udpForwarding: Boolean,
        val wakeLock: Boolean,
        val effectiveProxyHost: String,
        val effectiveProxyPort: Int,
        val effectiveProxyUser: String,
        val effectiveProxyPass: String,
        val enablePayload: Boolean,
        val enableSslSni: Boolean,
        val enableRemoteProxy: Boolean,
        val enableTlsFragment: Boolean,
        val enableIpv6: Boolean,
        val bypassLan: Boolean,
        val mtu: Int,
        val dnsMode: String,
        val splitTunnelMode: String,
        val splitTunnelPackages: List<String>,
        val enablePacketInspector: Boolean,
        val enableFirewall: Boolean,
        val enableAdBlocklist: Boolean,
        val recordPcap: Boolean,
        val pcapOverIpEnabled: Boolean,
        val pcapOverIpPort: Int,
        val maskSensitiveLogs: Boolean
    ) {
        val isLocalInspectorMode: Boolean
            get() = ecosystem == "LOCAL_INSPECTOR" || connectionMode == "LOCAL_INSPECTOR"
        val effectiveModeLabel: String
            get() = if (isLocalInspectorMode) "LOCAL_INSPECTOR" else connectionMode
        val displayEndpoint: String
            get() = if (maskSensitiveLogs) "🔒 [Protegido]" else "${server.host}:${server.port}"
        val displayName: String
            get() = if (maskSensitiveLogs && !isLocalInspectorMode) "🔒 Nodo Protegido" else server.name
    }

    private val lifecycleExecutor = Executors.newSingleThreadExecutor { runnable ->
        Thread(runnable, "aero-vpn-lifecycle").apply { isDaemon = true }
    }
    private val lifecycleDispatcher = lifecycleExecutor.asCoroutineDispatcher()
    private val lifecycleScope = CoroutineScope(SupervisorJob() + lifecycleDispatcher)
    private val lifecycleMutex = Mutex()
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    private var tunInterface: ParcelFileDescriptor? = null
    private var packetTapBridge: AeroPacketTapBridge? = null
    private var localProxyServer: ServerSocket? = null
    private var localProxyJob: Job? = null
    private var monitorJob: Job? = null
    private var connectJob: Job? = null
    private var reconnectJob: Job? = null
    private var wakeLockHandle: PowerManager.WakeLock? = null
    private var xrayController: CoreController? = null
    private val sshTunnel = SshTunnelManager()
    private val sessionGen = AtomicLong(0L)
    private val localProxySockets: MutableSet<Socket> = ConcurrentHashMap.newKeySet()

    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    @Volatile
    private var networkLostDuringSession = false
    @Volatile
    private var activeUnderlyingNetworkHandle: Long? = null
    @Volatile
    private var activeConnectConfig: TunnelConnectConfig? = null
    @Volatile
    private var userRequestedDisconnect = false

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent == null) {
            stopSelf()
            return START_NOT_STICKY
        }
        when (intent.action) {
            ACTION_DISCONNECT -> {
                requestStopVpnTunnel("Túnel desconectado por el usuario.", stopService = true)
                return START_NOT_STICKY
            }
            ACTION_CONNECT -> {
                val server = AeroServer(
                    name = intent.getStringExtra(EXTRA_SERVER_NAME) ?: "",
                    host = intent.getStringExtra(EXTRA_SERVER_HOST) ?: "",
                    port = intent.getIntExtra(EXTRA_SERVER_PORT, 443),
                    protocol = intent.getStringExtra(EXTRA_PROTOCOL) ?: "DIRECT",
                    username = intent.getStringExtra(EXTRA_USERNAME) ?: "",
                    password = intent.getStringExtra(EXTRA_PASSWORD) ?: "",
                    uuid = intent.getStringExtra(EXTRA_UUID) ?: "",
                    alterId = intent.getIntExtra(EXTRA_ALTER_ID, 0),
                    security = intent.getStringExtra(EXTRA_SECURITY) ?: "auto",
                    network = intent.getStringExtra(EXTRA_NETWORK) ?: "ws",
                    path = intent.getStringExtra(EXTRA_PATH) ?: "/vmess",
                    grpcMode = intent.getStringExtra(EXTRA_GRPC_MODE) ?: "gun",
                    tls = intent.getBooleanExtra(EXTRA_TLS, true),
                    sni = intent.getStringExtra(EXTRA_SERVER_SNI) ?: "",
                    allowInsecure = intent.getBooleanExtra(EXTRA_ALLOW_INSECURE, false),
                    wgPrivateKey = intent.getStringExtra(EXTRA_WG_PRIVATE_KEY) ?: "",
                    wgPublicKey = intent.getStringExtra(EXTRA_WG_PUBLIC_KEY) ?: "",
                    wgAddress = intent.getStringExtra(EXTRA_WG_ADDRESS) ?: "10.66.66.2/32",
                    nsDomain = intent.getStringExtra(EXTRA_NS_DOMAIN) ?: "",
                    dnsPublicKey = intent.getStringExtra(EXTRA_DNS_PUBLIC_KEY) ?: "",
                    ovpnConfig = intent.getStringExtra(EXTRA_OVPN_CONFIG) ?: "",
                    realityPublicKey = intent.getStringExtra(EXTRA_REALITY_PBK) ?: "",
                    realityShortId = intent.getStringExtra(EXTRA_REALITY_SID) ?: "",
                    realityFingerprint = intent.getStringExtra(EXTRA_REALITY_FP) ?: "chrome",
                    flow = intent.getStringExtra(EXTRA_FLOW) ?: "",
                    obfsType = intent.getStringExtra(EXTRA_OBFS_TYPE) ?: "",
                    obfsPassword = intent.getStringExtra(EXTRA_OBFS_PWD) ?: "",
                    portHopping = intent.getStringExtra(EXTRA_PORT_HOPPING) ?: "",
                    upMbps = intent.getIntExtra(EXTRA_UP_MBPS, 100),
                    downMbps = intent.getIntExtra(EXTRA_DOWN_MBPS, 100),
                    alpn = intent.getStringExtra(EXTRA_ALPN) ?: "h3",
                    remoteProxyHost = intent.getStringExtra(EXTRA_REMOTE_PROXY_HOST) ?: "",
                    remoteProxyPort = intent.getIntExtra(EXTRA_REMOTE_PROXY_PORT, 8080),
                    remoteProxyUser = intent.getStringExtra(EXTRA_REMOTE_PROXY_USER) ?: "",
                    remoteProxyPass = intent.getStringExtra(EXTRA_REMOTE_PROXY_PASS) ?: "",
                    sshPrivateKey = intent.getStringExtra(EXTRA_SSH_PRIVATE_KEY) ?: "",
                    sshCompression = intent.getBooleanExtra(EXTRA_SSH_COMPRESSION, false),
                    udpgwPort = intent.getIntExtra(EXTRA_UDPGW_PORT, 7300),
                    httpHostHeader = intent.getStringExtra(EXTRA_HTTP_HOST_HEADER) ?: "",
                    realitySpiderX = intent.getStringExtra(EXTRA_REALITY_SPX) ?: "",
                    muxEnabled = intent.getBooleanExtra(EXTRA_MUX_ENABLED, false),
                    muxConcurrency = intent.getIntExtra(EXTRA_MUX_CONCURRENCY, 8),
                    customXrayJson = intent.getStringExtra(EXTRA_CUSTOM_XRAY_JSON) ?: ""
                )
                val tunnelMethod = intent.getStringExtra(EXTRA_TUNNEL_METHOD) ?: "SSH"
                val ecosystem = intent.getStringExtra(EXTRA_ECOSYSTEM) ?: "SSH"
                val connectionMode = intent.getStringExtra(EXTRA_CONNECTION_MODE) ?: "SSH_DIRECT"
                val payload = intent.getStringExtra(EXTRA_PAYLOAD) ?: ""
                val customDns = intent.getBooleanExtra(EXTRA_CUSTOM_DNS, true)
                val sniHost = intent.getStringExtra(EXTRA_SNI_HOST) ?: "cdn.aerotunnel.net"
                val dnsPrimary = intent.getStringExtra(EXTRA_DNS_PRIMARY) ?: "1.1.1.1"
                val dnsSecondary = intent.getStringExtra(EXTRA_DNS_SECONDARY) ?: "1.0.0.1"
                val autoReconnect = intent.getBooleanExtra(EXTRA_AUTO_RECONNECT, true)
                val udpForwarding = intent.getBooleanExtra(EXTRA_UDP_FORWARDING, true)
                val wakeLock = intent.getBooleanExtra(EXTRA_WAKE_LOCK, false)

                val profileRemoteProxyHost = intent.getStringExtra(EXTRA_PROFILE_PROXY_HOST) ?: ""
                val profileRemoteProxyPort = intent.getIntExtra(EXTRA_PROFILE_PROXY_PORT, 8080)
                val profileRemoteProxyUser = intent.getStringExtra(EXTRA_PROFILE_PROXY_USER) ?: ""
                val profileRemoteProxyPass = intent.getStringExtra(EXTRA_PROFILE_PROXY_PASS) ?: ""
                val enablePayload = intent.getBooleanExtra(EXTRA_ENABLE_PAYLOAD, true)
                val enableSslSni = intent.getBooleanExtra(EXTRA_ENABLE_SSL_SNI, false)
                val enableRemoteProxy = intent.getBooleanExtra(EXTRA_ENABLE_REMOTE_PROXY, false)
                val enableTlsFragment = intent.getBooleanExtra(EXTRA_ENABLE_TLS_FRAGMENT, false)
                val enableIpv6 = intent.getBooleanExtra(EXTRA_ENABLE_IPV6, false)
                val bypassLan = intent.getBooleanExtra(EXTRA_BYPASS_LAN, true)
                val mtu = intent.getIntExtra(EXTRA_MTU, 1400).coerceIn(1200, 1500)
                val dnsMode = intent.getStringExtra(EXTRA_DNS_MODE) ?: "UDP"
                val splitTunnelMode = intent.getStringExtra(EXTRA_SPLIT_TUNNEL_MODE) ?: "ALL"
                val splitTunnelPackages = intent.getStringArrayListExtra(EXTRA_SPLIT_TUNNEL_PACKAGES)
                    ?.toList().orEmpty()
                val enablePacketInspector = intent.getBooleanExtra(EXTRA_ENABLE_PACKET_INSPECTOR, true)
                val enableFirewall = intent.getBooleanExtra(EXTRA_ENABLE_FIREWALL, false)
                val enableAdBlocklist = intent.getBooleanExtra(EXTRA_ENABLE_ADBLOCK, false)
                val recordPcap = intent.getBooleanExtra(EXTRA_RECORD_PCAP, false)
                val pcapOverIpEnabled = intent.getBooleanExtra(EXTRA_PCAP_OVER_IP_ENABLED, false)
                val pcapOverIpPort = intent.getIntExtra(EXTRA_PCAP_OVER_IP_PORT, 1234).coerceIn(1024, 65535)
                val maskSensitiveLogs = intent.getBooleanExtra(EXTRA_MASK_SENSITIVE_LOGS, false)

                val config = TunnelConnectConfig(
                    server = server,
                    tunnelMethod = tunnelMethod,
                    ecosystem = ecosystem,
                    connectionMode = connectionMode,
                    payload = payload,
                    customDns = customDns,
                    sniHost = sniHost,
                    dnsPrimary = dnsPrimary,
                    dnsSecondary = dnsSecondary,
                    autoReconnect = autoReconnect,
                    udpForwarding = udpForwarding,
                    wakeLock = wakeLock,
                    effectiveProxyHost = profileRemoteProxyHost.ifBlank { server.remoteProxyHost },
                    effectiveProxyPort = if (profileRemoteProxyHost.isNotBlank()) profileRemoteProxyPort else server.remoteProxyPort,
                    effectiveProxyUser = profileRemoteProxyUser.ifBlank { server.remoteProxyUser },
                    effectiveProxyPass = profileRemoteProxyPass.ifBlank { server.remoteProxyPass },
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
                    maskSensitiveLogs = maskSensitiveLogs
                )
                startVpnTunnel(config)
                return START_NOT_STICKY
            }
        }
        stopSelf()
        return START_NOT_STICKY
    }

    private fun startVpnTunnel(config: TunnelConnectConfig) {
        val currentGen = sessionGen.incrementAndGet()
        userRequestedDisconnect = false
        activeConnectConfig = config
        reconnectJob?.cancel()
        reconnectJob = null
        connectJob?.cancel()
        connectJob = null
        monitorJob?.cancel()
        monitorJob = null

        val isLocalInspectorMode = config.isLocalInspectorMode
        val effectiveModeLabel = config.effectiveModeLabel
        val displayEndpoint = config.displayEndpoint
        val displayName = config.displayName

        _vpnState.value = _vpnState.value.copy(
            isConnected = false,
            isConnecting = true,
            serverName = if (isLocalInspectorMode) "Monitor Local PCAPdroid" else displayName.ifBlank { "Sin nodo" },
            ecosystem = config.ecosystem,
            tunnelMethod = config.tunnelMethod,
            activeModeLabel = effectiveModeLabel,
            lastError = ""
        )

        createNotificationChannel()
        val notification = buildForegroundNotification(
            title = "AeroTunnel Pro • $effectiveModeLabel",
            text = if (isLocalInspectorMode) "Inspección de tráfico local y Firewall..."
            else "Conectando a $displayName ($displayEndpoint)..."
        )
        val fgsOk = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                startForeground(
                    NOTIFICATION_ID,
                    notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
                )
            } else {
                startForeground(NOTIFICATION_ID, notification)
            }
            true
        }.getOrElse { err ->
            val msg = "✗ No se pudo iniciar ForegroundService VPN: ${err.message ?: "bloqueado por el sistema"}"
            _vpnState.value = _vpnState.value.copy(isConnected = false, isConnecting = false, lastError = msg)
            _vpnLogs.tryEmit(msg)
            stopSelf()
            false
        }
        if (!fgsOk) return

        connectJob = serviceScope.launch {
            establishTunnelSession(config, currentGen, keepNetworkWatcher = false)
        }
    }

    private fun scheduleAutoReconnect(triggerReason: String, fromGen: Long) {
        val config = activeConnectConfig ?: return
        if (!config.autoReconnect || userRequestedDisconnect) return
        if (sessionGen.get() != fromGen) return
        if (reconnectJob?.isActive == true) return

        reconnectJob = serviceScope.launch {
            for (attempt in 1..MAX_AUTO_RECONNECT_ATTEMPTS) {
                if (!isActive || userRequestedDisconnect) return@launch
                val waitMs = computeReconnectBackoffMs(attempt)
                emitLog("[Auto-Reconexión] $triggerReason — intento $attempt/$MAX_AUTO_RECONNECT_ATTEMPTS en ${waitMs / 1000}s...")
                _vpnState.value = _vpnState.value.copy(
                    isConnected = false,
                    isConnecting = true,
                    lastError = ""
                )
                updateNotification(
                    title = "AeroTunnel Pro • ${config.effectiveModeLabel}",
                    text = "Reconectando ($attempt/$MAX_AUTO_RECONNECT_ATTEMPTS)..."
                )
                delay(waitMs)
                if (!isActive || userRequestedDisconnect) return@launch

                val attemptGen = sessionGen.incrementAndGet()
                val ok = establishTunnelSession(
                    config = config,
                    currentGen = attemptGen,
                    keepNetworkWatcher = true,
                    isReconnect = true
                )
                if (ok) {
                    emitLog("[Auto-Reconexión] Túnel reconstruido exitosamente en intento $attempt [OK]")
                    return@launch
                }
            }
            if (!userRequestedDisconnect) {
                requestStopVpnTunnel(
                    "✗ Auto-Reconexión agotada tras $MAX_AUTO_RECONNECT_ATTEMPTS intentos.",
                    isError = true,
                    stopService = true
                )
            }
        }
    }

    private suspend fun establishTunnelSession(
        config: TunnelConnectConfig,
        currentGen: Long,
        keepNetworkWatcher: Boolean,
        isReconnect: Boolean = false
    ): Boolean {
        lifecycleMutex.withLock {
            if (sessionGen.get() != currentGen) return false
            withContext(Dispatchers.IO) {
                cleanupTunnelResources(unregisterWatcher = !keepNetworkWatcher)
            }
        }
        if (sessionGen.get() != currentGen) return false

        val server = config.server
        val serverName = server.name
        val serverHost = server.host
        val serverPort = server.port
        val tunnelMethod = config.tunnelMethod
        val ecosystem = config.ecosystem
        val payload = config.payload
        val sniHost = config.sniHost
        val customDns = config.customDns
        val dnsPrimary = config.dnsPrimary
        val dnsSecondary = config.dnsSecondary
        val autoReconnect = config.autoReconnect
        val udpForwarding = config.udpForwarding
        val wakeLock = config.wakeLock
        val effectiveProxyHost = config.effectiveProxyHost
        val effectiveProxyPort = config.effectiveProxyPort
        val effectiveProxyUser = config.effectiveProxyUser
        val effectiveProxyPass = config.effectiveProxyPass
        val enablePayload = config.enablePayload
        val enableSslSni = config.enableSslSni
        val enableRemoteProxy = config.enableRemoteProxy
        val enableTlsFragment = config.enableTlsFragment
        val enableIpv6 = config.enableIpv6
        val bypassLan = config.bypassLan
        val mtu = config.mtu
        val dnsMode = config.dnsMode
        val splitTunnelMode = config.splitTunnelMode
        val splitTunnelPackages = config.splitTunnelPackages
        val enablePacketInspector = config.enablePacketInspector
        val enableFirewall = config.enableFirewall
        val enableAdBlocklist = config.enableAdBlocklist
        val recordPcap = config.recordPcap
        val pcapOverIpEnabled = config.pcapOverIpEnabled
        val pcapOverIpPort = config.pcapOverIpPort
        val maskSensitiveLogs = config.maskSensitiveLogs

        val proto = server.protocol.uppercase(Locale.US)
        val isLocalInspectorMode = config.isLocalInspectorMode
        val effectiveModeLabel = config.effectiveModeLabel
        val displayEndpoint = config.displayEndpoint
        val displayName = config.displayName

        fun stopCurrentSession(reason: String, isError: Boolean = false) {
            if (sessionGen.get() == currentGen && !isReconnect) {
                requestStopVpnTunnel(reason, isError = isError, stopService = true)
            } else {
                _vpnLogs.tryEmit(reason)
            }
        }

        emitLog("Iniciando motor VpnService ($proto • $ecosystem • $effectiveModeLabel)...")

        if (wakeLock) {
            acquireWakeLock()
        }

        if (autoReconnect && (!keepNetworkWatcher || networkCallback == null)) {
            registerNetworkWatcher()
        }

        AeroTrafficRepository.initAppResolver(this@AeroVpnService)
        val savedRules = runCatching { AeroPrefs(this@AeroVpnService).loadFirewallRules() }
            .getOrDefault(emptyList())
        AeroFirewallEngine.configure(enableFirewall, enableAdBlocklist, savedRules)
        if (enableFirewall || enableAdBlocklist) {
            emitLog("[Firewall] Activo (${savedRules.count { it.enabled }} reglas • AdBlock=${if (enableAdBlocklist) "ON" else "OFF"}) [OK]")
        }

        if (recordPcap) {
            val pcapFile = File(getExternalFilesDir(null) ?: filesDir, "aerotunnel_capture.pcap")
            val okPcap = AeroPcapWriter.start(pcapFile)
            emitLog(
                if (okPcap) "[PCAP] Grabación iniciada en ${pcapFile.name} [OK]"
                else "[PCAP] No se pudo iniciar grabación .pcap"
            )
        }

        if (pcapOverIpEnabled) {
            val boundPcapPort = AeroPcapOverIpServer.start(pcapOverIpPort) { msg ->
                _vpnLogs.tryEmit(msg)
            }
            if (boundPcapPort > 0) {
                emitLog("[PCAP-over-IP] Wireshark TCP en puerto :$boundPcapPort [OK]")
            }
        }

        val effectiveDnsPrimary = if (customDns) {
            dnsPrimary.trim().ifBlank { "1.1.1.1" }
        } else {
            "8.8.8.8"
        }
        val effectiveDnsSecondary = if (customDns) {
            dnsSecondary.trim().ifBlank { "1.0.0.1" }
        } else {
            "8.8.4.4"
        }

        var initialPing = 0L
        var localHttpPort = -1
        var sshSocksPort = -1
        val isXrayProto = proto in listOf("VMESS", "VLESS", "TROJAN", "SHADOWSOCKS", "WIREGUARD", "HYSTERIA2", "XRAY_JSON")
        val isSshFamily = proto in listOf("SSH", "SSH_STUNNEL", "SSH_WS", "SSH_SLOWDNS", "SSH_UDP", "NOOBZVPN")
        val effectiveSni = server.sni.ifBlank { sniHost.ifBlank { server.host } }

        if (!isLocalInspectorMode) {
            if (proto in listOf("OPENVPN", "HYSTERIA1", "SLOWUDP", "SSH_SLOWDNS") ||
                effectiveModeLabel == "SLOWDNS"
            ) {
                val reason = if (proto == "SSH_SLOWDNS" || effectiveModeLabel == "SLOWDNS") {
                    "✗ SlowDNS aún no está integrado en el motor nativo."
                } else {
                    "✗ Protocolo $proto no disponible: el motor integrado (Xray-core + JSch) no soporta $proto nativamente."
                }
                stopCurrentSession(reason, isError = true)
                return false
            }
            if (serverHost.isBlank() && proto != "XRAY_JSON") {
                stopCurrentSession("✗ Sin servidor configurado. Agrega un nodo real antes de conectar.", isError = true)
                return false
            }
            if (proto in listOf("VMESS", "VLESS") && server.uuid.isBlank()) {
                stopCurrentSession("✗ Falta UUID en el nodo $proto (${server.name}).", isError = true)
                return false
            }
            if (proto in listOf("TROJAN", "SHADOWSOCKS", "HYSTERIA2") && server.password.isBlank()) {
                stopCurrentSession("✗ Falta contraseña/clave en el nodo $proto (${server.name}).", isError = true)
                return false
            }
            if (proto == "WIREGUARD" && (server.wgPrivateKey.isBlank() || server.wgPublicKey.isBlank())) {
                stopCurrentSession("✗ Faltan claves WireGuard (PrivateKey/PublicKey) en ${server.name}.", isError = true)
                return false
            }
            if (proto == "XRAY_JSON" && server.customXrayJson.isBlank()) {
                stopCurrentSession("✗ Configuración Xray JSON vacía en ${server.name}.", isError = true)
                return false
            }

            if (isXrayProto) {
                val isTcpXray = proto in listOf("VMESS", "VLESS", "TROJAN", "SHADOWSOCKS") &&
                    !server.network.equals("kcp", ignoreCase = true)
                if (isTcpXray) {
                    emitLog("[Verificación] Probando conectividad TCP real a $displayEndpoint...")
                    val tcpPing = measureTcpPing(serverHost, serverPort)
                    if (sessionGen.get() != currentGen) return false
                    if (tcpPing == null) {
                        stopCurrentSession(
                            "✗ Servidor inalcanzable: $displayEndpoint no respondió TCP. Verifica host, puerto o tu internet.",
                            isError = true
                        )
                        return false
                    }
                    initialPing = tcpPing
                    emitLog("[Xray-core] Puerto TCP $displayEndpoint accesible (${initialPing} ms) [OK]")
                } else {
                    emitLog("[Xray-core] Preparando enlace $proto ($displayEndpoint)...")
                }
            } else if (isSshFamily) {
                if (server.username.isBlank()) {
                    stopCurrentSession("✗ Falta usuario SSH en el nodo ${displayName.ifBlank { server.name }}.", isError = true)
                    return false
                }
                val displayUser = if (maskSensitiveLogs) "***" else server.username
                emitLog("[$proto] Conectando SSH $displayUser@$displayEndpoint ($effectiveModeLabel)...")
                val t0 = System.currentTimeMillis()
                val sshOk = sshTunnel.connect(
                    host = serverHost,
                    port = serverPort,
                    username = server.username,
                    password = server.password,
                    tunnelMethod = tunnelMethod,
                    sniHost = effectiveSni,
                    rawPayload = if (enablePayload) payload else "",
                    protectSocket = { sock -> protect(sock) },
                    onLog = { msg -> _vpnLogs.tryEmit(msg) },
                    connectionMode = effectiveModeLabel,
                    remoteProxyHost = if (enableRemoteProxy) effectiveProxyHost else "",
                    remoteProxyPort = effectiveProxyPort,
                    remoteProxyUser = effectiveProxyUser,
                    remoteProxyPass = effectiveProxyPass,
                    privateKeyPem = server.sshPrivateKey,
                    enableCompression = server.sshCompression,
                    hostKeyStore = AeroPrefs(this@AeroVpnService),
                    maskHostInLogs = maskSensitiveLogs
                )
                if (sessionGen.get() != currentGen) {
                    sshTunnel.disconnect()
                    return false
                }
                initialPing = (System.currentTimeMillis() - t0).coerceAtLeast(1L)
                if (!sshOk) {
                    stopCurrentSession(
                        "✗ Error SSH con $displayEndpoint: verifica usuario, contraseña, host o proxy.",
                        isError = true
                    )
                    return false
                }
                sshSocksPort = sshTunnel.startLocalSocks5Server { msg ->
                    _vpnLogs.tryEmit(msg)
                }
                if (sshSocksPort <= 0) {
                    stopCurrentSession("✗ Error iniciando proxy local SOCKS5 sobre SSH.", isError = true)
                    return false
                }
            } else {
                val useProxyHost = if (enableRemoteProxy && effectiveProxyHost.isNotBlank()) {
                    effectiveProxyHost
                } else {
                    serverHost
                }
                val useProxyPort = if (enableRemoteProxy && effectiveProxyHost.isNotBlank()) {
                    effectiveProxyPort
                } else {
                    serverPort
                }
                val displayProxyEndpoint = if (maskSensitiveLogs) "🔒 [Protegido]" else "$useProxyHost:$useProxyPort"
                val effectiveMethod = if (enableSslSni) "SSL" else tunnelMethod
                val expandedChunks = if (enablePayload) {
                    NetworkTools.expandPayload(
                        rawPayload = payload,
                        serverHost = serverHost,
                        serverPort = serverPort,
                        sniHost = effectiveSni,
                        proxyUser = effectiveProxyUser,
                        proxyPass = effectiveProxyPass
                    )
                } else {
                    listOf("CONNECT $serverHost:$serverPort HTTP/1.1\r\nHost: $effectiveSni\r\n\r\n")
                }
                val (handshakeOk, pingMs, serverBanner) = performHandshake(
                    serverHost = useProxyHost,
                    serverPort = useProxyPort,
                    tunnelMethod = effectiveMethod,
                    ecosystem = ecosystem,
                    sniHost = effectiveSni,
                    expandedChunks = expandedChunks,
                    useDelaySplit = NetworkTools.hasDelaySplit(payload)
                )
                if (sessionGen.get() != currentGen) return false
                initialPing = pingMs
                if (!serverBanner.isNullOrBlank()) {
                    emitLog("Respuesta nodo: ${serverBanner.take(72)}")
                }
                if (!handshakeOk) {
                    stopCurrentSession(
                        "✗ Handshake $effectiveMethod fallido con $displayProxyEndpoint. El servidor rechazó o no respondió.",
                        isError = true
                    )
                    return false
                }
                emitLog("Handshake $effectiveMethod exitoso con $displayProxyEndpoint (${initialPing} ms) [OK]")
                localHttpPort = startLocalTunnelProxy(
                    serverHost = useProxyHost,
                    serverPort = useProxyPort,
                    tunnelMethod = effectiveMethod,
                    sniHost = effectiveSni,
                    rawPayload = payload,
                    useRemoteProxy = enableRemoteProxy && effectiveProxyHost.isNotBlank(),
                    proxyUser = effectiveProxyUser,
                    proxyPass = effectiveProxyPass,
                    fragmentTls = enableTlsFragment || effectiveMethod == "SSL"
                )
                if (localHttpPort <= 0) {
                    stopCurrentSession("✗ No se pudo iniciar el puente proxy HTTP local.", isError = true)
                    return false
                }
            }
        } else {
            initialPing = 1L
            emitLog("[PCAPdroid Mode] Modo Inspector Local + Firewall sin servidor remoto [OK]")
        }

        if (sessionGen.get() != currentGen) return false

        // Construir interfaz TUN de ruta completa 0.0.0.0/0
        val tunDnsPrimary = effectiveDnsPrimary.takeIf {
            !it.startsWith("http", ignoreCase = true) && !it.contains("/") && !it.contains(":")
        } ?: "1.1.1.1"
        val tunDnsSecondary = effectiveDnsSecondary.takeIf {
            !it.startsWith("http", ignoreCase = true) && !it.contains("/") && !it.contains(":")
        } ?: "1.0.0.1"

        var disallowFailed = false
        val establishedFd = runCatching {
            val builder = Builder()
                .setSession("AeroTunnel Pro - $effectiveModeLabel")
                .setMtu(mtu)
                .addAddress("10.8.0.2", 24)
                .addRoute("0.0.0.0", 0)
                .addDnsServer(tunDnsPrimary)
                .addDnsServer(tunDnsSecondary)

            if (enableIpv6) {
                runCatching {
                    builder.addAddress("fd00:10:8::2", 64)
                    builder.addRoute("::", 0)
                }
            }

            // En Android VpnService.Builder, addAllowedApplication y addDisallowedApplication son mutuamente excluyentes
            if (splitTunnelMode.equals("ONLY_SELECTED", ignoreCase = true)) {
                val allowed = splitTunnelPackages.filter { it.isNotBlank() && it != packageName }
                var addedAllowed = 0
                allowed.forEach { pkg ->
                    if (runCatching { builder.addAllowedApplication(pkg) }.isSuccess) {
                        addedAllowed++
                    }
                }
                if (addedAllowed == 0) {
                    if (runCatching { builder.addDisallowedApplication(packageName) }.isFailure) {
                        disallowFailed = true
                        return@runCatching null
                    }
                }
            } else {
                if (runCatching { builder.addDisallowedApplication(packageName) }.isFailure) {
                    disallowFailed = true
                    return@runCatching null
                }
                if (splitTunnelMode.equals("BYPASS_SELECTED", ignoreCase = true)) {
                    splitTunnelPackages.forEach { pkg ->
                        if (pkg.isNotBlank() && pkg != packageName) {
                            runCatching { builder.addDisallowedApplication(pkg) }
                        }
                    }
                }
            }

            builder.establish()
        }.getOrNull()

        if (disallowFailed) {
            runCatching { establishedFd?.close() }
            stopCurrentSession(
                "✗ No se pudo excluir $packageName del túnel VPN (evitando bucle de ruteo infinito).",
                isError = true
            )
            return false
        }

        if (establishedFd == null) {
            stopCurrentSession(
                "✗ Android no otorgó la interfaz TUN VPN. Acepta el permiso VPN del sistema y reintenta.",
                isError = true
            )
            return false
        }

        if (sessionGen.get() != currentGen) {
            runCatching { establishedFd.close() }
            return false
        }

        var xrayStarted = false
        var tapActive = false

        val wantTapBridge = enablePacketInspector || enableFirewall || enableAdBlocklist || recordPcap || pcapOverIpEnabled
        val xrayConfigJson = XrayConfigBuilder.buildXrayConfigJson(
            server = server,
            socksPort = XRAY_SOCKS_PORT,
            httpPort = XRAY_HTTP_PORT,
            dnsPrimary = effectiveDnsPrimary,
            sniOverride = effectiveSni,
            dnsSecondary = effectiveDnsSecondary,
            dnsMode = dnsMode,
            enableTunInbound = true,
            tunMtu = mtu,
            bypassLan = bypassLan,
            enableTlsFragment = enableTlsFragment || effectiveModeLabel == "DIRECT_FRAGMENT",
            firewallBlockedDomains = AeroFirewallEngine.getBlockedDomains(),
            firewallBlockedIps = AeroFirewallEngine.getBlockedIps(),
            localUpstreamSocksPort = if (sshSocksPort > 0) sshSocksPort else null,
            localUpstreamHttpPort = if (!isXrayProto && sshSocksPort <= 0 && localHttpPort > 0) localHttpPort else null,
            localInspectorMode = isLocalInspectorMode
        )

        lifecycleMutex.withLock {
            if (sessionGen.get() != currentGen) {
                runCatching { establishedFd.close() }
                return false
            }
            tunInterface = establishedFd

            if (wantTapBridge) {
                val tapCreated = runCatching {
                    AeroPacketTapBridge(
                        tunPfd = establishedFd,
                        inspectPackets = enablePacketInspector,
                        onBlockLog = { msg -> _vpnLogs.tryEmit(msg) },
                        onFatalError = { errMsg ->
                            _vpnLogs.tryEmit("✗ $errMsg")
                            if (sessionGen.get() == currentGen && !userRequestedDisconnect) {
                                if (autoReconnect) {
                                    scheduleAutoReconnect(errMsg, currentGen)
                                } else {
                                    requestStopVpnTunnel("✗ $errMsg", isError = true, stopService = true)
                                }
                            }
                        }
                    )
                }.onFailure { err ->
                    _vpnLogs.tryEmit("[TapBridge] Aviso de puente: ${err.message ?: "usando TUN directo"}")
                }.getOrNull()

                if (tapCreated != null) {
                    xrayStarted = startXrayCoreWithTun(xrayConfigJson, tapCreated.xrayTunFd)
                    if (xrayStarted) {
                        packetTapBridge = tapCreated
                        tapCreated.start()
                        tapActive = true
                        _vpnLogs.tryEmit("[PCAPdroid Engine] Socketpair TapBridge + Xray TUN activos [OK]")
                    } else {
                        runCatching { ParcelFileDescriptor.adoptFd(tapCreated.xrayTunFd).close() }
                        tapCreated.stop()
                        packetTapBridge = null
                    }
                }
            }

            if ((enableFirewall || enableAdBlocklist) && !tapActive) {
                stopCurrentSession(
                    "✗ No se pudo activar TapBridge para el Firewall. Conexión detenida por seguridad.",
                    isError = true
                )
                return false
            }

            if (!xrayStarted) {
                val directTunFd = runCatching {
                    ParcelFileDescriptor.dup(establishedFd.fileDescriptor).detachFd()
                }.getOrDefault(-1)
                if (directTunFd > 0) {
                    xrayStarted = startXrayCoreWithTun(xrayConfigJson, directTunFd)
                    if (xrayStarted) {
                        _vpnLogs.tryEmit("[Xray-core] TUN directo 0.0.0.0/0 establecido [OK]")
                    } else {
                        runCatching { ParcelFileDescriptor.adoptFd(directTunFd).close() }
                    }
                }
            }
        }

        if (!xrayStarted) {
            stopCurrentSession(
                "✗ El motor Xray-core no pudo iniciar con la configuración de $displayName. Revisa parámetros en Logs.",
                isError = true
            )
            return false
        }

        // Verificación REAL extremo a extremo a través del túnel activo (cero simulación)
        if (!isLocalInspectorMode) {
            emitLog("[Verificación Real] Probando salida real de internet a través del túnel $proto...")
            val realDelay = verifyRealTunnelDelay()
            if (sessionGen.get() != currentGen) return false
            if (realDelay == null) {
                stopCurrentSession(
                    "✗ El servidor $displayEndpoint no respondió tráfico real por $proto. Verifica UUID/Password/SNI/Path o si tu cuenta expiró.",
                    isError = true
                )
                return false
            }
            initialPing = realDelay
            emitLog("[Verificación Real] Tráfico confirmado por túnel $proto (${initialPing} ms) [OK]")
        }

        activeLocalHttpProxyPort = XRAY_HTTP_PORT
        activeLocalSocksPort = XRAY_SOCKS_PORT

        if (udpForwarding) {
            emitLog("[UDP] Reenvío UDP/DNS protegido activo ($effectiveDnsPrimary:53 • $dnsMode) [OK]")
        }

        val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager
        val baseRx = TrafficStats.getTotalRxBytes().coerceAtLeast(0L)
        val baseTx = TrafficStats.getTotalTxBytes().coerceAtLeast(0L)
        var lastRxBytes = baseRx
        var lastTxBytes = baseTx
        var accXrayUp = 0L
        var accXrayDown = 0L
        var lastTimeMs = System.currentTimeMillis()
        var lastHealthCheckBytes = 0L
        var lastProbeTimeMs = lastTimeMs
        var currentPing = initialPing
        var tick = 0
        var consecutiveFailures = 0

        _vpnState.value = AeroVpnStatus(
            isConnected = true,
            isConnecting = false,
            serverName = if (isLocalInspectorMode) "Monitor Local PCAPdroid" else displayName,
            ecosystem = ecosystem,
            tunnelMethod = tunnelMethod,
            speedText = "↓ 0.0 KB/s • ↑ 0.0 KB/s",
            upSpeedText = "0.0 KB/s",
            downSpeedText = "0.0 KB/s",
            pingText = if (isLocalInspectorMode) "Local" else "$currentPing ms",
            dataText = "0.00 MB",
            activeModeLabel = effectiveModeLabel,
            blockedCount = 0,
            capturedConnsCount = 0,
            tapBridgeActive = tapActive,
            lastError = ""
        )

        updateNotification(
            title = "AeroTunnel Pro • $effectiveModeLabel",
            text = "${_vpnState.value.serverName} • ${_vpnState.value.pingText} • 0.00 MB"
        )

        monitorJob?.cancel()
        monitorJob = serviceScope.launch {
            while (isActive && sessionGen.get() == currentGen) {
                delay(1000L)
                if (!isActive || sessionGen.get() != currentGen) break
                tick++

                val localHealthy = (xrayController?.isRunning == true) &&
                    (!isSshFamily || sshTunnel.isConnected()) &&
                    (!tapActive || packetTapBridge?.isRunning() == true)
                if (!localHealthy) {
                    if (autoReconnect && !userRequestedDisconnect) {
                        scheduleAutoReconnect("Motor local detenido inesperadamente", currentGen)
                    } else {
                        requestStopVpnTunnel("✗ El motor de túnel se detuvo inesperadamente.", isError = true, stopService = true)
                    }
                    break
                }

                val nowMs = System.currentTimeMillis()
                val elapsedSec = max(0.5, (nowMs - lastTimeMs) / 1000.0)
                lastTimeMs = nowMs

                val xrayStats = queryXrayUpDownBytes()
                val upBps: Double
                val downBps: Double
                val sessionBytes: Long

                if (xrayStats != null && (xrayStats.first > 0L || xrayStats.second > 0L || accXrayUp > 0L || accXrayDown > 0L)) {
                    accXrayUp += xrayStats.first
                    accXrayDown += xrayStats.second
                    upBps = xrayStats.first / elapsedSec
                    downBps = xrayStats.second / elapsedSec
                    sessionBytes = accXrayUp + accXrayDown
                } else {
                    val nowRx = TrafficStats.getTotalRxBytes().coerceAtLeast(0L)
                    val nowTx = TrafficStats.getTotalTxBytes().coerceAtLeast(0L)
                    val deltaRx = max(0L, nowRx - lastRxBytes)
                    val deltaTx = max(0L, nowTx - lastTxBytes)
                    lastRxBytes = nowRx
                    lastTxBytes = nowTx
                    downBps = deltaRx / elapsedSec
                    upBps = deltaTx / elapsedSec
                    sessionBytes = max(0L, (nowRx - baseRx) + (nowTx - baseTx))
                }

                AeroTrafficRepository.refreshSnapshots()
                val summary = AeroTrafficRepository.summary.value
                val effectiveTotalBytes = max(sessionBytes, summary.totalBytesObserved)

                val downFormatted = formatRate(downBps)
                val upFormatted = formatRate(upBps)
                val dataFormatted = String.format(Locale.US, "%.2f MB", effectiveTotalBytes / (1024.0 * 1024.0))

                val interactive = pm?.isInteractive != false
                if (tick % HEALTH_CHECK_INTERVAL_SEC == 0 && !isLocalInspectorMode) {
                    if (effectiveTotalBytes > lastHealthCheckBytes + 2048L) {
                        lastHealthCheckBytes = effectiveTotalBytes
                        lastProbeTimeMs = nowMs
                        consecutiveFailures = 0
                    } else if (interactive || (nowMs - lastProbeTimeMs) >= 90_000L) {
                        lastProbeTimeMs = nowMs
                        val measured = verifyRealTunnelDelay()
                        if (measured != null) {
                            currentPing = measured
                            consecutiveFailures = 0
                        } else {
                            consecutiveFailures++
                            emitLog("[Monitor] Sonda real de túnel sin respuesta ($consecutiveFailures/3)...")
                            if (consecutiveFailures >= 3) {
                                if (autoReconnect && !userRequestedDisconnect) {
                                    scheduleAutoReconnect("El túnel con $displayEndpoint dejó de responder", currentGen)
                                } else {
                                    requestStopVpnTunnel(
                                        "✗ Conexión perdida: el túnel con $displayEndpoint dejó de responder.",
                                        isError = true,
                                        stopService = true
                                    )
                                }
                                break
                            }
                        }
                    }
                }

                _vpnState.value = _vpnState.value.copy(
                    isConnected = true,
                    isConnecting = false,
                    speedText = "↓ $downFormatted • ↑ $upFormatted",
                    upSpeedText = upFormatted,
                    downSpeedText = downFormatted,
                    pingText = if (isLocalInspectorMode) "Local" else "$currentPing ms",
                    dataText = dataFormatted,
                    blockedCount = summary.blockedCount,
                    capturedConnsCount = summary.totalConnections,
                    tapBridgeActive = tapActive
                )

                if (tick % 4 == 0 && interactive) {
                    updateNotification(
                        title = "AeroTunnel Pro • $effectiveModeLabel",
                        text = "↓ $downFormatted ↑ $upFormatted • $dataFormatted • ${summary.totalConnections} conns"
                    )
                }
            }
        }
        return true
    }

    private fun verifyRealTunnelDelay(): Long? {
        val controller = xrayController ?: return null
        if (!controller.isRunning) return null
        val probeUrls = listOf(
            "https://www.google.com/generate_204",
            "https://cp.cloudflare.com/generate_204"
        )
        for (url in probeUrls) {
            val delayMs = runCatching { controller.measureDelay(url) }.getOrNull()
            if (delayMs != null && delayMs > 0L) {
                return delayMs
            }
        }
        return null
    }

    private fun queryXrayUpDownBytes(): Pair<Long, Long>? {
        val controller = xrayController ?: return null
        if (!controller.isRunning) return null
        val raw = runCatching { controller.queryAllOutboundTrafficStats() }.getOrNull().orEmpty()
        if (raw.isBlank()) return null
        var up = 0L
        var down = 0L
        raw.split(";").forEach { item ->
            val parts = item.trim().split(",")
            if (parts.size >= 3) {
                val tag = parts[0].trim()
                val dir = parts[1].trim().lowercase(Locale.US)
                val valBytes = parts[2].trim().toLongOrNull() ?: 0L
                if (tag != "blackhole") {
                    if (dir == "uplink" || dir == "up") up += valBytes
                    else if (dir == "downlink" || dir == "down") down += valBytes
                }
            }
        }
        return up to down
    }

    private fun formatRate(bytesPerSec: Double): String = when {
        bytesPerSec >= 1024 * 1024 -> String.format(Locale.US, "%.2f MB/s", bytesPerSec / (1024.0 * 1024.0))
        else -> String.format(Locale.US, "%.1f KB/s", max(0.0, bytesPerSec / 1024.0))
    }

    private fun startXrayCoreWithTun(configJson: String, tunFd: Int): Boolean {
        stopXrayCore()
        return runCatching {
            runCatching { go.Seq.setContext(applicationContext) }
            Libv2ray.initCoreEnv(filesDir.absolutePath, "")
            val coreVer = runCatching { Libv2ray.checkVersionX() }.getOrNull()
            if (!coreVer.isNullOrBlank()) {
                serviceScope.launch { emitLog("[Xray-core] Motor nativo $coreVer inicializado [OK]") }
            }
            val controller = Libv2ray.newCoreController(object : CoreCallbackHandler {
                override fun onEmitStatus(p0: Long, p1: String?): Long {
                    if (!p1.isNullOrBlank()) {
                        serviceScope.launch { emitLog("[Xray] $p1") }
                    }
                    return 0L
                }

                override fun shutdown(): Long = 0L
                override fun startup(): Long = 0L
            })

            runCatching {
                controller.registerProcessFinder(object : ProcessFinder {
                    override fun findProcessByConnection(
                        network: String?,
                        srcIp: String?,
                        srcPort: Long,
                        dstIp: String?,
                        dstPort: Long
                    ): Long {
                        val proto = if (network.equals("udp", ignoreCase = true)) {
                            AeroPacketParser.PROTO_UDP
                        } else {
                            AeroPacketParser.PROTO_TCP
                        }
                        val (uid, _, _) = AeroTrafficRepository.resolveAppOwner(
                            protocol = proto,
                            srcIp = srcIp.orEmpty(),
                            srcPort = srcPort.toInt(),
                            dstIp = dstIp.orEmpty(),
                            dstPort = dstPort.toInt()
                        )
                        return uid.toLong()
                    }
                })
            }

            controller.startLoop(configJson, tunFd)
            xrayController = controller
            controller.isRunning
        }.onFailure { err ->
            serviceScope.launch { emitLog("[Xray-core] Error de arranque: ${err.message ?: "config inválida"}") }
        }.getOrDefault(false)
    }

    private fun stopXrayCore() {
        runCatching {
            if (xrayController?.isRunning == true) {
                xrayController?.stopLoop()
            }
        }
        xrayController = null
    }

    private fun registerNetworkWatcher() {
        unregisterNetworkWatcher()
        activeUnderlyingNetworkHandle = null
        runCatching {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
            activeUnderlyingNetworkHandle = cm.activeNetwork?.networkHandle
            val req = NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .build()
            val cb = object : ConnectivityManager.NetworkCallback() {
                override fun onLost(network: Network) {
                    if (userRequestedDisconnect) return
                    networkLostDuringSession = true
                    _vpnLogs.tryEmit("[Auto-Reconexión] Red subyacente perdida; esperando recuperación...")
                }

                override fun onAvailable(network: Network) {
                    if (userRequestedDisconnect) return
                    val handle = network.networkHandle
                    val prev = activeUnderlyingNetworkHandle
                    activeUnderlyingNetworkHandle = handle
                    if (prev == null && !networkLostDuringSession) {
                        return
                    }
                    val hadLoss = networkLostDuringSession
                    val changedNetwork = prev != null && prev != handle
                    networkLostDuringSession = false
                    if ((hadLoss || changedNetwork) &&
                        activeConnectConfig?.autoReconnect == true &&
                        (_vpnState.value.isConnected || _vpnState.value.isConnecting)
                    ) {
                        scheduleAutoReconnect(
                            if (changedNetwork) "Cambio de red detectado" else "Red subyacente recuperada",
                            sessionGen.get()
                        )
                    }
                }
            }
            cm.registerNetworkCallback(req, cb)
            networkCallback = cb
        }
    }

    private fun unregisterNetworkWatcher() {
        val cb = networkCallback ?: return
        networkCallback = null
        activeUnderlyingNetworkHandle = null
        networkLostDuringSession = false
        runCatching {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            cm?.unregisterNetworkCallback(cb)
        }
    }

    private fun measureTcpPing(host: String, port: Int): Long? =
        runCatching {
            measureTimeMillis {
                Socket().use { s ->
                    protect(s)
                    s.connect(InetSocketAddress(host, port), 2000)
                }
            }
        }.getOrNull()

    private fun startLocalTunnelProxy(
        serverHost: String,
        serverPort: Int,
        tunnelMethod: String,
        sniHost: String,
        rawPayload: String,
        useRemoteProxy: Boolean,
        proxyUser: String,
        proxyPass: String,
        fragmentTls: Boolean
    ): Int {
        stopLocalTunnelProxy()
        return runCatching {
            val server = ServerSocket().apply {
                reuseAddress = true
                bind(InetAddress.getByName("127.0.0.1").let { InetSocketAddress(it, 0) })
            }
            localProxyServer = server
            val boundPort = server.localPort
            localProxyJob = serviceScope.launch {
                while (isActive && !server.isClosed) {
                    val client = try {
                        server.accept()
                    } catch (_: Exception) {
                        break
                    }
                    localProxySockets.add(client)
                    val launched = AeroRelayPool.tryLaunch(serviceScope) {
                        try {
                            runCatching {
                                handleLocalTunnelClient(
                                    client = client,
                                    serverHost = serverHost,
                                    serverPort = serverPort,
                                    tunnelMethod = tunnelMethod,
                                    sniHost = sniHost,
                                    rawPayload = rawPayload,
                                    useRemoteProxy = useRemoteProxy,
                                    proxyUser = proxyUser,
                                    proxyPass = proxyPass,
                                    fragmentTls = fragmentTls
                                )
                            }
                        } finally {
                            localProxySockets.remove(client)
                            runCatching { client.close() }
                        }
                    }
                    if (launched == null) {
                        localProxySockets.remove(client)
                        runCatching { client.close() }
                    }
                }
            }
            boundPort
        }.getOrDefault(-1)
    }

    private fun stopLocalTunnelProxy() {
        runCatching { localProxyServer?.close() }
        localProxyServer = null
        localProxySockets.forEach { sock -> runCatching { sock.close() } }
        localProxySockets.clear()
        localProxyJob?.cancel()
        localProxyJob = null
    }

    private suspend fun openTunnelUpstreamSocket(
        serverHost: String,
        serverPort: Int,
        tunnelMethod: String,
        sniHost: String,
        rawPayload: String,
        useRemoteProxy: Boolean,
        proxyUser: String,
        proxyPass: String,
        targetHost: String,
        targetPort: Int
    ): Socket {
        val isCustomProxyNode = useRemoteProxy || serverHost !in DEFAULT_DIRECT_HOSTS
        val sock = Socket()
        localProxySockets.add(sock)
        var wrappedSsl: Socket? = null
        try {
            if (!protect(sock)) {
                error("VpnService.protect falló para socket upstream")
            }
            if (!isCustomProxyNode) {
                sock.connect(InetSocketAddress(targetHost, targetPort), 8000)
                sock.soTimeout = 0
                return sock
            }

            sock.connect(InetSocketAddress(serverHost, serverPort), 5000)
            sock.soTimeout = 5000

            val activeSock: Socket = if (tunnelMethod.equals("SSL", ignoreCase = true)) {
                val cleanSni = sniHost.trim().substringBefore(';').trim().ifBlank { serverHost }
                val sslFactory = SSLSocketFactory.getDefault() as SSLSocketFactory
                (sslFactory.createSocket(sock, cleanSni, serverPort, true) as SSLSocket).apply {
                    wrappedSsl = this
                    localProxySockets.add(this)
                    val params = sslParameters
                    if (cleanSni.isNotBlank() &&
                        !cleanSni.contains(':') &&
                        !Regex("^\\d{1,3}(\\.\\d{1,3}){3}$").matches(cleanSni)
                    ) {
                        params.serverNames = listOf(SNIHostName(cleanSni))
                    }
                    params.endpointIdentificationAlgorithm = "HTTPS"
                    sslParameters = params
                    startHandshake()
                }
            } else {
                sock
            }

            val chunks = NetworkTools.expandPayload(
                rawPayload = rawPayload,
                serverHost = targetHost,
                serverPort = targetPort,
                sniHost = sniHost,
                proxyUser = proxyUser,
                proxyPass = proxyPass
            )
            val useDelay = NetworkTools.hasDelaySplit(rawPayload)
            val upOut = activeSock.getOutputStream()
            chunks.forEachIndexed { idx, chunk ->
                upOut.write(chunk.toByteArray(Charsets.ISO_8859_1))
                upOut.flush()
                if (idx < chunks.lastIndex) {
                    delay(if (useDelay) 250L else 35L)
                }
            }
            val proxyHdr = readHttpHeaderBytes(activeSock.getInputStream())
                ?: error("Sin respuesta HTTP del proxy $serverHost:$serverPort")
            val status = String(proxyHdr.bytes, 0, proxyHdr.headerEndIndex, Charsets.ISO_8859_1)
                .lineSequence().firstOrNull().orEmpty()
            if (!HTTP_SUCCESS_STATUS_REGEX.containsMatchIn(status)) {
                error("Proxy upstream rechazó ($status)")
            }
            activeSock.soTimeout = 0
            if (activeSock !== sock) {
                localProxySockets.remove(sock)
            }
            return activeSock
        } catch (err: Throwable) {
            wrappedSsl?.let {
                localProxySockets.remove(it)
                runCatching { it.close() }
            }
            localProxySockets.remove(sock)
            runCatching { sock.close() }
            throw err
        }
    }

    private suspend fun handleLocalTunnelClient(
        client: Socket,
        serverHost: String,
        serverPort: Int,
        tunnelMethod: String,
        sniHost: String,
        rawPayload: String,
        useRemoteProxy: Boolean,
        proxyUser: String,
        proxyPass: String,
        fragmentTls: Boolean
    ) {
        client.soTimeout = 15_000
        val clientIn = client.getInputStream()
        val clientOut = client.getOutputStream()

        val headerData = readHttpHeaderBytes(clientIn) ?: return
        val headerText = String(headerData.bytes, 0, headerData.headerEndIndex, Charsets.ISO_8859_1)
        val lines = headerText.split("\r\n")
        val requestLine = lines.firstOrNull()?.trim() ?: return
        val parts = requestLine.split(" ")
        if (parts.size < 2) return

        val method = parts[0].uppercase(Locale.US)
        val target = parts[1]
        val version = parts.getOrElse(2) { "HTTP/1.1" }
        val leftoverOffset = headerData.bodyStartOffset
        val leftoverLen = (headerData.bytes.size - leftoverOffset).coerceAtLeast(0)

        var upstream: Socket? = null
        try {
            if (method == "CONNECT") {
                val (targetHost, targetPort) = parseHostPort(target, 443)
                val activeUpstream = openTunnelUpstreamSocket(
                    serverHost = serverHost,
                    serverPort = serverPort,
                    tunnelMethod = tunnelMethod,
                    sniHost = sniHost,
                    rawPayload = rawPayload,
                    useRemoteProxy = useRemoteProxy,
                    proxyUser = proxyUser,
                    proxyPass = proxyPass,
                    targetHost = targetHost,
                    targetPort = targetPort
                )
                upstream = activeUpstream
                client.soTimeout = 0

                clientOut.write(
                    "HTTP/1.1 200 Connection Established\r\nProxy-Agent: AeroTunnel-Pro/3.0\r\n\r\n"
                        .toByteArray(Charsets.ISO_8859_1)
                )
                clientOut.flush()

                if (leftoverLen > 0) {
                    writeWithOptionalTlsSplit(
                        output = activeUpstream.getOutputStream(),
                        data = headerData.bytes,
                        offset = leftoverOffset,
                        length = leftoverLen,
                        enableSplit = fragmentTls
                    )
                }

                relayTunnelBidirectional(
                    client = client,
                    upstream = activeUpstream,
                    fragmentFirstClientTls = fragmentTls && leftoverLen == 0
                )
            } else {
                val hostHeader = lines.drop(1)
                    .firstOrNull { it.startsWith("Host:", ignoreCase = true) }
                    ?.substringAfter(":")?.trim()
                val (targetHost, targetPort, requestPath) = parseHttpTarget(target, hostHeader)
                if (targetHost.isBlank()) return

                val rebuilt = buildString {
                    append("$method $requestPath $version\r\n")
                    lines.drop(1).forEach { hdr ->
                        if (hdr.isNotBlank() && !hdr.startsWith("Proxy-Connection:", ignoreCase = true)) {
                            append("$hdr\r\n")
                        }
                    }
                    append("Connection: close\r\n\r\n")
                }.toByteArray(Charsets.ISO_8859_1)

                val activeUpstream = openTunnelUpstreamSocket(
                    serverHost = serverHost,
                    serverPort = serverPort,
                    tunnelMethod = tunnelMethod,
                    sniHost = sniHost,
                    rawPayload = rawPayload,
                    useRemoteProxy = useRemoteProxy,
                    proxyUser = proxyUser,
                    proxyPass = proxyPass,
                    targetHost = targetHost,
                    targetPort = targetPort
                )
                upstream = activeUpstream
                client.soTimeout = 0

                val upOut = activeUpstream.getOutputStream()
                upOut.write(rebuilt)
                if (leftoverLen > 0) {
                    upOut.write(headerData.bytes, leftoverOffset, leftoverLen)
                }
                upOut.flush()

                relayTunnelBidirectional(
                    client = client,
                    upstream = activeUpstream,
                    fragmentFirstClientTls = false
                )
            }
        } catch (_: Exception) {
            runCatching {
                clientOut.write("HTTP/1.1 502 Bad Gateway\r\n\r\n".toByteArray(Charsets.ISO_8859_1))
                clientOut.flush()
            }
        } finally {
            upstream?.let {
                localProxySockets.remove(it)
                runCatching { it.close() }
            }
        }
    }

    private suspend fun relayTunnelBidirectional(
        client: Socket,
        upstream: Socket,
        fragmentFirstClientTls: Boolean
    ) = coroutineScope {
        val clientIn = client.getInputStream()
        val clientOut = client.getOutputStream()
        val upIn = upstream.getInputStream()
        val upOut = upstream.getOutputStream()

        try {
            val j1 = launch(AeroRelayPool.dispatcher) {
                copyTunnelStream(clientIn, upOut, fragmentFirstTls = fragmentFirstClientTls)
                runCatching { upstream.shutdownOutput() }
            }
            val j2 = launch(AeroRelayPool.dispatcher) {
                copyTunnelStream(upIn, clientOut, fragmentFirstTls = false)
                runCatching { client.shutdownOutput() }
            }
            j1.join()
            j2.join()
        } catch (_: RejectedExecutionException) {
            runCatching { upstream.close() }
            runCatching { client.close() }
        }
    }

    private fun copyTunnelStream(
        input: InputStream,
        output: OutputStream,
        fragmentFirstTls: Boolean
    ) {
        val buffer = ByteArray(16 * 1024)
        var firstPacket = true
        try {
            while (true) {
                val read = input.read(buffer)
                if (read <= 0) break
                if (firstPacket && fragmentFirstTls) {
                    writeWithOptionalTlsSplit(output, buffer, 0, read, enableSplit = true)
                } else {
                    output.write(buffer, 0, read)
                    output.flush()
                }
                firstPacket = false
            }
        } catch (_: Exception) {
            // Cierre limpio
        }
    }

    private fun writeWithOptionalTlsSplit(
        output: OutputStream,
        data: ByteArray,
        offset: Int,
        length: Int,
        enableSplit: Boolean
    ) {
        val isTlsClientHello = enableSplit && length > 6 && (data[offset].toInt() and 0xFF) == 0x16
        if (isTlsClientHello) {
            output.write(data, offset, 5)
            output.flush()
            output.write(data, offset + 5, length - 5)
            output.flush()
        } else {
            output.write(data, offset, length)
            output.flush()
        }
    }

    private data class HeaderReadResult(
        val bytes: ByteArray,
        val headerEndIndex: Int,
        val bodyStartOffset: Int
    )

    private fun readHttpHeaderBytes(input: InputStream): HeaderReadResult? {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(2048)
        while (out.size() < 32 * 1024) {
            val read = try {
                input.read(buf)
            } catch (_: Exception) {
                return null
            }
            if (read <= 0) return null
            out.write(buf, 0, read)
            val current = out.toByteArray()
            for (i in 0..current.size - 4) {
                if (current[i] == '\r'.code.toByte() &&
                    current[i + 1] == '\n'.code.toByte() &&
                    current[i + 2] == '\r'.code.toByte() &&
                    current[i + 3] == '\n'.code.toByte()
                ) {
                    return HeaderReadResult(current, i, i + 4)
                }
            }
        }
        return null
    }

    private fun parseHostPort(authority: String, defaultPort: Int): Pair<String, Int> {
        val clean = authority.trim()
        return if (clean.startsWith("[")) {
            val endBracket = clean.indexOf(']')
            val host = if (endBracket > 0) clean.substring(1, endBracket) else clean
            val port = clean.substringAfter("]:", "").toIntOrNull() ?: defaultPort
            host to port.coerceIn(1, 65535)
        } else {
            val host = clean.substringBefore(":")
            val port = clean.substringAfter(":", "").toIntOrNull() ?: defaultPort
            host to port.coerceIn(1, 65535)
        }
    }

    private fun parseHttpTarget(target: String, hostHeader: String?): Triple<String, Int, String> {
        return if (target.startsWith("http://", ignoreCase = true) ||
            target.startsWith("https://", ignoreCase = true)
        ) {
            val uri = runCatching { URI(target) }.getOrNull()
            val host = uri?.host ?: hostHeader?.substringBefore(":") ?: ""
            val defaultPort = if (target.startsWith("https://", ignoreCase = true)) 443 else 80
            val port = if (uri != null && uri.port > 0) uri.port else defaultPort
            val rawPath = buildString {
                append(uri?.rawPath?.ifEmpty { "/" } ?: "/")
                if (!uri?.rawQuery.isNullOrEmpty()) {
                    append("?").append(uri?.rawQuery)
                }
            }
            Triple(host, port, rawPath)
        } else {
            val (host, port) = parseHostPort(hostHeader ?: "", 80)
            Triple(host, port, target.ifBlank { "/" })
        }
    }

    private data class HandshakeResult(
        val success: Boolean,
        val pingMs: Long,
        val banner: String?
    )

    private suspend fun performHandshake(
        serverHost: String,
        serverPort: Int,
        tunnelMethod: String,
        ecosystem: String,
        sniHost: String,
        expandedChunks: List<String>,
        useDelaySplit: Boolean = false
    ): HandshakeResult {
        var measuredPing = 48L
        var banner: String? = null
        val sniTarget = sniHost.trim().ifBlank { serverHost }

        val ok = runCatching {
            measuredPing = measureTimeMillis {
                if (tunnelMethod == "SSL" || ecosystem.contains("V2RAY", ignoreCase = true)) {
                    val cleanSni = sniTarget.substringBefore(';').trim()
                    val sslFactory = SSLSocketFactory.getDefault() as SSLSocketFactory
                    Socket().use { raw ->
                        if (!protect(raw)) error("protect failed")
                        raw.connect(InetSocketAddress(serverHost, serverPort), 3500)
                        (sslFactory.createSocket(raw, cleanSni.ifBlank { serverHost }, serverPort, true) as SSLSocket).use { ssl ->
                            ssl.soTimeout = 3500
                            val params = ssl.sslParameters
                            if (cleanSni.isNotBlank() &&
                                !cleanSni.contains(':') &&
                                !Regex("^\\d{1,3}(\\.\\d{1,3}){3}$").matches(cleanSni)
                            ) {
                                params.serverNames = listOf(SNIHostName(cleanSni))
                            }
                            params.endpointIdentificationAlgorithm = "HTTPS"
                            ssl.sslParameters = params
                            ssl.startHandshake()
                            banner = "TLS ${ssl.session.protocol}"
                        }
                    }
                } else {
                    Socket().use { sock ->
                        protect(sock)
                        sock.connect(InetSocketAddress(serverHost, serverPort), 3500)
                        sock.soTimeout = 900
                        val out = sock.getOutputStream()
                        expandedChunks.forEachIndexed { idx, chunk ->
                            out.write(chunk.toByteArray(Charsets.ISO_8859_1))
                            out.flush()
                            if (idx < expandedChunks.lastIndex) {
                                delay(if (useDelaySplit) 250L else 35L)
                            }
                        }
                        banner = runCatching {
                            sock.getInputStream().bufferedReader().readLine()
                        }.getOrNull()
                    }
                }
            }
            true
        }.getOrDefault(false)

        return HandshakeResult(ok, measuredPing, banner)
    }

    private suspend fun acquireWakeLock() {
        runCatching {
            val pm = getSystemService(Context.POWER_SERVICE) as PowerManager
            val lock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "AeroTunnel::VpnWakeLock").apply {
                setReferenceCounted(false)
                acquire(4 * 60 * 60 * 1000L)
            }
            wakeLockHandle = lock
            emitLog("[WakeLock] CPU WakeLock adquirido para túnel en segundo plano [OK]")
        }
    }

    private fun releaseWakeLock() {
        runCatching {
            if (wakeLockHandle?.isHeld == true) {
                wakeLockHandle?.release()
            }
        }
        wakeLockHandle = null
    }

    private fun updateNotification(title: String, text: String) {
        runCatching {
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            nm.notify(NOTIFICATION_ID, buildForegroundNotification(title, text))
        }
    }

    private fun cleanupTunnelResources(unregisterWatcher: Boolean = true) {
        if (unregisterWatcher) {
            unregisterNetworkWatcher()
        }
        packetTapBridge?.stop()
        packetTapBridge = null
        stopLocalTunnelProxy()
        stopXrayCore()
        sshTunnel.disconnect()
        AeroPcapWriter.stop()
        AeroPcapOverIpServer.stop()
        NetworkTools.AeroWifiProxyServer.stop()
        runCatching { tunInterface?.close() }
        tunInterface = null
        activeLocalHttpProxyPort = -1
        activeLocalSocksPort = -1
        releaseWakeLock()
    }

    private fun requestStopVpnTunnel(
        reason: String,
        isError: Boolean = false,
        stopService: Boolean = true
    ) {
        val stopGen = sessionGen.incrementAndGet()
        userRequestedDisconnect = true
        activeConnectConfig = null
        reconnectJob?.cancel()
        reconnectJob = null
        connectJob?.cancel()
        connectJob = null
        monitorJob?.cancel()
        monitorJob = null

        _vpnState.value = _vpnState.value.copy(
            isConnected = false,
            isConnecting = false,
            speedText = "0.0 KB/s",
            upSpeedText = "0.0 KB/s",
            downSpeedText = "0.0 KB/s",
            pingText = "-- ms",
            tapBridgeActive = false,
            lastError = if (isError) reason else ""
        )
        _vpnLogs.tryEmit(reason)
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                stopForeground(STOP_FOREGROUND_REMOVE)
            } else {
                @Suppress("DEPRECATION")
                stopForeground(true)
            }
        }
        lifecycleScope.launch {
            lifecycleMutex.withLock {
                if (sessionGen.get() == stopGen) {
                    withContext(Dispatchers.IO) {
                        cleanupTunnelResources(unregisterWatcher = true)
                    }
                }
            }
            if (stopService && sessionGen.get() == stopGen) {
                stopSelf()
            }
        }
    }

    override fun onRevoke() {
        requestStopVpnTunnel("Permiso VPN revocado por el sistema.", stopService = true)
        super.onRevoke()
    }

    override fun onDestroy() {
        sessionGen.incrementAndGet()
        userRequestedDisconnect = true
        activeConnectConfig = null
        reconnectJob?.cancel()
        reconnectJob = null
        connectJob?.cancel()
        connectJob = null
        monitorJob?.cancel()
        monitorJob = null
        serviceScope.cancel()
        lifecycleExecutor.execute {
            runCatching { cleanupTunnelResources(unregisterWatcher = true) }
            lifecycleScope.cancel()
            lifecycleExecutor.shutdown()
        }
        super.onDestroy()
    }

    private suspend fun emitLog(msg: String) {
        _vpnLogs.emit(msg)
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "AeroTunnel Pro VPN",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Estado en vivo del túnel AeroTunnel Pro"
            }
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            nm.createNotificationChannel(channel)
        }
    }

    private fun buildForegroundNotification(title: String, text: String): Notification {
        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP
        }
        val pendingOpen = PendingIntent.getActivity(
            this,
            0,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val stopIntent = Intent(this, AeroVpnService::class.java).apply {
            action = ACTION_DISCONNECT
        }
        val pendingStop = PendingIntent.getService(
            this,
            1,
            stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.icono_globo_marca)
            .setContentTitle(title)
            .setContentText(text)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(pendingOpen)
            .addAction(0, "DESCONECTAR", pendingStop)
            .build()
    }

    companion object {
        const val ACTION_CONNECT = "com.aerotunnel.app.action.CONNECT"
        const val ACTION_DISCONNECT = "com.aerotunnel.app.action.DISCONNECT"

        const val EXTRA_SERVER_NAME = "extra_server_name"
        const val EXTRA_SERVER_HOST = "extra_server_host"
        const val EXTRA_SERVER_PORT = "extra_server_port"
        const val EXTRA_TUNNEL_METHOD = "extra_tunnel_method"
        const val EXTRA_ECOSYSTEM = "extra_ecosystem"
        const val EXTRA_CONNECTION_MODE = "extra_connection_mode"
        const val EXTRA_PAYLOAD = "extra_payload"
        const val EXTRA_CUSTOM_DNS = "extra_custom_dns"
        const val EXTRA_SNI_HOST = "extra_sni_host"
        const val EXTRA_DNS_PRIMARY = "extra_dns_primary"
        const val EXTRA_DNS_SECONDARY = "extra_dns_secondary"
        const val EXTRA_AUTO_RECONNECT = "extra_auto_reconnect"
        const val EXTRA_UDP_FORWARDING = "extra_udp_forwarding"
        const val EXTRA_WAKE_LOCK = "extra_wake_lock"

        const val EXTRA_PROTOCOL = "extra_protocol"
        const val EXTRA_USERNAME = "extra_username"
        const val EXTRA_PASSWORD = "extra_password"
        const val EXTRA_UUID = "extra_uuid"
        const val EXTRA_ALTER_ID = "extra_alter_id"
        const val EXTRA_SECURITY = "extra_security"
        const val EXTRA_NETWORK = "extra_network"
        const val EXTRA_PATH = "extra_path"
        const val EXTRA_GRPC_MODE = "extra_grpc_mode"
        const val EXTRA_TLS = "extra_tls"
        const val EXTRA_SERVER_SNI = "extra_server_sni"
        const val EXTRA_ALLOW_INSECURE = "extra_allow_insecure"
        const val EXTRA_WG_PRIVATE_KEY = "extra_wg_private_key"
        const val EXTRA_WG_PUBLIC_KEY = "extra_wg_public_key"
        const val EXTRA_WG_ADDRESS = "extra_wg_address"
        const val EXTRA_NS_DOMAIN = "extra_ns_domain"
        const val EXTRA_DNS_PUBLIC_KEY = "extra_dns_public_key"
        const val EXTRA_OVPN_CONFIG = "extra_ovpn_config"
        const val EXTRA_REALITY_PBK = "extra_reality_pbk"
        const val EXTRA_REALITY_SID = "extra_reality_sid"
        const val EXTRA_REALITY_FP = "extra_reality_fp"
        const val EXTRA_FLOW = "extra_flow"
        const val EXTRA_OBFS_TYPE = "extra_obfs_type"
        const val EXTRA_OBFS_PWD = "extra_obfs_pwd"
        const val EXTRA_PORT_HOPPING = "extra_port_hopping"
        const val EXTRA_UP_MBPS = "extra_up_mbps"
        const val EXTRA_DOWN_MBPS = "extra_down_mbps"
        const val EXTRA_ALPN = "extra_alpn"

        const val EXTRA_REMOTE_PROXY_HOST = "extra_remote_proxy_host"
        const val EXTRA_REMOTE_PROXY_PORT = "extra_remote_proxy_port"
        const val EXTRA_REMOTE_PROXY_USER = "extra_remote_proxy_user"
        const val EXTRA_REMOTE_PROXY_PASS = "extra_remote_proxy_pass"
        const val EXTRA_SSH_PRIVATE_KEY = "extra_ssh_private_key"
        const val EXTRA_SSH_COMPRESSION = "extra_ssh_compression"
        const val EXTRA_UDPGW_PORT = "extra_udpgw_port"
        const val EXTRA_HTTP_HOST_HEADER = "extra_http_host_header"
        const val EXTRA_REALITY_SPX = "extra_reality_spx"
        const val EXTRA_MUX_ENABLED = "extra_mux_enabled"
        const val EXTRA_MUX_CONCURRENCY = "extra_mux_concurrency"
        const val EXTRA_CUSTOM_XRAY_JSON = "extra_custom_xray_json"

        const val EXTRA_PROFILE_PROXY_HOST = "extra_profile_proxy_host"
        const val EXTRA_PROFILE_PROXY_PORT = "extra_profile_proxy_port"
        const val EXTRA_PROFILE_PROXY_USER = "extra_profile_proxy_user"
        const val EXTRA_PROFILE_PROXY_PASS = "extra_profile_proxy_pass"
        const val EXTRA_ENABLE_PAYLOAD = "extra_enable_payload"
        const val EXTRA_ENABLE_SSL_SNI = "extra_enable_ssl_sni"
        const val EXTRA_ENABLE_REMOTE_PROXY = "extra_enable_remote_proxy"
        const val EXTRA_ENABLE_TLS_FRAGMENT = "extra_enable_tls_fragment"
        const val EXTRA_ENABLE_IPV6 = "extra_enable_ipv6"
        const val EXTRA_BYPASS_LAN = "extra_bypass_lan"
        const val EXTRA_MTU = "extra_mtu"
        const val EXTRA_DNS_MODE = "extra_dns_mode"
        const val EXTRA_SPLIT_TUNNEL_MODE = "extra_split_tunnel_mode"
        const val EXTRA_SPLIT_TUNNEL_PACKAGES = "extra_split_tunnel_packages"
        const val EXTRA_ENABLE_PACKET_INSPECTOR = "extra_enable_packet_inspector"
        const val EXTRA_ENABLE_FIREWALL = "extra_enable_firewall"
        const val EXTRA_ENABLE_ADBLOCK = "extra_enable_adblock"
        const val EXTRA_RECORD_PCAP = "extra_record_pcap"
        const val EXTRA_PCAP_OVER_IP_ENABLED = "extra_pcap_over_ip_enabled"
        const val EXTRA_PCAP_OVER_IP_PORT = "extra_pcap_over_ip_port"
        const val EXTRA_MASK_SENSITIVE_LOGS = "extra_mask_sensitive_logs"

        private val HTTP_SUCCESS_STATUS_REGEX = Regex("^HTTP/\\S+\\s+(101|200)\\b", RegexOption.IGNORE_CASE)
        private const val XRAY_SOCKS_PORT = 10808
        private const val XRAY_HTTP_PORT = 10809

        @Volatile
        var activeLocalHttpProxyPort: Int = -1

        @Volatile
        var activeLocalSocksPort: Int = -1

        private val DEFAULT_DIRECT_HOSTS = setOf(
            "1.1.1.1",
            "1.0.0.1",
            "8.8.8.8",
            "8.8.4.4",
            "104.16.132.229",
            "104.18.32.149",
            "www.google.com"
        )

        private const val CHANNEL_ID = "aerotunnel_vpn_channel"
        private const val NOTIFICATION_ID = 1001
        private const val HEALTH_CHECK_INTERVAL_SEC = 30

        internal const val MAX_AUTO_RECONNECT_ATTEMPTS = 5

        internal fun computeReconnectBackoffMs(attempt: Int): Long {
            val clamped = attempt.coerceAtLeast(1)
            val shift = (clamped - 1).coerceAtMost(4)
            return minOf(30_000L, 2_000L shl shift)
        }

        private val _vpnState = MutableStateFlow(AeroVpnStatus())
        val vpnState: StateFlow<AeroVpnStatus> = _vpnState.asStateFlow()

        private val _vpnLogs = MutableSharedFlow<String>(extraBufferCapacity = 64)
        val vpnLogs: SharedFlow<String> = _vpnLogs.asSharedFlow()

        internal fun computeIpv4Checksum(header: ByteArray, offset: Int, length: Int): Int {
            var sum = 0L
            var i = offset
            val end = offset + length
            while (i + 1 < end) {
                val word = ((header[i].toInt() and 0xFF) shl 8) or (header[i + 1].toInt() and 0xFF)
                sum += word
                i += 2
            }
            if (i < end) {
                sum += (header[i].toInt() and 0xFF) shl 8
            }
            while ((sum ushr 16) != 0L) {
                sum = (sum and 0xFFFFL) + (sum ushr 16)
            }
            return (sum.inv() and 0xFFFFL).toInt()
        }

        internal fun buildUdpIpv4ReplyPacket(
            srcIp: ByteArray,
            dstIp: ByteArray,
            srcPort: Int,
            dstPort: Int,
            payload: ByteArray
        ): ByteArray {
            val udpLen = 8 + payload.size
            val totalLen = 20 + udpLen
            val pkt = ByteArray(totalLen)

            pkt[0] = 0x45.toByte()
            pkt[1] = 0x00
            pkt[2] = (totalLen ushr 8).toByte()
            pkt[3] = (totalLen and 0xFF).toByte()
            pkt[6] = 0x40.toByte()
            pkt[8] = 64.toByte()
            pkt[9] = 17.toByte()

            System.arraycopy(srcIp, 0, pkt, 12, 4)
            System.arraycopy(dstIp, 0, pkt, 16, 4)

            val ipSum = computeIpv4Checksum(pkt, 0, 20)
            pkt[10] = (ipSum ushr 8).toByte()
            pkt[11] = (ipSum and 0xFF).toByte()

            pkt[20] = (srcPort ushr 8).toByte()
            pkt[21] = (srcPort and 0xFF).toByte()
            pkt[22] = (dstPort ushr 8).toByte()
            pkt[23] = (dstPort and 0xFF).toByte()
            pkt[24] = (udpLen ushr 8).toByte()
            pkt[25] = (udpLen and 0xFF).toByte()
            pkt[26] = 0
            pkt[27] = 0

            System.arraycopy(payload, 0, pkt, 28, payload.size)
            return pkt
        }
    }
}
