package com.aerotunnel.app.vpn

import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.TrafficStats
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import com.aerotunnel.app.data.AeroPrefs
import com.aerotunnel.app.data.AeroProfile
import com.aerotunnel.app.data.AeroServer
import com.aerotunnel.app.data.AeroVpnLaunchStore
import com.aerotunnel.app.data.VpnLaunchConfig
import com.aerotunnel.app.data.toAeroServer
import com.aerotunnel.app.inspector.AeroFirewallEngine
import com.aerotunnel.app.inspector.AeroPacketTapBridge
import com.aerotunnel.app.inspector.AeroPcapOverIpServer
import com.aerotunnel.app.inspector.AeroPcapWriter
import com.aerotunnel.app.inspector.AeroTrafficRepository
import com.aerotunnel.app.network.NetworkTools
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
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
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket
import java.security.SecureRandom
import java.util.Locale
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicLong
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
    private var monitorJob: Job? = null
    private var connectJob: Job? = null
    private var reconnectJob: Job? = null
    private var wakeLockHandle: PowerManager.WakeLock? = null
    private val sshTunnel = SshTunnelManager()
    private val sessionGen = AtomicLong(0L)

    private val notificationManager by lazy { VpnNotificationManager(this) }
    private val xrayManager by lazy {
        XrayCoreManager(
            appContext = applicationContext,
            filesDir = filesDir,
            onLog = { msg -> _vpnLogs.tryEmit(msg) }
        )
    }
    private val localHttpProxy by lazy {
        LocalHttpTunnelProxy(protectSocket = { sock -> protect(sock) })
    }

    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    @Volatile
    private var networkLostDuringSession = false
    @Volatile
    private var activeUnderlyingNetworkHandle: Long? = null
    @Volatile
    private var activeConnectConfig: TunnelConnectConfig? = null
    @Volatile
    private var userRequestedDisconnect = false

    private fun toTunnelConnectConfig(launchCfg: VpnLaunchConfig): TunnelConnectConfig {
        val server = launchCfg.server.toAeroServer()
        val effProxy = launchCfg.effectiveProxy
        return TunnelConnectConfig(
            server = server,
            tunnelMethod = launchCfg.tunnelMethod,
            ecosystem = launchCfg.ecosystem,
            connectionMode = launchCfg.connectionMode,
            payload = launchCfg.payload,
            customDns = launchCfg.customDns,
            sniHost = launchCfg.sniHost,
            dnsPrimary = launchCfg.dnsPrimary,
            dnsSecondary = launchCfg.dnsSecondary,
            autoReconnect = launchCfg.autoReconnect,
            udpForwarding = launchCfg.udpForwarding,
            wakeLock = launchCfg.wakeLock,
            effectiveProxyHost = effProxy.host.ifBlank { server.remoteProxyHost },
            effectiveProxyPort = if (effProxy.host.isNotBlank()) effProxy.port else server.remoteProxyPort,
            effectiveProxyUser = effProxy.user.ifBlank { server.remoteProxyUser },
            effectiveProxyPass = effProxy.pass.ifBlank { server.remoteProxyPass },
            enablePayload = launchCfg.enablePayload,
            enableSslSni = launchCfg.enableSslSni,
            enableRemoteProxy = launchCfg.enableRemoteProxy,
            enableTlsFragment = launchCfg.enableTlsFragment,
            enableIpv6 = launchCfg.enableIpv6,
            bypassLan = launchCfg.bypassLan,
            mtu = launchCfg.mtu.coerceIn(1200, 1500),
            dnsMode = launchCfg.dnsMode,
            splitTunnelMode = launchCfg.splitTunnelMode,
            splitTunnelPackages = launchCfg.splitTunnelPackages,
            enablePacketInspector = launchCfg.enablePacketInspector,
            enableFirewall = launchCfg.enableFirewall,
            enableAdBlocklist = launchCfg.enableAdBlocklist,
            recordPcap = launchCfg.recordPcap,
            pcapOverIpEnabled = launchCfg.pcapOverIpEnabled,
            pcapOverIpPort = launchCfg.pcapOverIpPort.coerceIn(1024, 65535),
            maskSensitiveLogs = launchCfg.maskSensitiveLogs
        )
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_DISCONNECT -> {
                requestStopVpnTunnel("Túnel desconectado por el usuario.", stopService = true)
                return START_NOT_STICKY
            }
            ACTION_CONNECT -> {
                val launchId = intent.getStringExtra(EXTRA_LAUNCH_ID)
                startVpnTunnelAsync(launchId = launchId, isAlwaysOn = false)
                return START_NOT_STICKY
            }
            null, SERVICE_INTERFACE -> {
                startVpnTunnelAsync(launchId = null, isAlwaysOn = true)
                return START_NOT_STICKY
            }
        }
        stopSelf()
        return START_NOT_STICKY
    }

    private fun startForegroundCompat(title: String, text: String): Boolean {
        notificationManager.ensureChannel()
        val notification = notificationManager.buildForegroundNotification(title = title, text = text)
        return runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                startForeground(
                    VpnNotificationManager.NOTIFICATION_ID,
                    notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
                )
            } else {
                startForeground(VpnNotificationManager.NOTIFICATION_ID, notification)
            }
            true
        }.getOrElse { err ->
            val msg = "✗ No se pudo iniciar ForegroundService VPN: ${err.message ?: "bloqueado por el sistema"}"
            _vpnState.value = _vpnState.value.copy(isConnected = false, isConnecting = false, lastError = msg)
            _vpnLogs.tryEmit(msg)
            stopSelf()
            false
        }
    }

    private fun startVpnTunnelAsync(launchId: String?, isAlwaysOn: Boolean) {
        val currentGen = sessionGen.incrementAndGet()
        userRequestedDisconnect = false
        reconnectJob?.cancel()
        reconnectJob = null
        connectJob?.cancel()
        connectJob = null
        monitorJob?.cancel()
        monitorJob = null

        _vpnState.value = _vpnState.value.copy(
            isConnected = false,
            isConnecting = true,
            lastError = ""
        )

        val fgsOk = startForegroundCompat(
            title = if (isAlwaysOn) "AeroTunnel Pro • Always-On" else "AeroTunnel Pro",
            text = if (isAlwaysOn) "Restaurando túnel guardado..." else "Cargando configuración cifrada..."
        )
        if (!fgsOk) return

        connectJob = serviceScope.launch {
            val launchCfg = if (isAlwaysOn) {
                AeroVpnLaunchStore.buildFromSavedPrefs(this@AeroVpnService)
            } else {
                AeroVpnLaunchStore.loadLaunchConfig(this@AeroVpnService, launchId)
            }
            if (sessionGen.get() != currentGen) return@launch
            if (launchCfg == null) {
                val msg = if (isAlwaysOn) {
                    "✗ Always-On VPN: no hay nodo activo válido o el perfil .arg expiró."
                } else {
                    "✗ Configuración de túnel no encontrada o dañada al iniciar VpnService."
                }
                requestStopVpnTunnel(msg, isError = true, stopService = true)
                return@launch
            }
            if (AeroProfile(expiryDate = launchCfg.expiryDate).isExpired()) {
                requestStopVpnTunnel(
                    "✗ El perfil .arg expiró el ${launchCfg.expiryDate}.",
                    isError = true,
                    stopService = true
                )
                return@launch
            }

            val config = toTunnelConnectConfig(launchCfg)
            activeConnectConfig = config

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

            updateNotification(
                title = "AeroTunnel Pro • $effectiveModeLabel",
                text = if (isLocalInspectorMode) "Inspección de tráfico local y Firewall..."
                else "Conectando a $displayName ($displayEndpoint)..."
            )

            if (isAlwaysOn) {
                emitLog("[Always-On] Restaurando túnel guardado ($effectiveModeLabel)...")
            }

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
                cleanupTunnelResources(unregisterWatcher = !keepNetworkWatcher, stopHotshare = false)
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

        if (!isReconnect) {
            AeroTrafficRepository.clearAll()
        }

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
            val capturesDir = File(filesDir, "captures").apply { mkdirs() }
            val pcapFile = File(capturesDir, "aerotunnel_capture.pcap")
            runCatching {
                getExternalFilesDir(null)?.let { File(it, "aerotunnel_capture.pcap") }
                    ?.takeIf { it.exists() }?.delete()
            }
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
        val sessionLocalAuthUser = "aero"
        val sessionLocalAuthPass = generateLocalSessionToken()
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
                sshSocksPort = sshTunnel.startLocalSocks5Server(
                    authUser = sessionLocalAuthUser,
                    authPass = sessionLocalAuthPass
                ) { msg ->
                    _vpnLogs.tryEmit(msg)
                }
                if (sessionGen.get() != currentGen) {
                    sshTunnel.disconnect()
                    return false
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
                val (handshakeOk, pingMs, serverBanner) = localHttpProxy.performHandshake(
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
                    ownerGen = currentGen,
                    serverHost = useProxyHost,
                    serverPort = useProxyPort,
                    tunnelMethod = effectiveMethod,
                    sniHost = effectiveSni,
                    rawPayload = payload,
                    useRemoteProxy = enableRemoteProxy && effectiveProxyHost.isNotBlank(),
                    proxyUser = effectiveProxyUser,
                    proxyPass = effectiveProxyPass,
                    fragmentTls = enableTlsFragment || effectiveMethod == "SSL",
                    localAuthUser = sessionLocalAuthUser,
                    localAuthPass = sessionLocalAuthPass
                )
                if (sessionGen.get() != currentGen) {
                    return false
                }
                if (localHttpPort <= 0) {
                    stopCurrentSession("✗ No se pudo iniciar el puente proxy HTTP local.", isError = true)
                    return false
                }
            }
        } else {
            initialPing = 1L
            emitLog("[PCAPdroid Mode] Modo Inspector Local + Firewall sin servidor remoto [OK]")
        }

        if (sessionGen.get() != currentGen) {
            if (sshSocksPort > 0) sshTunnel.disconnect()
            return false
        }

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
            localInspectorMode = isLocalInspectorMode,
            localInboundAuthUser = sessionLocalAuthUser,
            localInboundAuthPass = sessionLocalAuthPass,
            localUpstreamSocksUser = if (sshSocksPort > 0) sessionLocalAuthUser else "",
            localUpstreamSocksPass = if (sshSocksPort > 0) sessionLocalAuthPass else "",
            localUpstreamHttpUser = if (!isXrayProto && sshSocksPort <= 0 && localHttpPort > 0) sessionLocalAuthUser else "",
            localUpstreamHttpPass = if (!isXrayProto && sshSocksPort <= 0 && localHttpPort > 0) sessionLocalAuthPass else ""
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

        activeLocalProxyUser = sessionLocalAuthUser
        activeLocalProxyPass = sessionLocalAuthPass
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

                val localHealthy = xrayManager.isRunning() &&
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

    private fun verifyRealTunnelDelay(): Long? = xrayManager.verifyRealTunnelDelay()

    private fun queryXrayUpDownBytes(): Pair<Long, Long>? = xrayManager.queryUpDownBytes()

    private fun formatRate(bytesPerSec: Double): String = when {
        bytesPerSec >= 1024 * 1024 -> String.format(Locale.US, "%.2f MB/s", bytesPerSec / (1024.0 * 1024.0))
        else -> String.format(Locale.US, "%.1f KB/s", max(0.0, bytesPerSec / 1024.0))
    }

    private fun startXrayCoreWithTun(configJson: String, tunFd: Int): Boolean =
        xrayManager.startWithTun(configJson, tunFd)

    private fun stopXrayCore() {
        xrayManager.stop()
    }

    private fun registerNetworkWatcher() {
        unregisterNetworkWatcher()
        activeUnderlyingNetworkHandle = null
        runCatching {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
            activeUnderlyingNetworkHandle = cm.activeNetwork?.networkHandle
            val cb = object : ConnectivityManager.NetworkCallback() {
                override fun onLost(network: Network) {
                    if (userRequestedDisconnect) return
                    networkLostDuringSession = true
                    _vpnLogs.tryEmit("[Auto-Reconexión] Red predeterminada perdida; esperando recuperación...")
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
                            if (changedNetwork) "Cambio de red predeterminada detectado" else "Red predeterminada recuperada",
                            sessionGen.get()
                        )
                    }
                }
            }
            cm.registerDefaultNetworkCallback(cb)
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
                    if (!protect(s)) error("VpnService.protect falló para sonda TCP")
                    s.connect(InetSocketAddress(host, port), 2000)
                }
            }
        }.getOrNull()

    private suspend fun startLocalTunnelProxy(
        ownerGen: Long,
        serverHost: String,
        serverPort: Int,
        tunnelMethod: String,
        sniHost: String,
        rawPayload: String,
        useRemoteProxy: Boolean,
        proxyUser: String,
        proxyPass: String,
        fragmentTls: Boolean,
        localAuthUser: String = "",
        localAuthPass: String = ""
    ): Int {
        return runCatching {
            val server = localHttpProxy.bindLoopbackSocket()
            val boundPort = server.localPort
            val proxyConfig = LocalHttpTunnelProxy.Config(
                serverHost = serverHost,
                serverPort = serverPort,
                tunnelMethod = tunnelMethod,
                sniHost = sniHost,
                rawPayload = rawPayload,
                useRemoteProxy = useRemoteProxy,
                proxyUser = proxyUser,
                proxyPass = proxyPass,
                fragmentTls = fragmentTls,
                localAuthUser = localAuthUser,
                localAuthPass = localAuthPass
            )
            val attached = lifecycleMutex.withLock {
                if (sessionGen.get() != ownerGen) {
                    runCatching { server.close() }
                    false
                } else {
                    localHttpProxy.attachAndStart(server, serviceScope, proxyConfig)
                    true
                }
            }
            if (attached) boundPort else -1
        }.getOrDefault(-1)
    }

    private fun stopLocalTunnelProxy() {
        localHttpProxy.stop()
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
        notificationManager.update(title, text)
    }

    private fun cleanupTunnelResources(
        unregisterWatcher: Boolean = true,
        stopHotshare: Boolean = true
    ) {
        if (unregisterWatcher) {
            unregisterNetworkWatcher()
            AeroVpnLaunchStore.clearLaunchConfig(this)
        }
        packetTapBridge?.stop()
        packetTapBridge = null
        stopLocalTunnelProxy()
        stopXrayCore()
        sshTunnel.disconnect()
        AeroPcapWriter.stop()
        AeroPcapOverIpServer.stop()
        if (stopHotshare) {
            NetworkTools.AeroWifiProxyServer.stop()
        }
        runCatching { tunInterface?.close() }
        tunInterface = null
        activeLocalHttpProxyPort = -1
        activeLocalSocksPort = -1
        activeLocalProxyUser = ""
        activeLocalProxyPass = ""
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
            stopForeground(STOP_FOREGROUND_REMOVE)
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
            runCatching {
                runBlocking {
                    lifecycleMutex.withLock {
                        cleanupTunnelResources(unregisterWatcher = true, stopHotshare = true)
                    }
                }
            }
            lifecycleScope.cancel()
            lifecycleExecutor.shutdown()
        }
        super.onDestroy()
    }

    private suspend fun emitLog(msg: String) {
        _vpnLogs.emit(msg)
    }

    companion object {
        const val ACTION_CONNECT = "com.aerotunnel.app.action.CONNECT"
        const val ACTION_DISCONNECT = "com.aerotunnel.app.action.DISCONNECT"
        const val EXTRA_LAUNCH_ID = "extra_launch_id"

        private const val XRAY_SOCKS_PORT = 10808
        private const val XRAY_HTTP_PORT = 10809

        @Volatile
        var activeLocalHttpProxyPort: Int = -1

        @Volatile
        var activeLocalSocksPort: Int = -1

        @Volatile
        var activeLocalProxyUser: String = ""

        @Volatile
        var activeLocalProxyPass: String = ""

        internal fun generateLocalSessionToken(length: Int = 24): String {
            val alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789"
            val rng = SecureRandom()
            return buildString(length) {
                repeat(length) { append(alphabet[rng.nextInt(alphabet.length)]) }
            }
        }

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
