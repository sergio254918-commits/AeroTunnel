package com.aerotunnel.app.ui

import android.app.Application
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.aerotunnel.app.data.AeroPrefs
import com.aerotunnel.app.data.AeroProfile
import com.aerotunnel.app.data.AeroServer
import com.aerotunnel.app.data.AeroServerRepository
import com.aerotunnel.app.data.AeroVpnLaunchStore
import com.aerotunnel.app.data.FirewallRule
import com.aerotunnel.app.data.FirewallRuleType
import com.aerotunnel.app.data.RemoteProxyConfig
import com.aerotunnel.app.data.VpnLaunchConfig
import com.aerotunnel.app.data.toTypedServer
import com.aerotunnel.app.inspector.AeroFirewallEngine
import com.aerotunnel.app.inspector.AeroPcapOverIpServer
import com.aerotunnel.app.inspector.AeroPcapWriter
import com.aerotunnel.app.inspector.AeroTrafficRepository
import com.aerotunnel.app.ui.components.AeroTab
import com.aerotunnel.app.ui.screens.InstalledAppItem
import com.aerotunnel.app.vpn.AeroVpnService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

enum class AeroSubScreen {
    NONE,
    PAYLOAD_GENERATOR,
    ECOSYSTEMS
}

data class AeroUiState(
    val selectedTab: AeroTab = AeroTab.INICIO,
    val activeSubScreen: AeroSubScreen = AeroSubScreen.NONE,
    val showServerSelector: Boolean = false,
    val remoteServers: List<AeroServer> = AeroServerRepository.defaultServers,
    val customServers: List<AeroServer> = emptyList(),
    val profile: AeroProfile = AeroProfile(
        serverIndex = 0,
        tunnelMethod = "SSH",
        ecosystem = "SSH",
        payload = "CONNECT [host_port] HTTP/1.1[crlf]\nHost: cdn.aerotunnel.net[crlf]\nConnection: Keep-Alive[crlf][crlf]"
    ),
    val firewallRules: List<FirewallRule> = emptyList(),
    val installedApps: List<InstalledAppItem> = emptyList(),
    val logs: List<String> = emptyList()
) {
    val servers: List<AeroServer>
        get() = (remoteServers + customServers).distinctBy { it.id }

    val customServerIds: Set<String>
        get() = customServers.map { it.id }.toSet()

    val activeServer: AeroServer?
        get() = servers.getOrNull(profile.serverIndex)
}

class AeroMainViewModel(application: Application) : AndroidViewModel(application) {

    private val prefs = AeroPrefs(application)
    private var debouncePersistJob: Job? = null

    private val _uiState = MutableStateFlow(loadInitialUiState())
    val uiState: StateFlow<AeroUiState> = _uiState.asStateFlow()

    init {
        viewModelScope.launch {
            AeroVpnService.vpnLogs.collect { vpnMsg ->
                addLog(vpnMsg)
            }
        }
        viewModelScope.launch {
            withContext(Dispatchers.IO) {
                AeroTrafficRepository.initAppResolver(getApplication())
            }
            refreshInstalledApps()
        }
        viewModelScope.launch {
            val loaded = AeroServerRepository.syncServersFromFirestore { msg -> addLog(msg) }
            if (loaded.isNotEmpty()) {
                _uiState.update { state ->
                    val previousId = state.servers.getOrNull(state.profile.serverIndex)?.id
                    val combined = (loaded + state.customServers).distinctBy { it.id }
                    val newIndex = when {
                        combined.isEmpty() -> 0
                        previousId != null -> combined.indexOfFirst { it.id == previousId }
                            .takeIf { it >= 0 } ?: state.profile.serverIndex.coerceIn(0, combined.lastIndex)
                        else -> state.profile.serverIndex.coerceIn(0, combined.lastIndex)
                    }
                    state.copy(
                        remoteServers = loaded,
                        profile = state.profile.copy(serverIndex = newIndex)
                    )
                }
            }
        }
        viewModelScope.launch {
            val s = _uiState.value
            AeroFirewallEngine.configure(
                firewallEnabled = s.profile.enableFirewall,
                adBlocklistEnabled = s.profile.enableAdBlocklist,
                newRules = s.firewallRules
            )
        }
    }

    private fun loadInitialUiState(): AeroUiState {
        val savedProfile = prefs.loadProfile()
        val custom = prefs.loadCustomServers()
        val rules = prefs.loadFirewallRules()
        val combined = (AeroServerRepository.defaultServers + custom).distinctBy { it.id }
        val boundedIndex = if (combined.isEmpty()) 0 else savedProfile.serverIndex.coerceIn(0, combined.lastIndex)
        val effectiveProfile = savedProfile.copy(serverIndex = boundedIndex)
        return AeroUiState(
            remoteServers = AeroServerRepository.defaultServers,
            customServers = custom,
            profile = effectiveProfile,
            firewallRules = rules,
            logs = listOf(
                "[SISTEMA] AeroTunnel Pro inicializado [OK]",
                "[SISTEMA] Perfil .arg cargado (${effectiveProfile.ecosystem} / ${effectiveProfile.connectionMode}) [OK]"
            )
        )
    }

    fun selectTab(tab: AeroTab) {
        _uiState.update { it.copy(activeSubScreen = AeroSubScreen.NONE, selectedTab = tab) }
    }

    fun setSubScreen(sub: AeroSubScreen) {
        _uiState.update { it.copy(activeSubScreen = sub) }
    }

    fun toggleEcosystemsMenu() {
        _uiState.update {
            val next = if (it.activeSubScreen == AeroSubScreen.ECOSYSTEMS) AeroSubScreen.NONE else AeroSubScreen.ECOSYSTEMS
            it.copy(activeSubScreen = next)
        }
    }

    fun setShowServerSelector(show: Boolean) {
        _uiState.update { it.copy(showServerSelector = show) }
    }

    fun addLog(message: String) {
        val time = SimpleDateFormat("HH:mm:ss", Locale.getDefault()).format(Date())
        val line = "[$time] $message"
        _uiState.update { state ->
            state.copy(logs = appendLogBounded(state.logs, line))
        }
    }

    fun clearLogs() {
        _uiState.update { it.copy(logs = emptyList()) }
    }

    fun updateProfile(
        debounced: Boolean = false,
        transform: (AeroProfile) -> AeroProfile
    ) {
        _uiState.update { state ->
            state.copy(profile = transform(state.profile))
        }
        persistProfile(debounced = debounced)
    }

    fun persistProfile(debounced: Boolean = false) {
        if (debounced) {
            debouncePersistJob?.cancel()
            debouncePersistJob = viewModelScope.launch(Dispatchers.IO) {
                delay(250L)
                prefs.saveProfile(_uiState.value.profile)
            }
        } else {
            debouncePersistJob?.cancel()
            val snapshot = _uiState.value.profile
            viewModelScope.launch(Dispatchers.IO) {
                prefs.saveProfile(snapshot)
            }
        }
    }

    fun refreshInstalledApps() {
        viewModelScope.launch {
            val loaded = withContext(Dispatchers.IO) {
                val appCtx: Context = getApplication()
                runCatching {
                    val pm = appCtx.packageManager
                    @Suppress("DEPRECATION")
                    val apps = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        pm.getInstalledApplications(PackageManager.ApplicationInfoFlags.of(0L))
                    } else {
                        pm.getInstalledApplications(0)
                    }
                    apps.filter { it.packageName != appCtx.packageName }
                        .map { info ->
                            val label = runCatching { pm.getApplicationLabel(info).toString() }
                                .getOrDefault(info.packageName)
                            AeroFirewallEngine.setPackageUidMapping(info.packageName, info.uid)
                            InstalledAppItem(label = label, packageName = info.packageName, uid = info.uid)
                        }
                        .sortedBy { it.label.lowercase(Locale.getDefault()) }
                }.getOrDefault(emptyList())
            }
            _uiState.update { it.copy(installedApps = loaded) }
        }
    }

    fun selectServer(idx: Int): AeroServer? {
        val state = _uiState.value
        val combined = state.servers
        if (combined.isEmpty()) return null
        val safeIdx = idx.coerceIn(0, combined.lastIndex)
        val chosen = combined[safeIdx]
        val nextProfile = syncEcosystemAndModeForServer(state.profile.copy(serverIndex = safeIdx), chosen)
        _uiState.update {
            it.copy(
                showServerSelector = false,
                profile = nextProfile
            )
        }
        persistProfile()
        return chosen
    }

    fun cycleServer(): AeroServer? {
        val state = _uiState.value
        val combined = state.servers
        if (combined.isEmpty()) return null
        val nextIdx = (state.profile.serverIndex + 1) % combined.size
        return selectServer(nextIdx)
    }

    fun addCustomServer(newSrv: AeroServer): AeroServer {
        _uiState.update { state ->
            val updatedCustom = state.customServers + newSrv
            val combined = (state.remoteServers + updatedCustom).distinctBy { it.id }
            val nextIdx = combined.indexOfFirst { it.id == newSrv.id }.coerceAtLeast(0)
            val nextProfile = syncEcosystemAndModeForServer(state.profile.copy(serverIndex = nextIdx), newSrv)
            viewModelScope.launch(Dispatchers.IO) {
                prefs.saveCustomServers(updatedCustom)
                prefs.saveProfile(nextProfile)
            }
            state.copy(
                customServers = updatedCustom,
                showServerSelector = false,
                profile = nextProfile
            )
        }
        return newSrv
    }

    fun importBatchServers(newList: List<AeroServer>, selectFirst: Boolean = true) {
        if (newList.isEmpty()) return
        _uiState.update { state ->
            val existingMap = state.customServers.associateBy { it.id }.toMutableMap()
            newList.forEach { existingMap[it.id] = it }
            val updatedCustom = existingMap.values.toList()
            val combined = (state.remoteServers + updatedCustom).distinctBy { it.id }
            val nextProfile = if (selectFirst) {
                val first = newList.first()
                val nextIdx = combined.indexOfFirst { it.id == first.id }.coerceAtLeast(0)
                syncEcosystemAndModeForServer(state.profile.copy(serverIndex = nextIdx), first)
            } else {
                state.profile
            }
            viewModelScope.launch(Dispatchers.IO) {
                prefs.saveCustomServers(updatedCustom)
                prefs.saveProfile(nextProfile)
            }
            state.copy(
                customServers = updatedCustom,
                showServerSelector = false,
                profile = nextProfile
            )
        }
        addLog("[Nodos] ${newList.size} nodo(s) guardados en catálogo local [OK]")
        val insecureCount = newList.count { it.allowInsecure }
        if (insecureCount > 0) {
            addLog("[Seguridad] Advertencia: $insecureCount nodo(s) importado(s) tienen allowInsecure=true (TLS sin validar).")
        }
    }

    fun deleteCustomServer(toDelete: AeroServer) {
        _uiState.update { state ->
            val updatedCustom = state.customServers.filterNot { it.id == toDelete.id }
            val combined = (state.remoteServers + updatedCustom).distinctBy { it.id }
            val boundedIdx = if (combined.isEmpty()) 0 else state.profile.serverIndex.coerceIn(0, combined.lastIndex)
            val nextProfile = state.profile.copy(serverIndex = boundedIdx)
            viewModelScope.launch(Dispatchers.IO) {
                prefs.saveCustomServers(updatedCustom)
                prefs.saveProfile(nextProfile)
            }
            state.copy(
                customServers = updatedCustom,
                profile = nextProfile
            )
        }
        addLog("[Nodos] Nodo eliminado: ${toDelete.name}")
    }

    fun applyCleanIp(cleanIp: String) {
        val state = _uiState.value
        val currentSrv = state.activeServer
        val existingIdx = state.servers.indexOfFirst { it.host == cleanIp }
        if (existingIdx >= 0 && (currentSrv == null || currentSrv.protocol.equals("DIRECT", ignoreCase = true))) {
            updateProfile { it.copy(serverIndex = existingIdx) }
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
                    recommendedMethod = state.profile.tunnelMethod,
                    flagTopHex = 0xFF00F0FF,
                    flagMidHex = 0xFFFFFFFF,
                    flagBotHex = 0xFF089E45
                )
            }
            _uiState.update { cur ->
                val updatedCustom = cur.customServers + cleanNode
                val combined = (cur.remoteServers + updatedCustom).distinctBy { it.id }
                val idx = combined.indexOfFirst { it.id == cleanNode.id }.coerceAtLeast(0)
                val nextProfile = cur.profile.copy(serverIndex = idx)
                viewModelScope.launch(Dispatchers.IO) {
                    prefs.saveCustomServers(updatedCustom)
                    prefs.saveProfile(nextProfile)
                }
                cur.copy(customServers = updatedCustom, profile = nextProfile)
            }
        }
        addLog("[Cazador de IP] Servidor activo actualizado a $cleanIp [OK]")
    }

    fun applyImportedProfile(imported: AeroProfile, sourceLabel: String): Boolean {
        if (imported.isExpired()) {
            addLog("[Perfil .arg] Rechazado: el perfil expiró el ${imported.expiryDate}")
            return false
        }
        _uiState.update { state ->
            val emb = imported.embeddedServer
            val updatedCustom = if (emb != null) {
                state.customServers.filterNot { it.id == emb.id } + emb
            } else {
                state.customServers
            }
            val combined = (state.remoteServers + updatedCustom).distinctBy { it.id }
            val nextIdx = if (emb != null) {
                combined.indexOfFirst { it.id == emb.id }.coerceAtLeast(0)
            } else {
                if (combined.isEmpty()) 0 else imported.serverIndex.coerceIn(0, combined.lastIndex)
            }
            val nextProfile = imported.copy(serverIndex = nextIdx, embeddedServer = null)
            viewModelScope.launch(Dispatchers.IO) {
                if (emb != null) {
                    prefs.saveCustomServers(updatedCustom)
                }
                prefs.saveProfile(nextProfile)
            }
            AeroFirewallEngine.configure(nextProfile.enableFirewall, nextProfile.enableAdBlocklist, state.firewallRules)
            state.copy(
                customServers = updatedCustom,
                profile = nextProfile
            )
        }
        addLog("[Perfil .arg] Importado ($sourceLabel: ${imported.ecosystem} / ${imported.connectionMode}) [OK]")
        if (imported.authorNote.isNotBlank()) {
            addLog("[Nota del autor] ${imported.authorNote}")
        }
        if (imported.embeddedServer?.allowInsecure == true) {
            addLog("[Seguridad] Advertencia: el nodo del perfil tiene allowInsecure=true (TLS sin validar).")
        }
        return true
    }

    fun resetLockedProfile() {
        _uiState.update { state ->
            val lockedServerId = if (state.profile.isLocked || state.profile.lockServer) {
                state.activeServer?.id
            } else {
                null
            }
            val updatedCustom = if (lockedServerId != null && lockedServerId in state.customServerIds) {
                state.customServers.filterNot { it.id == lockedServerId }
            } else {
                state.customServers
            }
            val nextIdx = if (lockedServerId != null) 0 else state.profile.serverIndex
            val nextProfile = state.profile.copy(
                serverIndex = nextIdx,
                isLocked = false,
                lockPayload = false,
                lockServer = false,
                lockProxy = false,
                lockSni = false,
                expiryDate = "",
                authorNote = "",
                payload = "CONNECT [host_port] HTTP/1.1[crlf]\nHost: cdn.aerotunnel.net[crlf]\nConnection: Keep-Alive[crlf][crlf]",
                remoteProxyHost = "",
                remoteProxyPort = 8080,
                remoteProxyUser = "",
                remoteProxyPass = "",
                sniHost = "cdn.aerotunnel.net"
            )
            viewModelScope.launch(Dispatchers.IO) {
                if (updatedCustom !== state.customServers) {
                    prefs.saveCustomServers(updatedCustom)
                }
                prefs.resetProfileToDefaults()
                prefs.saveProfile(nextProfile)
            }
            state.copy(customServers = updatedCustom, profile = nextProfile)
        }
        addLog("[Perfil .arg] Perfil bloqueado restablecido a valores por defecto [OK]")
    }

    fun addOrUpdateFirewallRule(
        type: FirewallRuleType,
        value: String,
        note: String
    ): Boolean {
        val clean = value.trim()
        if (clean.isEmpty()) return false
        val state = _uiState.value
        val duplicate = state.firewallRules.any {
            it.type == type && it.value.equals(clean, ignoreCase = true)
        }
        if (duplicate) return false
        val nextRules = listOf(
            FirewallRule(
                id = "fw_${System.currentTimeMillis()}",
                type = type,
                value = clean,
                enabled = true,
                note = note
            )
        ) + state.firewallRules
        val nextProfile = if (!state.profile.enableFirewall) {
            state.profile.copy(enableFirewall = true)
        } else {
            state.profile
        }
        _uiState.update { it.copy(firewallRules = nextRules, profile = nextProfile) }
        AeroFirewallEngine.configure(true, nextProfile.enableAdBlocklist, nextRules)
        viewModelScope.launch(Dispatchers.IO) {
            prefs.saveFirewallRules(nextRules)
            if (!state.profile.enableFirewall) {
                prefs.saveProfile(nextProfile)
            }
        }
        addLog("[Firewall] Regla agregada: ${type.name} -> $clean [OK]")
        return true
    }

    fun toggleFirewallRule(ruleId: String) {
        _uiState.update { state ->
            val next = state.firewallRules.map {
                if (it.id == ruleId) it.copy(enabled = !it.enabled) else it
            }
            AeroFirewallEngine.configure(state.profile.enableFirewall, state.profile.enableAdBlocklist, next)
            viewModelScope.launch(Dispatchers.IO) { prefs.saveFirewallRules(next) }
            state.copy(firewallRules = next)
        }
    }

    fun deleteFirewallRule(ruleId: String) {
        _uiState.update { state ->
            val next = state.firewallRules.filterNot { it.id == ruleId }
            AeroFirewallEngine.configure(state.profile.enableFirewall, state.profile.enableAdBlocklist, next)
            viewModelScope.launch(Dispatchers.IO) { prefs.saveFirewallRules(next) }
            state.copy(firewallRules = next)
        }
    }

    fun clearKnownSshHosts() {
        viewModelScope.launch(Dispatchers.IO) {
            prefs.clearAll()
        }
        addLog("[SSH TOFU] Huellas de servidores conocidas borradas [OK]")
    }

    fun exportCurrentProfileArg(): Pair<File, String> {
        val state = _uiState.value
        val profileWithServer = state.profile.copy(embeddedServer = state.activeServer)
        val file = prefs.exportArgFile(profileWithServer)
        return file to profileWithServer.toArgJson()
    }

    fun tryReadLocalArgFallback(): AeroProfile? =
        runCatching { prefs.readExportedArgFile() }.getOrNull()

    fun toggleRecordPcap(enabled: Boolean, isVpnConnected: Boolean): Boolean {
        updateProfile { it.copy(recordPcap = enabled) }
        if (isVpnConnected) {
            if (enabled) {
                val ctx: Context = getApplication()
                val pcapFile = File(ctx.getExternalFilesDir(null) ?: ctx.filesDir, "aerotunnel_capture.pcap")
                AeroPcapWriter.start(pcapFile)
                addLog("[PCAP] Grabando en ${pcapFile.name} [OK]")
                return !AeroVpnService.vpnState.value.tapBridgeActive
            } else {
                AeroPcapWriter.stop()
                addLog("[PCAP] Grabación detenida [OK]")
            }
        }
        return false
    }

    fun togglePcapOverIp(enabled: Boolean, isVpnConnected: Boolean): Boolean {
        val port = _uiState.value.profile.pcapOverIpPort
        updateProfile { it.copy(pcapOverIpEnabled = enabled) }
        if (isVpnConnected) {
            if (enabled) {
                AeroPcapOverIpServer.start(port) { msg -> addLog(msg) }
                return !AeroVpnService.vpnState.value.tapBridgeActive
            } else {
                AeroPcapOverIpServer.stop()
                addLog("[PCAP-over-IP] Servidor detenido")
            }
        }
        return false
    }

    fun updatePcapOverIpPort(newPort: Int, isVpnConnected: Boolean) {
        updateProfile { it.copy(pcapOverIpPort = newPort) }
        if (isVpnConnected && _uiState.value.profile.pcapOverIpEnabled) {
            AeroPcapOverIpServer.start(newPort) { msg -> addLog(msg) }
        }
    }

    fun buildLaunchConfig(): VpnLaunchConfig {
        val state = _uiState.value
        val p = state.profile
        val srv = state.activeServer ?: AeroServer(
            id = "local_inspector",
            name = "Monitor Local PCAPdroid",
            host = "127.0.0.1",
            port = 443,
            protocol = "DIRECT"
        )
        val effProxyHost = p.remoteProxyHost.ifBlank { srv.remoteProxyHost }
        val effProxyPort = if (p.remoteProxyHost.isNotBlank()) p.remoteProxyPort else srv.remoteProxyPort
        val effProxyUser = p.remoteProxyUser.ifBlank { srv.remoteProxyUser }
        val effProxyPass = p.remoteProxyPass.ifBlank { srv.remoteProxyPass }
        return VpnLaunchConfig(
            server = srv.toTypedServer(),
            tunnelMethod = p.tunnelMethod,
            ecosystem = p.ecosystem,
            connectionMode = p.connectionMode,
            payload = p.payload,
            customDns = p.customDns,
            sniHost = p.sniHost,
            dnsPrimary = p.dnsPrimary,
            dnsSecondary = p.dnsSecondary,
            autoReconnect = p.autoReconnect,
            udpForwarding = p.udpForwarding,
            wakeLock = p.wakeLock,
            effectiveProxy = RemoteProxyConfig(
                host = effProxyHost,
                port = effProxyPort,
                user = effProxyUser,
                pass = effProxyPass
            ),
            enablePayload = p.enablePayload,
            enableSslSni = p.enableSslSni,
            enableRemoteProxy = p.enableRemoteProxy,
            enableTlsFragment = p.enableTlsFragment,
            enableIpv6 = p.enableIpv6,
            bypassLan = p.bypassLan,
            mtu = p.mtu,
            dnsMode = p.dnsMode,
            splitTunnelMode = p.splitTunnelMode,
            splitTunnelPackages = p.splitTunnelPackages,
            enablePacketInspector = p.enablePacketInspector,
            enableFirewall = p.enableFirewall,
            enableAdBlocklist = p.enableAdBlocklist,
            recordPcap = p.recordPcap,
            pcapOverIpEnabled = p.pcapOverIpEnabled,
            pcapOverIpPort = p.pcapOverIpPort,
            maskSensitiveLogs = p.isLocked || p.lockServer || p.lockProxy || p.lockSni
        )
    }

    fun saveLaunchConfigAndGetId(): String =
        AeroVpnLaunchStore.saveLaunchConfig(getApplication(), buildLaunchConfig())

    companion object {
        internal fun appendLogBounded(
            current: List<String>,
            line: String,
            maxSize: Int = 500
        ): List<String> {
            val combined = current + line
            return if (combined.size > maxSize) {
                combined.subList(combined.size - maxSize, combined.size)
            } else {
                combined
            }
        }

        internal fun syncEcosystemAndModeForServer(
            profile: AeroProfile,
            srv: AeroServer
        ): AeroProfile {
            return when {
                srv.protocol == "HYSTERIA2" -> profile.copy(
                    ecosystem = "UDP Y HYSTERIA",
                    connectionMode = "HYSTERIA2",
                    tunnelMethod = "SSL"
                )
                srv.protocol in listOf("VMESS", "VLESS", "TROJAN", "SHADOWSOCKS", "WIREGUARD", "XRAY_JSON") -> profile.copy(
                    ecosystem = "V2RAY & XRAY",
                    connectionMode = "V2RAY_XRAY",
                    tunnelMethod = if (srv.tls) "SSL" else "HTTP"
                )
                srv.protocol in listOf("HYSTERIA1", "SLOWUDP", "SSH_UDP") -> profile.copy(
                    ecosystem = "UDP Y HYSTERIA",
                    tunnelMethod = srv.recommendedMethod
                )
                srv.protocol == "SSH_SLOWDNS" -> profile.copy(
                    ecosystem = "SSH",
                    connectionMode = "SLOWDNS",
                    tunnelMethod = "SSH"
                )
                srv.protocol.startsWith("SSH") || srv.protocol == "NOOBZVPN" -> {
                    val mode = when {
                        srv.remoteProxyHost.isNotBlank() && srv.tls -> "SSH_SSL_PAYLOAD"
                        srv.remoteProxyHost.isNotBlank() -> "SSH_PROXY_PAYLOAD"
                        srv.tls || srv.protocol == "SSH_STUNNEL" -> "SSH_SSL"
                        srv.protocol == "SSH_WS" || srv.protocol == "NOOBZVPN" -> "SSH_PAYLOAD"
                        else -> "SSH_DIRECT"
                    }
                    profile.copy(
                        ecosystem = "SSH",
                        tunnelMethod = srv.recommendedMethod,
                        connectionMode = mode
                    )
                }
                else -> profile
            }
        }
    }
}
