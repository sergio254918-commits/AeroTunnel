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
import com.aerotunnel.app.data.VpnLaunchConfig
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
import kotlinx.coroutines.flow.updateAndGet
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
    val isInitializing: Boolean = false,
    val isImportedLocked: Boolean = false,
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
    @Volatile
    private var pendingArgExportPassword: String? = null

    private val _uiState = MutableStateFlow(AeroUiState(isInitializing = true))
    val uiState: StateFlow<AeroUiState> = _uiState.asStateFlow()

    init {
        viewModelScope.launch {
            AeroVpnService.vpnLogs.collect { vpnMsg ->
                addLog(vpnMsg)
            }
        }
        viewModelScope.launch {
            val loadedLocal = withContext(Dispatchers.IO) {
                loadInitialPersistedState()
            }
            AeroFirewallEngine.configure(
                firewallEnabled = loadedLocal.profile.enableFirewall,
                adBlocklistEnabled = loadedLocal.profile.enableAdBlocklist,
                newRules = loadedLocal.firewallRules
            )
            _uiState.update { cur ->
                val mergedLogs = (loadedLocal.initialLogs + cur.logs).takeLast(500)
                cur.copy(
                    isInitializing = false,
                    isImportedLocked = loadedLocal.isImportedLocked,
                    remoteServers = loadedLocal.remoteServers,
                    customServers = loadedLocal.customServers,
                    profile = loadedLocal.profile,
                    firewallRules = loadedLocal.firewallRules,
                    logs = mergedLogs
                )
            }

            val loadedRemote = AeroServerRepository.syncServersFromFirestore { msg -> addLog(msg) }
            if (loadedRemote.isNotEmpty()) {
                viewModelScope.launch(Dispatchers.IO) {
                    if (!prefs.saveCachedRemoteServers(loadedRemote)) {
                        addLog("[Seguridad] No se pudo cifrar caché local de nodos remotos en Keystore.")
                    }
                }
                _uiState.update { state ->
                    val previousId = state.servers.getOrNull(state.profile.serverIndex)?.id
                    val combined = (loadedRemote + state.customServers).distinctBy { it.id }
                    val newIndex = when {
                        combined.isEmpty() -> 0
                        previousId != null -> combined.indexOfFirst { it.id == previousId }
                            .takeIf { it >= 0 } ?: state.profile.serverIndex.coerceIn(0, combined.lastIndex)
                        else -> state.profile.serverIndex.coerceIn(0, combined.lastIndex)
                    }
                    state.copy(
                        remoteServers = loadedRemote,
                        profile = state.profile.copy(serverIndex = newIndex)
                    )
                }
            }
        }
        viewModelScope.launch {
            withContext(Dispatchers.IO) {
                AeroTrafficRepository.initAppResolver(getApplication())
            }
            refreshInstalledApps()
        }
    }

    private data class LoadedPersistedState(
        val remoteServers: List<AeroServer>,
        val customServers: List<AeroServer>,
        val profile: AeroProfile,
        val firewallRules: List<FirewallRule>,
        val isImportedLocked: Boolean,
        val initialLogs: List<String>
    )

    private fun loadInitialPersistedState(): LoadedPersistedState {
        val savedProfile = prefs.loadProfile()
        val cachedRemote = prefs.loadCachedRemoteServers()
        val custom = prefs.loadCustomServers()
        val rules = prefs.loadFirewallRules()
        val importedLocked = prefs.isImportedProfileLocked()
        val combined = (cachedRemote + custom).distinctBy { it.id }
        val boundedIndex = if (combined.isEmpty()) 0 else savedProfile.serverIndex.coerceIn(0, combined.lastIndex)
        val effectiveProfile = savedProfile.copy(serverIndex = boundedIndex)
        return LoadedPersistedState(
            remoteServers = cachedRemote,
            customServers = custom,
            profile = effectiveProfile,
            firewallRules = rules,
            isImportedLocked = importedLocked,
            initialLogs = listOf(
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
                if (!prefs.saveProfile(_uiState.value.profile)) {
                    addLog("[Seguridad] Error cifrando perfil con AndroidKeyStore.")
                }
            }
        } else {
            debouncePersistJob?.cancel()
            val snapshot = _uiState.value.profile
            viewModelScope.launch(Dispatchers.IO) {
                if (!prefs.saveProfile(snapshot)) {
                    addLog("[Seguridad] Error cifrando perfil con AndroidKeyStore.")
                }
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
                    val uidMappings = HashMap<String, Int>(apps.size)
                    val items = apps.filter { it.packageName != appCtx.packageName }
                        .map { info ->
                            val label = runCatching { pm.getApplicationLabel(info).toString() }
                                .getOrDefault(info.packageName)
                            uidMappings[info.packageName] = info.uid
                            InstalledAppItem(label = label, packageName = info.packageName, uid = info.uid)
                        }
                        .sortedBy { it.label.lowercase(Locale.getDefault()) }
                    AeroFirewallEngine.setPackageUidMappings(uidMappings)
                    items
                }.getOrDefault(emptyList())
            }
            _uiState.update { it.copy(installedApps = loaded) }
        }
    }

    fun selectServer(idx: Int): AeroServer? {
        val state = _uiState.value
        if (!canModifyServer(state.profile)) return null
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
        if (!canModifyServer(state.profile)) return null
        val combined = state.servers
        if (combined.isEmpty()) return null
        val nextIdx = (state.profile.serverIndex + 1) % combined.size
        return selectServer(nextIdx)
    }

    fun addCustomServer(newSrv: AeroServer): AeroServer {
        val safeSrv = newSrv.copy(allowInsecure = false)
        val nextState = _uiState.updateAndGet { state ->
            val updatedCustom = state.customServers + safeSrv
            val combined = (state.remoteServers + updatedCustom).distinctBy { it.id }
            val nextProfile = if (canModifyServer(state.profile)) {
                val nextIdx = combined.indexOfFirst { it.id == safeSrv.id }.coerceAtLeast(0)
                syncEcosystemAndModeForServer(state.profile.copy(serverIndex = nextIdx), safeSrv)
            } else {
                state.profile
            }
            state.copy(
                customServers = updatedCustom,
                showServerSelector = false,
                profile = nextProfile
            )
        }
        viewModelScope.launch(Dispatchers.IO) {
            if (!prefs.saveCustomServers(nextState.customServers) || !prefs.saveProfile(nextState.profile)) {
                addLog("[Seguridad] Error cifrando nodo personalizado con AndroidKeyStore.")
            }
        }
        return safeSrv
    }

    fun importBatchServers(newList: List<AeroServer>, selectFirst: Boolean = true) {
        if (newList.isEmpty()) return
        val hadInsecureRequest = newList.any { it.allowInsecure }
        val safeList = newList.map { it.copy(allowInsecure = false) }
        val nextState = _uiState.updateAndGet { state ->
            val existingMap = state.customServers.associateBy { it.id }.toMutableMap()
            safeList.forEach { existingMap[it.id] = it }
            val updatedCustom = existingMap.values.toList()
            val combined = (state.remoteServers + updatedCustom).distinctBy { it.id }
            val nextProfile = if (selectFirst && canModifyServer(state.profile)) {
                val first = safeList.first()
                val nextIdx = combined.indexOfFirst { it.id == first.id }.coerceAtLeast(0)
                syncEcosystemAndModeForServer(state.profile.copy(serverIndex = nextIdx), first)
            } else {
                state.profile
            }
            state.copy(
                customServers = updatedCustom,
                showServerSelector = false,
                profile = nextProfile
            )
        }
        viewModelScope.launch(Dispatchers.IO) {
            if (!prefs.saveCustomServers(nextState.customServers) || !prefs.saveProfile(nextState.profile)) {
                addLog("[Seguridad] Error cifrando nodos importados con AndroidKeyStore.")
            }
        }
        addLog("[Nodos] ${safeList.size} nodo(s) guardados en catálogo local [OK]")
        if (hadInsecureRequest) {
            addLog("[Seguridad] Nodo(s) con allowInsecure=true forzados a TLS estricto (allowInsecure=false).")
        }
    }

    fun deleteCustomServer(toDelete: AeroServer): Boolean {
        val currentState = _uiState.value
        if (!canModifyServer(currentState.profile)) return false
        val nextState = _uiState.updateAndGet { state ->
            val updatedCustom = state.customServers.filterNot { it.id == toDelete.id }
            val combined = (state.remoteServers + updatedCustom).distinctBy { it.id }
            val boundedIdx = if (combined.isEmpty()) 0 else state.profile.serverIndex.coerceIn(0, combined.lastIndex)
            val nextProfile = state.profile.copy(serverIndex = boundedIdx)
            state.copy(
                customServers = updatedCustom,
                profile = nextProfile
            )
        }
        viewModelScope.launch(Dispatchers.IO) {
            prefs.saveCustomServers(nextState.customServers)
            prefs.saveProfile(nextState.profile)
        }
        addLog("[Nodos] Nodo eliminado: ${toDelete.name}")
        return true
    }

    fun updatePayload(generated: String): Boolean {
        val state = _uiState.value
        if (!canModifyPayload(state.profile)) return false
        updateProfile { it.copy(payload = generated, enablePayload = true) }
        return true
    }

    fun updateProxyAndSni(
        pHost: String,
        pPort: Int,
        pUser: String,
        pPass: String,
        newSni: String
    ): Boolean {
        val current = _uiState.value.profile
        val allowProxy = canModifyProxy(current)
        val allowSni = canModifySni(current)
        if (!allowProxy && !allowSni) return false
        updateProfile { p ->
            p.copy(
                remoteProxyHost = if (allowProxy) pHost else p.remoteProxyHost,
                remoteProxyPort = if (allowProxy) pPort else p.remoteProxyPort,
                remoteProxyUser = if (allowProxy) pUser else p.remoteProxyUser,
                remoteProxyPass = if (allowProxy) pPass else p.remoteProxyPass,
                sniHost = if (allowSni) newSni else p.sniHost
            )
        }
        return true
    }

    fun applySniHost(newSni: String): Boolean {
        val state = _uiState.value
        if (!canModifySni(state.profile)) return false
        val canEditPayload = canModifyPayload(state.profile)
        updateProfile { cur ->
            val updatedPayload = if (canEditPayload) {
                if (cur.payload.contains("Host:", ignoreCase = true)) {
                    cur.payload.replace(
                        Regex("Host:\\s*[^\\r\\n\\[]+", RegexOption.IGNORE_CASE),
                        "Host: $newSni"
                    )
                } else {
                    "CONNECT [host_port] HTTP/1.1[crlf]\nHost: $newSni[crlf]\nConnection: Keep-Alive[crlf][crlf]"
                }
            } else {
                cur.payload
            }
            cur.copy(sniHost = newSni, payload = updatedPayload)
        }
        return true
    }

    fun applyCleanIp(cleanIp: String): Boolean {
        val state = _uiState.value
        if (!canModifyServer(state.profile)) return false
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
            val nextState = _uiState.updateAndGet { cur ->
                val updatedCustom = cur.customServers + cleanNode
                val combined = (cur.remoteServers + updatedCustom).distinctBy { it.id }
                val idx = combined.indexOfFirst { it.id == cleanNode.id }.coerceAtLeast(0)
                val nextProfile = cur.profile.copy(serverIndex = idx)
                cur.copy(customServers = updatedCustom, profile = nextProfile)
            }
            viewModelScope.launch(Dispatchers.IO) {
                prefs.saveCustomServers(nextState.customServers)
                prefs.saveProfile(nextState.profile)
            }
        }
        addLog("[Cazador de IP] Servidor activo actualizado a $cleanIp [OK]")
        return true
    }

    fun toggleLockProfile(locked: Boolean): Boolean {
        val state = _uiState.value
        if (isProfileLockReadOnly(state.profile, state.isImportedLocked)) return false
        updateProfile { p -> p.copy(isLocked = locked) }
        return true
    }

    fun toggleGranularLock(lockField: String, enabled: Boolean): Boolean {
        val state = _uiState.value
        if (isProfileLockReadOnly(state.profile, state.isImportedLocked)) return false
        updateProfile { p ->
            when (lockField) {
                "payload" -> p.copy(lockPayload = enabled)
                "server" -> p.copy(lockServer = enabled)
                "proxy" -> p.copy(lockProxy = enabled)
                "sni" -> p.copy(lockSni = enabled)
                else -> p
            }
        }
        return true
    }

    fun updateExpiryDate(exp: String): Boolean {
        val state = _uiState.value
        if (isProfileLockReadOnly(state.profile, state.isImportedLocked)) return false
        updateProfile(debounced = true) { p -> p.copy(expiryDate = exp) }
        return true
    }

    fun updateAuthorNote(note: String): Boolean {
        val state = _uiState.value
        if (isProfileLockReadOnly(state.profile, state.isImportedLocked)) return false
        updateProfile(debounced = true) { p -> p.copy(authorNote = note) }
        return true
    }

    fun applyImportedProfile(imported: AeroProfile, sourceLabel: String): Boolean {
        if (imported.isExpired()) {
            addLog("[Perfil .arg] Rechazado: el perfil expiró el ${imported.expiryDate}")
            return false
        }
        val importedHasLock = imported.hasAnyLock()
        val emb = imported.embeddedServer?.copy(allowInsecure = false)
        val nextState = _uiState.updateAndGet { state ->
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
            state.copy(
                isImportedLocked = importedHasLock,
                customServers = updatedCustom,
                profile = nextProfile
            )
        }
        AeroFirewallEngine.configure(
            nextState.profile.enableFirewall,
            nextState.profile.enableAdBlocklist,
            nextState.firewallRules
        )
        viewModelScope.launch(Dispatchers.IO) {
            if (emb != null) {
                prefs.saveCustomServers(nextState.customServers)
            }
            prefs.setImportedProfileLocked(importedHasLock)
            prefs.saveProfile(nextState.profile)
        }
        addLog("[Perfil .arg] Importado ($sourceLabel: ${imported.ecosystem} / ${imported.connectionMode}) [OK]")
        if (imported.authorNote.isNotBlank()) {
            addLog("[Nota del autor] ${imported.authorNote}")
        }
        if (imported.embeddedServer?.allowInsecure == true) {
            addLog("[Seguridad] El nodo del perfil solicitaba allowInsecure=true; forzado a TLS estricto (allowInsecure=false).")
        }
        return true
    }

    fun resetLockedProfile() {
        var customChanged = false
        val nextState = _uiState.updateAndGet { state ->
            val lockedServerId = if (state.profile.isLocked || state.profile.lockServer) {
                state.activeServer?.id
            } else {
                null
            }
            val updatedCustom = if (lockedServerId != null && lockedServerId in state.customServerIds) {
                customChanged = true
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
            state.copy(
                isImportedLocked = false,
                customServers = updatedCustom,
                profile = nextProfile
            )
        }
        viewModelScope.launch(Dispatchers.IO) {
            if (customChanged) {
                prefs.saveCustomServers(nextState.customServers)
            }
            prefs.resetProfileToDefaults()
            prefs.saveProfile(nextState.profile)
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
        val nextState = _uiState.updateAndGet { state ->
            val next = state.firewallRules.map {
                if (it.id == ruleId) it.copy(enabled = !it.enabled) else it
            }
            state.copy(firewallRules = next)
        }
        AeroFirewallEngine.configure(
            nextState.profile.enableFirewall,
            nextState.profile.enableAdBlocklist,
            nextState.firewallRules
        )
        viewModelScope.launch(Dispatchers.IO) { prefs.saveFirewallRules(nextState.firewallRules) }
    }

    fun deleteFirewallRule(ruleId: String) {
        val nextState = _uiState.updateAndGet { state ->
            val next = state.firewallRules.filterNot { it.id == ruleId }
            state.copy(firewallRules = next)
        }
        AeroFirewallEngine.configure(
            nextState.profile.enableFirewall,
            nextState.profile.enableAdBlocklist,
            nextState.firewallRules
        )
        viewModelScope.launch(Dispatchers.IO) { prefs.saveFirewallRules(nextState.firewallRules) }
    }

    fun clearKnownSshHosts() {
        viewModelScope.launch(Dispatchers.IO) {
            prefs.clearAll()
        }
        addLog("[SSH TOFU] Huellas de servidores conocidas borradas [OK]")
    }

    fun setPendingArgExportPassword(password: String?) {
        pendingArgExportPassword = password
    }

    fun consumePendingArgExportPassword(): String {
        val pwd = pendingArgExportPassword ?: ""
        pendingArgExportPassword = null
        return pwd
    }

    fun buildExportArgJson(exportPassword: String = ""): String {
        val state = _uiState.value
        return state.profile.copy(embeddedServer = state.activeServer).toArgJson(exportPassword = exportPassword)
    }

    fun exportCurrentProfileArg(exportPassword: String = ""): Pair<File, String> {
        val state = _uiState.value
        val profileWithServer = state.profile.copy(embeddedServer = state.activeServer)
        val payload = profileWithServer.toArgJson(exportPassword = exportPassword)
        val file = prefs.writeExportedArgRaw(payload)
        return file to payload
    }

    fun readLocalArgRaw(): String? =
        runCatching { prefs.readExportedArgRaw() }.getOrNull()

    fun tryReadLocalArgFallback(importPassword: String = ""): AeroProfile? =
        runCatching { prefs.readExportedArgFile(importPassword = importPassword) }.getOrNull()

    fun toggleRecordPcap(enabled: Boolean, isVpnConnected: Boolean): Boolean {
        updateProfile { it.copy(recordPcap = enabled) }
        if (isVpnConnected) {
            if (enabled) {
                val ctx: Context = getApplication()
                val capturesDir = File(ctx.filesDir, "captures").apply { mkdirs() }
                val pcapFile = File(capturesDir, "aerotunnel_capture.pcap")
                runCatching {
                    ctx.getExternalFilesDir(null)?.let { File(it, "aerotunnel_capture.pcap") }
                        ?.takeIf { it.exists() }?.delete()
                }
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
        return AeroVpnLaunchStore.buildLaunchConfig(state.profile, state.activeServer)
    }

    fun saveLaunchConfigAndGetId(): String? {
        val launchId = AeroVpnLaunchStore.saveLaunchConfig(getApplication(), buildLaunchConfig())
        if (launchId == null) {
            addLog("[Seguridad] Error al cifrar la configuración de lanzamiento VPN en AndroidKeyStore.")
        }
        return launchId
    }

    companion object {
        internal fun isProfileLockReadOnly(profile: AeroProfile, isImportedLocked: Boolean): Boolean =
            isImportedLocked

        internal fun canModifyServer(profile: AeroProfile): Boolean =
            !(profile.isLocked || profile.lockServer)

        internal fun canModifyPayload(profile: AeroProfile): Boolean =
            !(profile.isLocked || profile.lockPayload)

        internal fun canModifyProxy(profile: AeroProfile): Boolean =
            !(profile.isLocked || profile.lockProxy)

        internal fun canModifySni(profile: AeroProfile): Boolean =
            !(profile.isLocked || profile.lockSni)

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
