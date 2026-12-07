package com.aerotunnel.app

import android.Manifest
import android.app.Activity
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.PersistableBundle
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
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalInspectionMode
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.viewmodel.compose.viewModel
import com.aerotunnel.app.data.AeroProfile
import com.aerotunnel.app.data.AeroServer
import com.aerotunnel.app.data.FirewallRule
import com.aerotunnel.app.data.FirewallRuleType
import com.aerotunnel.app.inspector.AeroFirewallEngine
import com.aerotunnel.app.inspector.AeroHarWriter
import com.aerotunnel.app.inspector.AeroPcapOverIpServer
import com.aerotunnel.app.inspector.AeroPcapWriter
import com.aerotunnel.app.inspector.AeroTrafficRepository
import com.aerotunnel.app.ui.AeroMainViewModel
import com.aerotunnel.app.ui.AeroSubScreen
import com.aerotunnel.app.ui.AeroUiState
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
    val isPreview = LocalInspectionMode.current
    if (isPreview) {
        val previewState = remember { AeroUiState() }
        AeroTunnelAppContent(
            uiState = previewState,
            vm = null
        )
        return
    }
    val vm: AeroMainViewModel = viewModel()
    val uiState by vm.uiState.collectAsState()
    AeroTunnelAppContent(
        uiState = uiState,
        vm = vm
    )
}

@Composable
private fun AeroTunnelAppContent(
    uiState: AeroUiState,
    vm: AeroMainViewModel?
) {
    val context = LocalContext.current
    val isPreview = LocalInspectionMode.current
    val scope = rememberCoroutineScope()
    val profile = uiState.profile
    var pendingExportAction by remember { mutableStateOf<String?>(null) }
    var pendingImportRaw by remember { mutableStateOf<Pair<String, String>?>(null) }
    var argCryptoBusy by remember { mutableStateOf(false) }

    BackHandler(enabled = uiState.activeSubScreen != AeroSubScreen.NONE) {
        vm?.setSubScreen(AeroSubScreen.NONE)
    }

    val notificationPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission()
    ) { granted ->
        if (!granted) {
            vm?.addLog("[Sistema] Permiso de notificaciones denegado (la VPN seguirá operando).")
        }
    }

    LaunchedEffect(Unit) {
        if (!isPreview && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
    }

    fun launchVpnServiceConnect() {
        val currentVm = vm ?: return
        scope.launch {
            val launchId = withContext(Dispatchers.IO) {
                currentVm.saveLaunchConfigAndGetId()
            }
            if (launchId == null) {
                Toast.makeText(
                    context,
                    "Error de seguridad: AndroidKeyStore no pudo cifrar el perfil",
                    Toast.LENGTH_LONG
                ).show()
                return@launch
            }
            val intent = Intent(context, AeroVpnService::class.java).apply {
                action = AeroVpnService.ACTION_CONNECT
                putExtra(AeroVpnService.EXTRA_LAUNCH_ID, launchId)
            }
            context.startForegroundService(intent)
        }
    }

    fun reconnectIfActive(reason: String) {
        val status = AeroVpnService.vpnState.value
        if (status.isConnected || status.isConnecting) {
            vm?.addLog("Aplicando $reason en el túnel activo...")
            launchVpnServiceConnect()
        }
    }

    fun stopVpnService() {
        val intent = Intent(context, AeroVpnService::class.java).apply {
            action = AeroVpnService.ACTION_DISCONNECT
        }
        context.startService(intent)
    }

    fun openPayloadEditor() {
        if (profile.isLocked || profile.lockPayload) {
            Toast.makeText(
                context,
                "Payload bloqueado por el autor (importa otro perfil o restablece en Ajustes → Perfiles .ARG)",
                Toast.LENGTH_SHORT
            ).show()
        } else {
            vm?.setSubScreen(AeroSubScreen.PAYLOAD_GENERATOR)
        }
    }

    fun handleImportedProfile(imported: AeroProfile, sourceLabel: String, rawSource: String = "") {
        val applied = vm?.applyImportedProfile(imported, sourceLabel) ?: false
        if (!applied) {
            Toast.makeText(context, "Perfil .arg expirado (${imported.expiryDate})", Toast.LENGTH_LONG).show()
            return
        }
        if (rawSource.isNotBlank() && AeroProfile.isLegacyLockedArg(rawSource)) {
            vm?.addLog("[Perfil .arg] Formato legacy V4/V5 importado; re-exporta con contraseña (V6 PBKDF2).")
        }
        Toast.makeText(context, "Perfil .arg importado con éxito", Toast.LENGTH_SHORT).show()
        reconnectIfActive("perfil .arg importado")
    }

    fun copyArgToClipboard(jsonPayload: String) {
        val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val clip = ClipData.newPlainText("AeroTunnel .arg", jsonPayload).apply {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                description.extras = PersistableBundle().apply {
                    putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
                }
            }
        }
        clipboard.setPrimaryClip(clip)
    }

    val vpnPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            vm?.addLog("Permiso de VPN concedido por Android [OK]")
            launchVpnServiceConnect()
        } else {
            vm?.addLog("Permiso de VPN cancelado por el usuario.")
        }
    }

    val exportArgFileLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri ->
        val currentVm = vm
        val exportPwd = currentVm?.consumePendingArgExportPassword().orEmpty()
        if (uri != null && currentVm != null) {
            scope.launch {
                val savedOk = withContext(Dispatchers.IO) {
                    runCatching {
                        val payloadJson = currentVm.buildExportArgJson(exportPassword = exportPwd)
                        context.contentResolver.openOutputStream(uri)?.use { stream ->
                            stream.write(payloadJson.toByteArray(Charsets.UTF_8))
                        } != null
                    }.getOrDefault(false)
                }
                if (savedOk) {
                    currentVm.addLog("[Perfil .arg] Archivo exportado en almacenamiento del dispositivo [OK]")
                    Toast.makeText(context, "Archivo .arg guardado", Toast.LENGTH_SHORT).show()
                } else {
                    Toast.makeText(context, "No se pudo guardar el archivo .arg", Toast.LENGTH_SHORT).show()
                }
            }
        }
    }

    val importArgFileLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            scope.launch {
                val raw = withContext(Dispatchers.IO) {
                    runCatching {
                        context.contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText() }
                    }.getOrNull()
                }
                if (raw != null && AeroProfile.isPasswordProtectedArg(raw)) {
                    pendingImportRaw = raw to "archivo"
                } else {
                    val imported = withContext(Dispatchers.IO) {
                        raw?.let { AeroProfile.fromArgJson(it) }
                    }
                    if (imported != null) {
                        handleImportedProfile(imported, "archivo", raw.orEmpty())
                    } else {
                        Toast.makeText(context, "El archivo seleccionado no es un perfil .arg válido", Toast.LENGTH_SHORT).show()
                    }
                }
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
                    vm?.addLog("[PCAP] Exportado .pcap ($copied bytes) [OK]")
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
                val entries = AeroTrafficRepository.httpEntries.value
                val appVersion = runCatching {
                    context.packageManager.getPackageInfo(context.packageName, 0).versionName
                }.getOrNull().orEmpty().ifBlank { "1.1.0" }
                val harText = AeroHarWriter.toHarJson(entries, appVersion)
                val ok = withContext(Dispatchers.IO) {
                    runCatching {
                        context.contentResolver.openOutputStream(uri)?.use { out ->
                            out.write(harText.toByteArray(Charsets.UTF_8))
                            out.flush()
                        } != null
                    }.getOrDefault(false)
                }
                if (ok) {
                    vm?.addLog("[HAR] Exportado registro HTTP (${entries.size} entradas) [OK]")
                    Toast.makeText(context, "Archivo .har guardado", Toast.LENGTH_SHORT).show()
                } else {
                    Toast.makeText(context, "No se pudo exportar archivo .har", Toast.LENGTH_SHORT).show()
                }
            }
        }
    }

    val topTitleOverride: String? = when {
        uiState.activeSubScreen == AeroSubScreen.PAYLOAD_GENERATOR -> null
        uiState.activeSubScreen == AeroSubScreen.ECOSYSTEMS -> null
        uiState.selectedTab == AeroTab.MONITOR -> "MONITOR DE TRÁFICO"
        uiState.selectedTab == AeroTab.LOGS -> "PANTALLA DE LOGS"
        uiState.selectedTab == AeroTab.HERRAMIENTAS -> "HERRAMIENTAS"
        uiState.selectedTab == AeroTab.AJUSTES -> "AJUSTES"
        else -> null
    }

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
                    onMenuClick = { vm?.toggleEcosystemsMenu() },
                    onSettingsClick = { vm?.selectTab(AeroTab.AJUSTES) }
                )

                Spacer(modifier = Modifier.height(8.dp))

                val contentModifier = Modifier.weight(1f)

                when (uiState.activeSubScreen) {
                    AeroSubScreen.PAYLOAD_GENERATOR -> {
                        PayloadGeneratorScreen(
                            initialHost = profile.sniHost,
                            currentPayload = profile.payload,
                            onGeneratePayload = { generated ->
                                val applied = vm?.updatePayload(generated) ?: false
                                if (applied) {
                                    vm?.addLog("Payload generado y guardado [OK]")
                                    vm?.selectTab(AeroTab.INICIO)
                                    reconnectIfActive("nuevo payload")
                                } else {
                                    Toast.makeText(context, "Payload bloqueado por el autor", Toast.LENGTH_SHORT).show()
                                }
                            },
                            onBack = { vm?.setSubScreen(AeroSubScreen.NONE) },
                            modifier = contentModifier
                        )
                    }

                    AeroSubScreen.ECOSYSTEMS -> {
                        EcosystemsScreen(
                            activeEcosystem = profile.ecosystem,
                            onSelectEcosystem = { chosen ->
                                val nextMode = when {
                                    chosen == "LOCAL_INSPECTOR" -> "LOCAL_INSPECTOR"
                                    chosen == "V2RAY & XRAY" -> "V2RAY_XRAY"
                                    chosen == "UDP Y HYSTERIA" -> "HYSTERIA2"
                                    chosen == "SSH" && profile.connectionMode in listOf("LOCAL_INSPECTOR", "V2RAY_XRAY", "HYSTERIA2") -> "SSH_DIRECT"
                                    else -> profile.connectionMode
                                }
                                vm?.updateProfile {
                                    it.copy(
                                        ecosystem = chosen,
                                        connectionMode = nextMode,
                                        enablePacketInspector = if (chosen == "LOCAL_INSPECTOR") true else it.enablePacketInspector
                                    )
                                }
                                vm?.addLog("Ecosistema guardado: $chosen ($nextMode) [OK]")
                                vm?.selectTab(AeroTab.INICIO)
                                reconnectIfActive("ecosistema $chosen")
                            },
                            modifier = contentModifier
                        )
                    }

                    AeroSubScreen.NONE -> {
                        when (uiState.selectedTab) {
                            AeroTab.INICIO -> {
                                HomeTabContent(
                                    profile = profile,
                                    activeServer = uiState.activeServer,
                                    servers = uiState.servers,
                                    onToggleConnect = {
                                        val status = AeroVpnService.vpnState.value
                                        if (status.isConnected || status.isConnecting) {
                                            stopVpnService()
                                        } else if (profile.isExpired()) {
                                            val msg = "[Perfil .arg] Conexión bloqueada: el perfil expiró el ${profile.expiryDate}"
                                            vm?.addLog(msg)
                                            Toast.makeText(context, msg, Toast.LENGTH_LONG).show()
                                        } else if (uiState.activeServer == null && profile.connectionMode != "LOCAL_INSPECTOR") {
                                            Toast.makeText(
                                                context,
                                                "Agrega o importa un nodo primero (o usa Monitor PCAP)",
                                                Toast.LENGTH_SHORT
                                            ).show()
                                            vm?.setShowServerSelector(true)
                                        } else {
                                            val prepareResult = runCatching {
                                                VpnService.prepare(context)
                                            }
                                            if (prepareResult.isFailure) {
                                                val msg = "✗ El sistema bloqueó VpnService.prepare: ${prepareResult.exceptionOrNull()?.message ?: "no disponible"}"
                                                vm?.addLog(msg)
                                                Toast.makeText(context, msg, Toast.LENGTH_LONG).show()
                                            } else {
                                                val prepareIntent = prepareResult.getOrNull()
                                                if (prepareIntent != null) {
                                                    vm?.addLog("Solicitando autorización VpnService del sistema...")
                                                    vpnPermissionLauncher.launch(prepareIntent)
                                                } else {
                                                    launchVpnServiceConnect()
                                                }
                                            }
                                        }
                                    },
                                    onCycleServer = {
                                        if (profile.isLocked || profile.lockServer) {
                                            Toast.makeText(context, "Servidor bloqueado por el autor", Toast.LENGTH_SHORT).show()
                                        } else if (uiState.servers.isEmpty()) {
                                            vm?.setShowServerSelector(true)
                                        } else {
                                            val nextSrv = vm?.cycleServer()
                                            if (nextSrv != null) {
                                                val srvLabel = "${nextSrv.name} (${nextSrv.host}:${nextSrv.port})"
                                                vm.addLog("Servidor seleccionado: $srvLabel [OK]")
                                                reconnectIfActive("cambio de servidor")
                                            }
                                        }
                                    },
                                    onOpenServerSelector = {
                                        if (profile.isLocked || profile.lockServer) {
                                            Toast.makeText(context, "Servidor bloqueado por el autor", Toast.LENGTH_SHORT).show()
                                        } else {
                                            vm?.setShowServerSelector(true)
                                        }
                                    },
                                    onSelectTunnelMethod = { method ->
                                        vm?.updateProfile { it.copy(tunnelMethod = method) }
                                        vm?.addLog("Método de túnel guardado: $method [OK]")
                                        reconnectIfActive("método $method")
                                    },
                                    onSelectConnectionMode = { mode ->
                                        vm?.updateProfile { cur ->
                                            when (mode) {
                                                "LOCAL_INSPECTOR" -> cur.copy(
                                                    connectionMode = mode,
                                                    ecosystem = "LOCAL_INSPECTOR",
                                                    enablePacketInspector = true
                                                )
                                                "V2RAY_XRAY" -> cur.copy(connectionMode = mode, ecosystem = "V2RAY & XRAY")
                                                "HYSTERIA2" -> cur.copy(connectionMode = mode, ecosystem = "UDP Y HYSTERIA")
                                                "DIRECT_FRAGMENT" -> cur.copy(
                                                    connectionMode = mode,
                                                    ecosystem = "SSH",
                                                    enableTlsFragment = true
                                                )
                                                "SSH_PAYLOAD" -> cur.copy(
                                                    connectionMode = mode,
                                                    ecosystem = "SSH",
                                                    enablePayload = true,
                                                    tunnelMethod = "HTTP"
                                                )
                                                "SSH_PROXY_PAYLOAD" -> cur.copy(
                                                    connectionMode = mode,
                                                    ecosystem = "SSH",
                                                    enablePayload = true,
                                                    enableRemoteProxy = true,
                                                    tunnelMethod = "HTTP"
                                                )
                                                "SSH_SSL" -> cur.copy(
                                                    connectionMode = mode,
                                                    ecosystem = "SSH",
                                                    enableSslSni = true,
                                                    tunnelMethod = "SSL"
                                                )
                                                "SSH_SSL_PAYLOAD" -> cur.copy(
                                                    connectionMode = mode,
                                                    ecosystem = "SSH",
                                                    enablePayload = true,
                                                    enableSslSni = true,
                                                    tunnelMethod = "SSL"
                                                )
                                                else -> cur.copy(
                                                    connectionMode = mode,
                                                    ecosystem = "SSH",
                                                    tunnelMethod = "SSH"
                                                )
                                            }
                                        }
                                        vm?.addLog("Modo de conexión: $mode [OK]")
                                        reconnectIfActive("modo $mode")
                                    },
                                    onToggleQuickFlag = { flag, state ->
                                        vm?.updateProfile { cur ->
                                            when (flag) {
                                                "payload" -> cur.copy(enablePayload = state)
                                                "ssl" -> cur.copy(enableSslSni = state)
                                                "proxy" -> cur.copy(enableRemoteProxy = state)
                                                "inspector" -> cur.copy(enablePacketInspector = state)
                                                "firewall" -> {
                                                    AeroFirewallEngine.configure(state, cur.enableAdBlocklist, uiState.firewallRules)
                                                    cur.copy(enableFirewall = state)
                                                }
                                                else -> cur
                                            }
                                        }
                                        vm?.addLog("Ajuste rápido $flag = ${if (state) "ON" else "OFF"}")
                                        reconnectIfActive("ajuste $flag")
                                    },
                                    onUpdateProxyAndSni = { pHost, pPort, pUser, pPass, newSni ->
                                        val applied = vm?.updateProxyAndSni(pHost, pPort, pUser, pPass, newSni) ?: false
                                        if (applied) {
                                            val proxySummary = if (profile.isLocked || profile.lockProxy) "🔒" else "$pHost:$pPort"
                                            val sniSummary = if (profile.isLocked || profile.lockSni) "🔒" else newSni
                                            vm?.addLog("[Proxy/SNI] Actualizado ($proxySummary • SNI=$sniSummary) [OK]")
                                            Toast.makeText(context, "Proxy/SNI aplicado", Toast.LENGTH_SHORT).show()
                                            reconnectIfActive("Proxy/SNI")
                                        } else {
                                            Toast.makeText(context, "Proxy y SNI bloqueados por el autor", Toast.LENGTH_SHORT).show()
                                        }
                                    },
                                    onOpenMonitorTab = { vm?.selectTab(AeroTab.MONITOR) },
                                    onOpenLogs = { vm?.selectTab(AeroTab.LOGS) },
                                    onOpenPayloadGenerator = { openPayloadEditor() },
                                    modifier = contentModifier
                                )
                            }

                            AeroTab.MONITOR -> {
                                MonitorTabContent(
                                    firewallEnabled = profile.enableFirewall,
                                    adBlockEnabled = profile.enableAdBlocklist,
                                    firewallRules = uiState.firewallRules,
                                    recordPcap = profile.recordPcap,
                                    pcapOverIpEnabled = profile.pcapOverIpEnabled,
                                    pcapOverIpPort = profile.pcapOverIpPort,
                                    installedApps = uiState.installedApps,
                                    onToggleFirewall = { enabled ->
                                        vm?.updateProfile { it.copy(enableFirewall = enabled) }
                                        AeroFirewallEngine.configure(enabled, profile.enableAdBlocklist, uiState.firewallRules)
                                        vm?.addLog("[Firewall] ${if (enabled) "ACTIVO" else "DESACTIVADO"}")
                                        reconnectIfActive("Firewall")
                                    },
                                    onToggleAdBlock = { enabled ->
                                        vm?.updateProfile { it.copy(enableAdBlocklist = enabled) }
                                        AeroFirewallEngine.configure(profile.enableFirewall, enabled, uiState.firewallRules)
                                        vm?.addLog("[AdBlock] ${if (enabled) "ACTIVO" else "DESACTIVADO"}")
                                        reconnectIfActive("AdBlock")
                                    },
                                    onAddFirewallRule = { type, value, note ->
                                        val added = vm?.addOrUpdateFirewallRule(type, value, note) ?: false
                                        if (!added) {
                                            if (value.isNotBlank()) {
                                                Toast.makeText(context, "Ya existe regla para ${value.trim()}", Toast.LENGTH_SHORT).show()
                                            }
                                        } else {
                                            val st = AeroVpnService.vpnState.value
                                            if ((st.isConnected || st.isConnecting) && !st.tapBridgeActive) {
                                                reconnectIfActive("nueva regla Firewall")
                                            }
                                        }
                                    },
                                    onToggleFirewallRule = { ruleId -> vm?.toggleFirewallRule(ruleId) },
                                    onDeleteFirewallRule = { ruleId -> vm?.deleteFirewallRule(ruleId) },
                                    onToggleRecordPcap = { enabled ->
                                        val isConn = AeroVpnService.vpnState.value.isConnected
                                        val needReconnect = vm?.toggleRecordPcap(enabled, isConn) ?: false
                                        if (needReconnect) {
                                            reconnectIfActive("grabación PCAP")
                                        }
                                    },
                                    onTogglePcapOverIp = { enabled ->
                                        val isConn = AeroVpnService.vpnState.value.isConnected
                                        val needReconnect = vm?.togglePcapOverIp(enabled, isConn) ?: false
                                        if (needReconnect) {
                                            reconnectIfActive("PCAP-over-IP")
                                        }
                                    },
                                    onUpdatePcapOverIpPort = { newPort ->
                                        val isConn = AeroVpnService.vpnState.value.isConnected
                                        vm?.updatePcapOverIpPort(newPort, isConn)
                                    },
                                    onExportPcap = {
                                        exportPcapLauncher.launch("aerotunnel_capture.pcap")
                                    },
                                    onExportHar = {
                                        if (AeroTrafficRepository.httpEntries.value.isEmpty()) {
                                            Toast.makeText(context, "No hay peticiones HTTP capturadas aún", Toast.LENGTH_SHORT).show()
                                        } else {
                                            exportHarLauncher.launch("aerotunnel_http.har")
                                        }
                                    },
                                    onClearCapture = {
                                        AeroTrafficRepository.clearAll()
                                        AeroPcapWriter.clearCapture()
                                        vm?.addLog("[Monitor] Captura y métricas limpiadas [OK]")
                                    },
                                    onRefreshApps = {
                                        vm?.refreshInstalledApps()
                                    },
                                    modifier = contentModifier
                                )
                            }

                            AeroTab.LOGS -> {
                                LogsScreen(
                                    logs = uiState.logs,
                                    onClearLogs = { vm?.clearLogs() },
                                    modifier = contentModifier
                                )
                            }

                            AeroTab.HERRAMIENTAS -> {
                                ToolsScreen(
                                    activeDnsPrimary = profile.dnsPrimary,
                                    activeDnsSecondary = profile.dnsSecondary,
                                    activeDnsMode = profile.dnsMode,
                                    activeProxyPort = profile.proxyPort,
                                    onOpenPayloadGenerator = { openPayloadEditor() },
                                    onToolLog = { line -> vm?.addLog(line) },
                                    onApplyCleanIp = { cleanIp ->
                                        val applied = vm?.applyCleanIp(cleanIp) ?: false
                                        if (applied) {
                                            reconnectIfActive("IP limpia $cleanIp")
                                        } else {
                                            Toast.makeText(context, "Servidor bloqueado por el autor (.arg)", Toast.LENGTH_SHORT).show()
                                        }
                                    },
                                    onApplySniHost = { newSni ->
                                        val applied = vm?.applySniHost(newSni) ?: false
                                        if (applied) {
                                            val sniLog = if (profile.isLocked || profile.lockSni) "🔒" else newSni
                                            vm?.addLog("[Escáner SNI] SNI aplicado: $sniLog [OK]")
                                            reconnectIfActive("SNI $sniLog")
                                        } else {
                                            Toast.makeText(context, "SNI bloqueado por el autor (.arg)", Toast.LENGTH_SHORT).show()
                                        }
                                    },
                                    onApplyDns = { primary, secondary ->
                                        vm?.updateProfile {
                                            it.copy(dnsPrimary = primary, dnsSecondary = secondary, customDns = true)
                                        }
                                        vm?.addLog("[Cambiador DNS] DNS activo configurado: $primary / $secondary (${profile.dnsMode}) [OK]")
                                        reconnectIfActive("DNS $primary")
                                    },
                                    onChangeDnsMode = { mode ->
                                        vm?.updateProfile { it.copy(dnsMode = mode) }
                                    },
                                    onImportServers = { importedList ->
                                        val hadInsecure = importedList.any { it.allowInsecure }
                                        vm?.importBatchServers(importedList, selectFirst = true)
                                        if (hadInsecure) {
                                            Toast.makeText(
                                                context,
                                                "Aviso: nodos con allowInsecure fueron forzados a TLS estricto",
                                                Toast.LENGTH_LONG
                                            ).show()
                                        }
                                        reconnectIfActive("nodos importados")
                                    },
                                    modifier = contentModifier
                                )
                            }

                            AeroTab.AJUSTES -> {
                                SettingsScreen(
                                    activeEcosystem = profile.ecosystem,
                                    autoReconnect = profile.autoReconnect,
                                    customDns = profile.customDns,
                                    udpForwarding = profile.udpForwarding,
                                    wakeLock = profile.wakeLock,
                                    dnsPrimary = profile.dnsPrimary,
                                    dnsSecondary = profile.dnsSecondary,
                                    isLocked = profile.isLocked,
                                    isImportedLocked = uiState.isImportedLocked,
                                    lockPayload = profile.lockPayload,
                                    lockServer = profile.lockServer,
                                    lockProxy = profile.lockProxy,
                                    lockSni = profile.lockSni,
                                    expiryDate = profile.expiryDate,
                                    authorNote = profile.authorNote,
                                    bypassLan = profile.bypassLan,
                                    enableIpv6 = profile.enableIpv6,
                                    enableTlsFragment = profile.enableTlsFragment,
                                    dnsMode = profile.dnsMode,
                                    mtu = profile.mtu,
                                    splitTunnelMode = profile.splitTunnelMode,
                                    splitTunnelPackages = profile.splitTunnelPackages,
                                    installedApps = uiState.installedApps,
                                    onToggleAutoReconnect = {
                                        vm?.updateProfile { p -> p.copy(autoReconnect = it) }
                                        vm?.addLog("Auto-Reconexión: ${if (it) "ACTIVA" else "INACTIVA"}")
                                        reconnectIfActive("auto-reconexión")
                                    },
                                    onToggleCustomDns = {
                                        vm?.updateProfile { p -> p.copy(customDns = it) }
                                        vm?.addLog("DNS Cloud Aero (${profile.dnsPrimary}): ${if (it) "ACTIVO" else "INACTIVO"}")
                                        reconnectIfActive("ajuste DNS")
                                    },
                                    onToggleUdpForwarding = {
                                        vm?.updateProfile { p -> p.copy(udpForwarding = it) }
                                        vm?.addLog("Reenvío UDP: ${if (it) "ACTIVO" else "INACTIVO"}")
                                        reconnectIfActive("reenvío UDP")
                                    },
                                    onToggleWakeLock = {
                                        vm?.updateProfile { p -> p.copy(wakeLock = it) }
                                        vm?.addLog("CPU WakeLock: ${if (it) "ACTIVO" else "INACTIVO"}")
                                        reconnectIfActive("WakeLock")
                                    },
                                    onToggleBypassLan = {
                                        vm?.updateProfile { p -> p.copy(bypassLan = it) }
                                        reconnectIfActive("Bypass LAN")
                                    },
                                    onToggleIpv6 = {
                                        vm?.updateProfile { p -> p.copy(enableIpv6 = it) }
                                        reconnectIfActive("IPv6")
                                    },
                                    onToggleTlsFragment = {
                                        vm?.updateProfile { p -> p.copy(enableTlsFragment = it) }
                                        reconnectIfActive("Fragmentación TLS")
                                    },
                                    onChangeDnsMode = { mode ->
                                        vm?.updateProfile { p -> p.copy(dnsMode = mode) }
                                        vm?.addLog("[DNS] Modo cambiado a $mode [OK]")
                                        reconnectIfActive("DNS $mode")
                                    },
                                    onChangeMtu = { newMtu ->
                                        vm?.updateProfile { p -> p.copy(mtu = newMtu) }
                                        vm?.addLog("[TUN] MTU configurado a $newMtu [OK]")
                                        reconnectIfActive("MTU $newMtu")
                                    },
                                    onChangeSplitTunnelMode = { mode ->
                                        vm?.updateProfile { p -> p.copy(splitTunnelMode = mode) }
                                        vm?.addLog("[Split Tunnel] Modo: $mode")
                                        reconnectIfActive("Split Tunneling")
                                    },
                                    onToggleSplitTunnelPackage = { pkg ->
                                        vm?.updateProfile { p ->
                                            val next = if (pkg in p.splitTunnelPackages) {
                                                p.splitTunnelPackages - pkg
                                            } else {
                                                p.splitTunnelPackages + pkg
                                            }
                                            p.copy(splitTunnelPackages = next)
                                        }
                                    },
                                    onRefreshApps = { vm?.refreshInstalledApps() },
                                    onToggleLockProfile = {
                                        if (vm?.toggleLockProfile(it) == true) {
                                            vm.addLog("[Perfil .arg v6] Bloqueo AES-256-GCM: ${if (it) "ACTIVO" else "DESACTIVADO"}")
                                        }
                                    },
                                    onToggleGranularLock = { lockField, state ->
                                        vm?.toggleGranularLock(lockField, state)
                                    },
                                    onExpiryDateChange = { exp ->
                                        vm?.updateExpiryDate(exp)
                                    },
                                    onAuthorNoteChange = { note ->
                                        vm?.updateAuthorNote(note)
                                    },
                                    onExportArg = {
                                        val currentVm = vm
                                        if (currentVm != null) {
                                            if (currentVm.uiState.value.profile.hasAnyLock()) {
                                                pendingExportAction = "clipboard"
                                            } else {
                                                scope.launch {
                                                    val (file, jsonPayload) = withContext(Dispatchers.IO) {
                                                        currentVm.exportCurrentProfileArg()
                                                    }
                                                    copyArgToClipboard(jsonPayload)
                                                    currentVm.addLog("[Perfil .arg] Exportado en ${file.name} y copiado al portapapeles [OK]")
                                                    Toast.makeText(context, "Perfil .arg exportado y copiado", Toast.LENGTH_SHORT).show()
                                                }
                                            }
                                        }
                                    },
                                    onImportArg = {
                                        val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                        val clipText = clipboard.primaryClip
                                            ?.takeIf { it.itemCount > 0 }
                                            ?.getItemAt(0)
                                            ?.text
                                            ?.toString()
                                            ?.takeIf { it.isNotBlank() }
                                        scope.launch {
                                            if (clipText != null && AeroProfile.isPasswordProtectedArg(clipText)) {
                                                pendingImportRaw = clipText to "portapapeles"
                                                return@launch
                                            }
                                            val fromClip = if (clipText != null) {
                                                withContext(Dispatchers.IO) { AeroProfile.fromArgJson(clipText) }
                                            } else {
                                                null
                                            }
                                            if (fromClip != null) {
                                                handleImportedProfile(fromClip, "portapapeles", clipText.orEmpty())
                                                return@launch
                                            }
                                            val localRaw = withContext(Dispatchers.IO) { vm?.readLocalArgRaw() }
                                            if (localRaw != null && AeroProfile.isPasswordProtectedArg(localRaw)) {
                                                pendingImportRaw = localRaw to "local"
                                            } else {
                                                val fromLocal = if (localRaw != null) {
                                                    withContext(Dispatchers.IO) { AeroProfile.fromArgJson(localRaw) }
                                                } else {
                                                    null
                                                }
                                                if (fromLocal != null) {
                                                    handleImportedProfile(fromLocal, "local", localRaw.orEmpty())
                                                } else {
                                                    Toast.makeText(context, "No se encontró perfil .arg para importar", Toast.LENGTH_SHORT).show()
                                                }
                                            }
                                        }
                                    },
                                    onExportArgFile = {
                                        val currentVm = vm
                                        if (currentVm != null && currentVm.uiState.value.profile.hasAnyLock()) {
                                            pendingExportAction = "file"
                                        } else {
                                            currentVm?.setPendingArgExportPassword(null)
                                            exportArgFileLauncher.launch("aerotunnel_profile.arg")
                                        }
                                    },
                                    onImportArgFile = {
                                        importArgFileLauncher.launch(arrayOf("*/*"))
                                    },
                                    onResetLockedProfile = {
                                        val status = AeroVpnService.vpnState.value
                                        if (status.isConnected || status.isConnecting) {
                                            stopVpnService()
                                        }
                                        vm?.resetLockedProfile()
                                        Toast.makeText(context, "Perfil restablecido y desbloqueado", Toast.LENGTH_SHORT).show()
                                    },
                                    onClearKnownSshHosts = {
                                        vm?.clearKnownSshHosts()
                                        Toast.makeText(context, "Huellas SSH borradas", Toast.LENGTH_SHORT).show()
                                    },
                                    onOpenEcosystems = { vm?.setSubScreen(AeroSubScreen.ECOSYSTEMS) },
                                    modifier = contentModifier
                                )
                            }
                        }
                    }
                }

                Spacer(modifier = Modifier.height(8.dp))

                AeroBottomNavBar(
                    selectedTab = uiState.selectedTab,
                    onTabSelected = { tab -> vm?.selectTab(tab) }
                )
            }
        }
    }

    if (uiState.showServerSelector) {
        AeroServerSelectorDialog(
            servers = uiState.servers,
            selectedIndex = profile.serverIndex,
            customServerIds = uiState.customServerIds,
            onSelectServer = { idx ->
                val chosen = vm?.selectServer(idx)
                if (chosen != null) {
                    val chosenLog = if (profile.isLocked || profile.lockServer) {
                        "🔒 Nodo Protegido"
                    } else {
                        "${chosen.name} [${chosen.protocol}] (${chosen.host}:${chosen.port})"
                    }
                    vm.addLog("Servidor seleccionado: $chosenLog [OK]")
                    reconnectIfActive("servidor ${if (profile.isLocked || profile.lockServer) "protegido" else chosen.name}")
                }
            },
            onAddCustomServer = { newSrv ->
                vm?.addCustomServer(newSrv)
                vm?.addLog("[Nodos] Nodo ${newSrv.protocol} agregado en almacenamiento local: ${newSrv.name} (${newSrv.host}:${newSrv.port}) [OK]")
                if (newSrv.allowInsecure) {
                    vm?.addLog("[Seguridad] ${newSrv.name} solicitaba allowInsecure=true; forzado a TLS estricto.")
                    Toast.makeText(context, "TLS estricto aplicado (allowInsecure deshabilitado)", Toast.LENGTH_LONG).show()
                }
                reconnectIfActive("nuevo nodo ${newSrv.name}")
            },
            onImportMultipleServers = { importedBatch ->
                val hadInsecure = importedBatch.any { it.allowInsecure }
                vm?.importBatchServers(importedBatch, selectFirst = true)
                if (hadInsecure) {
                    Toast.makeText(
                        context,
                        "Aviso: nodos con allowInsecure fueron forzados a TLS estricto",
                        Toast.LENGTH_LONG
                    ).show()
                }
                reconnectIfActive("nodos importados")
            },
            onDeleteCustomServer = { toDelete ->
                if (vm?.deleteCustomServer(toDelete) == false) {
                    Toast.makeText(context, "Servidor bloqueado por el autor", Toast.LENGTH_SHORT).show()
                }
            },
            onDismiss = { vm?.setShowServerSelector(false) }
        )
    }

    if (pendingExportAction != null) {
        val exportMode = pendingExportAction
        ArgPasswordDialog(
            isImport = false,
            isBusy = argCryptoBusy,
            onDismiss = { if (!argCryptoBusy) pendingExportAction = null },
            onConfirm = { pwd ->
                when (exportMode) {
                    "clipboard" -> {
                        val currentVm = vm ?: return@ArgPasswordDialog
                        argCryptoBusy = true
                        scope.launch {
                            try {
                                val (file, jsonPayload) = withContext(Dispatchers.IO) {
                                    currentVm.exportCurrentProfileArg(exportPassword = pwd)
                                }
                                pendingExportAction = null
                                copyArgToClipboard(jsonPayload)
                                currentVm.addLog("[Perfil .arg v6] Exportado en ${file.name} y copiado al portapapeles [OK]")
                                Toast.makeText(context, "Perfil .arg v6 exportado y copiado", Toast.LENGTH_SHORT).show()
                            } finally {
                                argCryptoBusy = false
                            }
                        }
                    }
                    "file" -> {
                        pendingExportAction = null
                        vm?.setPendingArgExportPassword(pwd)
                        exportArgFileLauncher.launch("aerotunnel_profile.arg")
                    }
                }
            }
        )
    }

    if (pendingImportRaw != null) {
        val (rawArg, sourceLabel) = pendingImportRaw!!
        ArgPasswordDialog(
            isImport = true,
            isBusy = argCryptoBusy,
            onDismiss = { if (!argCryptoBusy) pendingImportRaw = null },
            onConfirm = { pwd ->
                argCryptoBusy = true
                scope.launch {
                    try {
                        val imported = withContext(Dispatchers.IO) {
                            AeroProfile.fromArgJson(rawArg, importPassword = pwd)
                        }
                        if (imported != null) {
                            pendingImportRaw = null
                            handleImportedProfile(imported, sourceLabel, rawArg)
                        } else {
                            Toast.makeText(context, "Contraseña incorrecta o perfil .arg dañado", Toast.LENGTH_SHORT).show()
                        }
                    } finally {
                        argCryptoBusy = false
                    }
                }
            }
        )
    }
}

@Composable
private fun ArgPasswordDialog(
    isImport: Boolean,
    isBusy: Boolean = false,
    onDismiss: () -> Unit,
    onConfirm: (String) -> Unit
) {
    val context = LocalContext.current
    var password by remember { mutableStateOf("") }
    var confirmPassword by remember { mutableStateOf("") }

    AlertDialog(
        onDismissRequest = { if (!isBusy) onDismiss() },
        title = {
            Text(if (isImport) "Contraseña de perfil .arg v6" else "Proteger perfil .arg (V6 PBKDF2)")
        },
        text = {
            Column {
                Text(
                    text = if (isImport) {
                        "Este perfil está cifrado con PBKDF2 + AES-256-GCM. Ingresa su contraseña para desbloquearlo."
                    } else {
                        "Define una contraseña (mínimo 8 caracteres) para cifrar los candados de este perfil .arg."
                    },
                    style = MaterialTheme.typography.bodySmall
                )
                Spacer(modifier = Modifier.height(10.dp))
                OutlinedTextField(
                    value = password,
                    onValueChange = { password = it },
                    enabled = !isBusy,
                    label = { Text("Contraseña") },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                    modifier = Modifier.fillMaxWidth()
                )
                if (!isImport) {
                    Spacer(modifier = Modifier.height(8.dp))
                    OutlinedTextField(
                        value = confirmPassword,
                        onValueChange = { confirmPassword = it },
                        enabled = !isBusy,
                        label = { Text("Confirmar contraseña") },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                        modifier = Modifier.fillMaxWidth()
                    )
                }
            }
        },
        confirmButton = {
            TextButton(
                enabled = !isBusy,
                onClick = {
                    val cleanPwd = password.trim()
                    if (cleanPwd.isEmpty()) {
                        Toast.makeText(context, "Ingresa la contraseña", Toast.LENGTH_SHORT).show()
                        return@TextButton
                    }
                    if (!isImport) {
                        if (cleanPwd.length < 8) {
                            Toast.makeText(context, "Usa al menos 8 caracteres", Toast.LENGTH_SHORT).show()
                            return@TextButton
                        }
                        if (cleanPwd != confirmPassword.trim()) {
                            Toast.makeText(context, "Las contraseñas no coinciden", Toast.LENGTH_SHORT).show()
                            return@TextButton
                        }
                    }
                    onConfirm(cleanPwd)
                }
            ) {
                Text(
                    when {
                        isBusy && isImport -> "DESCIFRANDO..."
                        isBusy -> "CIFRANDO..."
                        isImport -> "IMPORTAR"
                        else -> "EXPORTAR"
                    }
                )
            }
        },
        dismissButton = {
            TextButton(enabled = !isBusy, onClick = onDismiss) {
                Text("CANCELAR")
            }
        }
    )
}

@Composable
private fun HomeTabContent(
    profile: AeroProfile,
    activeServer: AeroServer?,
    servers: List<AeroServer>,
    onToggleConnect: () -> Unit,
    onCycleServer: () -> Unit,
    onOpenServerSelector: () -> Unit,
    onSelectTunnelMethod: (String) -> Unit,
    onSelectConnectionMode: (String) -> Unit,
    onToggleQuickFlag: (String, Boolean) -> Unit,
    onUpdateProxyAndSni: (String, Int, String, String, String) -> Unit,
    onOpenMonitorTab: () -> Unit,
    onOpenLogs: () -> Unit,
    onOpenPayloadGenerator: () -> Unit,
    modifier: Modifier = Modifier
) {
    val vpnStatus by AeroVpnService.vpnState.collectAsState()
    val trafficSummary by AeroTrafficRepository.summary.collectAsState()

    HomeScreen(
        isConnected = vpnStatus.isConnected,
        isConnecting = vpnStatus.isConnecting,
        selectedServer = activeServer,
        selectedTunnelMethod = profile.tunnelMethod,
        activeEcosystem = profile.ecosystem,
        connectionMode = profile.connectionMode,
        payloadText = profile.payload,
        isPayloadLocked = profile.isLocked || profile.lockPayload,
        isServerLocked = profile.isLocked || profile.lockServer,
        isProxyLocked = profile.isLocked || profile.lockProxy,
        isSniLocked = profile.isLocked || profile.lockSni,
        enablePayload = profile.enablePayload,
        enableSslSni = profile.enableSslSni,
        enableRemoteProxy = profile.enableRemoteProxy,
        enablePacketInspector = profile.enablePacketInspector,
        enableFirewall = profile.enableFirewall,
        remoteProxyHost = profile.remoteProxyHost,
        remoteProxyPort = profile.remoteProxyPort,
        remoteProxyUser = profile.remoteProxyUser,
        remoteProxyPass = profile.remoteProxyPass,
        sniHost = profile.sniHost,
        capturedConnsCount = trafficSummary.totalConnections,
        blockedCount = trafficSummary.blockedCount,
        speedText = vpnStatus.speedText,
        upSpeedText = vpnStatus.upSpeedText,
        downSpeedText = vpnStatus.downSpeedText,
        pingText = vpnStatus.pingText,
        dataText = vpnStatus.dataText,
        lastError = vpnStatus.lastError,
        onToggleConnect = onToggleConnect,
        onCycleServer = onCycleServer,
        onOpenServerSelector = onOpenServerSelector,
        onSelectTunnelMethod = onSelectTunnelMethod,
        onSelectConnectionMode = onSelectConnectionMode,
        onToggleQuickFlag = onToggleQuickFlag,
        onUpdateProxyAndSni = onUpdateProxyAndSni,
        onOpenMonitorTab = onOpenMonitorTab,
        onOpenLogs = onOpenLogs,
        onOpenPayloadGenerator = onOpenPayloadGenerator,
        modifier = modifier
    )
}

@Composable
private fun MonitorTabContent(
    firewallEnabled: Boolean,
    adBlockEnabled: Boolean,
    firewallRules: List<FirewallRule>,
    recordPcap: Boolean,
    pcapOverIpEnabled: Boolean,
    pcapOverIpPort: Int,
    installedApps: List<InstalledAppItem>,
    onToggleFirewall: (Boolean) -> Unit,
    onToggleAdBlock: (Boolean) -> Unit,
    onAddFirewallRule: (FirewallRuleType, String, String) -> Unit,
    onToggleFirewallRule: (String) -> Unit,
    onDeleteFirewallRule: (String) -> Unit,
    onToggleRecordPcap: (Boolean) -> Unit,
    onTogglePcapOverIp: (Boolean) -> Unit,
    onUpdatePcapOverIpPort: (Int) -> Unit,
    onExportPcap: () -> Unit,
    onExportHar: () -> Unit,
    onClearCapture: () -> Unit,
    onRefreshApps: () -> Unit,
    modifier: Modifier = Modifier
) {
    val vpnStatus by AeroVpnService.vpnState.collectAsState()
    val connections by AeroTrafficRepository.connections.collectAsState()
    val appStats by AeroTrafficRepository.appStats.collectAsState()
    val httpEntries by AeroTrafficRepository.httpEntries.collectAsState()
    val trafficSummary by AeroTrafficRepository.summary.collectAsState()
    val pcapOverIpRunning by AeroPcapOverIpServer.isRunning.collectAsState()
    val pcapOverIpClients by AeroPcapOverIpServer.connectedClients.collectAsState()

    InspectorScreen(
        isVpnConnected = vpnStatus.isConnected,
        connections = connections,
        appStats = appStats,
        httpEntries = httpEntries,
        summary = trafficSummary,
        firewallEnabled = firewallEnabled,
        adBlockEnabled = adBlockEnabled,
        firewallRules = firewallRules,
        recordPcap = recordPcap,
        pcapOverIpEnabled = pcapOverIpEnabled,
        pcapOverIpPort = pcapOverIpPort,
        pcapOverIpRunning = pcapOverIpRunning,
        pcapOverIpClients = pcapOverIpClients,
        installedApps = installedApps,
        onToggleFirewall = onToggleFirewall,
        onToggleAdBlock = onToggleAdBlock,
        onAddFirewallRule = onAddFirewallRule,
        onToggleFirewallRule = onToggleFirewallRule,
        onDeleteFirewallRule = onDeleteFirewallRule,
        onToggleRecordPcap = onToggleRecordPcap,
        onTogglePcapOverIp = onTogglePcapOverIp,
        onUpdatePcapOverIpPort = onUpdatePcapOverIpPort,
        onExportPcap = onExportPcap,
        onExportHar = onExportHar,
        onClearCapture = onClearCapture,
        onRefreshApps = onRefreshApps,
        modifier = modifier
    )
}

@Preview(showBackground = true, widthDp = 390, heightDp = 844)
@Composable
fun AeroTunnelPreview() {
    AeroTunnelTheme {
        AeroTunnelApp()
    }
}
