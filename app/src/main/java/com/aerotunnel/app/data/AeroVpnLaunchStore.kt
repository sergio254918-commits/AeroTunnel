package com.aerotunnel.app.data

import android.content.Context
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import java.util.UUID

@Serializable
data class VpnLaunchConfig(
    val server: TypedAeroServer,
    val tunnelMethod: String = "SSH",
    val ecosystem: String = "SSH",
    val connectionMode: String = "SSH_DIRECT",
    val payload: String = "",
    val customDns: Boolean = true,
    val sniHost: String = "cdn.aerotunnel.net",
    val dnsPrimary: String = "1.1.1.1",
    val dnsSecondary: String = "1.0.0.1",
    val autoReconnect: Boolean = true,
    val udpForwarding: Boolean = true,
    val wakeLock: Boolean = false,
    val effectiveProxy: RemoteProxyConfig = RemoteProxyConfig(),
    val enablePayload: Boolean = true,
    val enableSslSni: Boolean = false,
    val enableRemoteProxy: Boolean = false,
    val enableTlsFragment: Boolean = false,
    val enableIpv6: Boolean = false,
    val bypassLan: Boolean = true,
    val mtu: Int = 1400,
    val dnsMode: String = "UDP",
    val splitTunnelMode: String = "ALL",
    val splitTunnelPackages: List<String> = emptyList(),
    val enablePacketInspector: Boolean = true,
    val enableFirewall: Boolean = false,
    val enableAdBlocklist: Boolean = false,
    val recordPcap: Boolean = false,
    val pcapOverIpEnabled: Boolean = false,
    val pcapOverIpPort: Int = 1234,
    val maskSensitiveLogs: Boolean = false,
    val expiryDate: String = ""
)

object AeroVpnLaunchStore {

    private const val PREFS_NAME = "aerotunnel_vpn_launch"
    private const val KEY_LAUNCH_ID = "latest_launch_id"
    private const val KEY_LAUNCH_PAYLOAD = "latest_launch_payload"

    fun encode(config: VpnLaunchConfig): String =
        aeroJsonFormat.encodeToString(config)

    fun decode(rawJson: String): VpnLaunchConfig? =
        runCatching { aeroJsonFormat.decodeFromString<VpnLaunchConfig>(rawJson) }.getOrNull()

    fun buildLaunchConfig(profile: AeroProfile, activeServer: AeroServer?): VpnLaunchConfig {
        val srv = activeServer ?: AeroServer(
            id = "local_inspector",
            name = "Monitor Local PCAPdroid",
            host = "127.0.0.1",
            port = 443,
            protocol = "DIRECT"
        )
        val effProxyHost = profile.remoteProxyHost.ifBlank { srv.remoteProxyHost }
        val effProxyPort = if (profile.remoteProxyHost.isNotBlank()) profile.remoteProxyPort else srv.remoteProxyPort
        val effProxyUser = profile.remoteProxyUser.ifBlank { srv.remoteProxyUser }
        val effProxyPass = profile.remoteProxyPass.ifBlank { srv.remoteProxyPass }
        return VpnLaunchConfig(
            server = srv.toTypedServer(),
            tunnelMethod = profile.tunnelMethod,
            ecosystem = profile.ecosystem,
            connectionMode = profile.connectionMode,
            payload = profile.payload,
            customDns = profile.customDns,
            sniHost = profile.sniHost,
            dnsPrimary = profile.dnsPrimary,
            dnsSecondary = profile.dnsSecondary,
            autoReconnect = profile.autoReconnect,
            udpForwarding = profile.udpForwarding,
            wakeLock = profile.wakeLock,
            effectiveProxy = RemoteProxyConfig(
                host = effProxyHost,
                port = effProxyPort,
                user = effProxyUser,
                pass = effProxyPass
            ),
            enablePayload = profile.enablePayload,
            enableSslSni = profile.enableSslSni,
            enableRemoteProxy = profile.enableRemoteProxy,
            enableTlsFragment = profile.enableTlsFragment,
            enableIpv6 = profile.enableIpv6,
            bypassLan = profile.bypassLan,
            mtu = profile.mtu,
            dnsMode = profile.dnsMode,
            splitTunnelMode = profile.splitTunnelMode,
            splitTunnelPackages = profile.splitTunnelPackages,
            enablePacketInspector = profile.enablePacketInspector,
            enableFirewall = profile.enableFirewall,
            enableAdBlocklist = profile.enableAdBlocklist,
            recordPcap = profile.recordPcap,
            pcapOverIpEnabled = profile.pcapOverIpEnabled,
            pcapOverIpPort = profile.pcapOverIpPort,
            maskSensitiveLogs = profile.isLocked || profile.lockServer || profile.lockProxy || profile.lockSni,
            expiryDate = profile.expiryDate
        )
    }

    fun buildAlwaysOnConfig(profile: AeroProfile, servers: List<AeroServer>): VpnLaunchConfig? {
        if (profile.isExpired()) return null
        val isLocalMode = profile.ecosystem == "LOCAL_INSPECTOR" || profile.connectionMode == "LOCAL_INSPECTOR"
        val activeServer = servers.getOrNull(profile.serverIndex)
        if (!isLocalMode && activeServer == null) return null
        return buildLaunchConfig(profile, activeServer)
    }

    fun buildFromSavedPrefs(context: Context): VpnLaunchConfig? {
        val prefs = AeroPrefs(context)
        val profile = prefs.loadProfile()
        val servers = (prefs.loadCachedRemoteServers() + prefs.loadCustomServers()).distinctBy { it.id }
        return buildAlwaysOnConfig(profile, servers)
    }

    @Synchronized
    fun saveLaunchConfig(context: Context, config: VpnLaunchConfig): String? {
        val launchId = UUID.randomUUID().toString()
        val encoded = encode(config)
        val encrypted = try {
            AeroSecretStore.encrypt(encoded)
        } catch (_: SecretStorageException) {
            return null
        }
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_LAUNCH_ID, launchId)
            .putString(KEY_LAUNCH_PAYLOAD, encrypted)
            .apply()
        return launchId
    }

    @Synchronized
    fun loadLaunchConfig(context: Context, expectedLaunchId: String? = null): VpnLaunchConfig? {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        if (!expectedLaunchId.isNullOrBlank()) {
            val savedId = prefs.getString(KEY_LAUNCH_ID, null)
            if (savedId != expectedLaunchId) return null
        }
        val stored = prefs.getString(KEY_LAUNCH_PAYLOAD, null) ?: return null
        val plain = AeroSecretStore.decrypt(stored)
        if (plain.isBlank()) return null
        return decode(plain)
    }

    @Synchronized
    fun clearLaunchConfig(context: Context) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .remove(KEY_LAUNCH_ID)
            .remove(KEY_LAUNCH_PAYLOAD)
            .apply()
    }
}
