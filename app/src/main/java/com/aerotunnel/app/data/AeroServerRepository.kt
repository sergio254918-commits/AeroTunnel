package com.aerotunnel.app.data

import com.aerotunnel.app.vpn.XrayConfigBuilder
import com.google.firebase.FirebaseApp
import com.google.firebase.firestore.FirebaseFirestore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.tasks.await
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.serialization.Serializable
import libv2ray.Libv2ray
import java.net.InetSocketAddress
import java.net.Socket
import java.util.Locale
import kotlin.system.measureTimeMillis

@Serializable
data class AeroServer(
    val id: String = "",
    val name: String = "",
    val host: String = "",
    val port: Int = 443,
    val recommendedMethod: String = "SSL",
    val flagTopHex: Long = 0xFFFDB913,
    val flagMidHex: Long = 0xFF006A44,
    val flagBotHex: Long = 0xFFC1272D,
    val protocol: String = "DIRECT",
    val username: String = "",
    val password: String = "",
    val uuid: String = "",
    val alterId: Int = 0,
    val security: String = "auto",
    val network: String = "ws",
    val path: String = "/vmess",
    val grpcMode: String = "gun",
    val tls: Boolean = true,
    val sni: String = "",
    val allowInsecure: Boolean = false,
    val wgPrivateKey: String = "",
    val wgPublicKey: String = "",
    val wgAddress: String = "10.66.66.2/32",
    val nsDomain: String = "",
    val dnsPublicKey: String = "",
    val ovpnConfig: String = "",
    val realityPublicKey: String = "",
    val realityShortId: String = "",
    val realityFingerprint: String = "chrome",
    val flow: String = "",
    val obfsType: String = "",
    val obfsPassword: String = "",
    val portHopping: String = "",
    val upMbps: Int = 100,
    val downMbps: Int = 100,
    val alpn: String = "h3",
    val remoteProxyHost: String = "",
    val remoteProxyPort: Int = 8080,
    val remoteProxyUser: String = "",
    val remoteProxyPass: String = "",
    val sshPrivateKey: String = "",
    val sshCompression: Boolean = false,
    val udpgwPort: Int = 7300,
    val httpHostHeader: String = "",
    val realitySpiderX: String = "",
    val muxEnabled: Boolean = false,
    val muxConcurrency: Int = 8,
    val customXrayJson: String = "",
    val slowDnsResolver: String = "1.1.1.1"
) {
    internal fun withEncryptedSecrets(): AeroServer = copy(
        password = AeroSecretStore.encrypt(password),
        uuid = AeroSecretStore.encrypt(uuid),
        wgPrivateKey = AeroSecretStore.encrypt(wgPrivateKey),
        ovpnConfig = AeroSecretStore.encrypt(ovpnConfig),
        obfsPassword = AeroSecretStore.encrypt(obfsPassword),
        remoteProxyPass = AeroSecretStore.encrypt(remoteProxyPass),
        sshPrivateKey = AeroSecretStore.encrypt(sshPrivateKey),
        customXrayJson = AeroSecretStore.encrypt(customXrayJson)
    )

    internal fun withDecryptedSecrets(): AeroServer = copy(
        password = AeroSecretStore.decrypt(password),
        uuid = AeroSecretStore.decrypt(uuid),
        wgPrivateKey = AeroSecretStore.decrypt(wgPrivateKey),
        ovpnConfig = AeroSecretStore.decrypt(ovpnConfig),
        obfsPassword = AeroSecretStore.decrypt(obfsPassword),
        remoteProxyPass = AeroSecretStore.decrypt(remoteProxyPass),
        sshPrivateKey = AeroSecretStore.decrypt(sshPrivateKey),
        customXrayJson = AeroSecretStore.decrypt(customXrayJson)
    )

    internal fun normalized(fallbackId: String): AeroServer {
        val cleanHost = host.trim()
        val cleanName = name.trim().ifBlank { cleanHost }
        return copy(
            id = id.ifBlank { fallbackId },
            name = cleanName,
            host = cleanHost,
            port = port.coerceIn(1, 65535),
            allowInsecure = false,
            remoteProxyPort = remoteProxyPort.coerceIn(1, 65535),
            udpgwPort = udpgwPort.coerceIn(1, 65535),
            muxConcurrency = muxConcurrency.coerceIn(1, 128)
        )
    }
}

object AeroServerRepository {

    val DEMO_SERVER_IDS: Set<String> = setOf(
        "lt_vilnius_01",
        "de_frankfurt_04",
        "us_miami_02",
        "nl_amsterdam_03",
        "br_saopaulo_05"
    )

    val defaultServers: List<AeroServer> = emptyList()

    suspend fun syncServersFromFirestore(onLog: (String) -> Unit): List<AeroServer> = withContext(Dispatchers.IO) {
        return@withContext try {
            val firebaseReady = runCatching { FirebaseApp.getInstance() }.isSuccess
            if (!firebaseReady) {
                onLog("[Firestore] Firebase no configurado o desconectado; usando catálogo local [OK]")
                return@withContext emptyList()
            }
            val db = FirebaseFirestore.getInstance()
            val snapshot = withTimeoutOrNull(4500L) {
                db.collection("aerotunnel_servers").get().await()
            }

            if (snapshot == null) {
                onLog("[Firestore] Sin respuesta de nube; usando tus nodos locales [OK]")
                return@withContext emptyList()
            }

            if (snapshot.isEmpty) {
                onLog("[Firestore] Catálogo vacío; agrega o importa tu propio servidor [OK]")
                return@withContext emptyList()
            }

            val remote = snapshot.documents.mapNotNull { doc ->
                if (doc.id in DEMO_SERVER_IDS) {
                    return@mapNotNull null
                }
                val proto = doc.getString("protocol") ?: "DIRECT"
                val host = doc.getString("host") ?: ""
                if (host.isBlank() || (proto == "DIRECT" && host in listOf("1.1.1.1", "1.0.0.1", "104.16.132.229", "104.18.32.149", "www.google.com"))) {
                    return@mapNotNull null
                }
                val name = doc.getString("name") ?: return@mapNotNull null
                val port = (doc.getLong("port") ?: 443L).toInt()
                val method = doc.getString("recommendedMethod") ?: "SSL"
                val top = doc.getLong("flagTopHex") ?: 0xFFFDB913
                val mid = doc.getLong("flagMidHex") ?: 0xFF006A44
                val bot = doc.getLong("flagBotHex") ?: 0xFFC1272D
                AeroServer(
                    id = doc.id,
                    name = name,
                    host = host,
                    port = port,
                    recommendedMethod = method,
                    flagTopHex = top,
                    flagMidHex = mid,
                    flagBotHex = bot,
                    protocol = proto,
                    username = doc.getString("username") ?: "",
                    password = doc.getString("password") ?: "",
                    uuid = doc.getString("uuid") ?: "",
                    alterId = (doc.getLong("alterId") ?: 0L).toInt(),
                    security = doc.getString("security") ?: "auto",
                    network = doc.getString("network") ?: "ws",
                    path = doc.getString("path") ?: "/vmess",
                    grpcMode = doc.getString("grpcMode") ?: "gun",
                    tls = doc.getBoolean("tls") ?: true,
                    sni = doc.getString("sni") ?: "",
                    allowInsecure = false,
                    wgPrivateKey = doc.getString("wgPrivateKey") ?: "",
                    wgPublicKey = doc.getString("wgPublicKey") ?: "",
                    wgAddress = doc.getString("wgAddress") ?: "10.66.66.2/32",
                    nsDomain = doc.getString("nsDomain") ?: "",
                    dnsPublicKey = doc.getString("dnsPublicKey") ?: "",
                    ovpnConfig = doc.getString("ovpnConfig") ?: "",
                    realityPublicKey = doc.getString("realityPublicKey") ?: "",
                    realityShortId = doc.getString("realityShortId") ?: "",
                    realityFingerprint = doc.getString("realityFingerprint") ?: "chrome",
                    flow = doc.getString("flow") ?: "",
                    obfsType = doc.getString("obfsType") ?: "",
                    obfsPassword = doc.getString("obfsPassword") ?: "",
                    portHopping = doc.getString("portHopping") ?: "",
                    upMbps = (doc.getLong("upMbps") ?: 100L).toInt(),
                    downMbps = (doc.getLong("downMbps") ?: 100L).toInt(),
                    alpn = doc.getString("alpn") ?: "h3",
                    remoteProxyHost = doc.getString("remoteProxyHost") ?: "",
                    remoteProxyPort = (doc.getLong("remoteProxyPort") ?: 8080L).toInt(),
                    remoteProxyUser = doc.getString("remoteProxyUser") ?: "",
                    remoteProxyPass = doc.getString("remoteProxyPass") ?: "",
                    sshPrivateKey = doc.getString("sshPrivateKey") ?: "",
                    sshCompression = doc.getBoolean("sshCompression") ?: false,
                    udpgwPort = (doc.getLong("udpgwPort") ?: 7300L).toInt(),
                    httpHostHeader = doc.getString("httpHostHeader") ?: "",
                    realitySpiderX = doc.getString("realitySpiderX") ?: "",
                    muxEnabled = doc.getBoolean("muxEnabled") ?: false,
                    muxConcurrency = (doc.getLong("muxConcurrency") ?: 8L).toInt(),
                    customXrayJson = doc.getString("customXrayJson") ?: "",
                    slowDnsResolver = doc.getString("slowDnsResolver") ?: "1.1.1.1"
                )
            }

            if (remote.isNotEmpty()) {
                onLog("[Firestore] ${remote.size} servidores cargados desde Firebase Cloud [OK]")
                remote
            } else {
                emptyList()
            }
        } catch (e: Throwable) {
            onLog("[Firestore] Modo local sin nodos remotos (${e.javaClass.simpleName}) [OK]")
            emptyList()
        }
    }

    suspend fun measureServerPing(host: String, port: Int): Long =
        withContext(Dispatchers.IO) {
            runCatching {
                measureTimeMillis {
                    Socket().use { socket ->
                        socket.connect(InetSocketAddress(host, port), 2000)
                    }
                }
            }.getOrDefault(-1L)
        }

    suspend fun measureServerPing(server: AeroServer): Long =
        withContext(Dispatchers.IO) {
            val proto = server.protocol.trim().uppercase(Locale.US)
            val isUdpProbe = proto in setOf("WIREGUARD", "HYSTERIA2", "XRAY_JSON") ||
                server.network.equals("kcp", ignoreCase = true)
            if (isUdpProbe) {
                val cfg = runCatching {
                    XrayConfigBuilder.buildXrayConfigJson(server = server, enableTunInbound = false)
                }.getOrNull()
                if (!cfg.isNullOrBlank()) {
                    val delay = withTimeoutOrNull(4500L) {
                        runCatching {
                            Libv2ray.measureOutboundDelay(cfg, "https://cp.cloudflare.com/generate_204")
                        }.getOrNull()
                    }
                    if (delay != null && delay > 0L) {
                        return@withContext delay
                    }
                }
            }
            measureServerPing(server.host, server.port)
        }
}
