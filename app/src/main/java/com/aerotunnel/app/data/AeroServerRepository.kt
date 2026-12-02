package com.aerotunnel.app.data

import com.google.firebase.firestore.FirebaseFirestore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.tasks.await
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.net.InetSocketAddress
import java.net.Socket
import kotlin.system.measureTimeMillis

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
)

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
                    // Limpiar nodos demo antiguos si quedaron guardados en Firestore
                    runCatching { db.collection("aerotunnel_servers").document(doc.id).delete() }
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
                    allowInsecure = doc.getBoolean("allowInsecure") ?: true,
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

    suspend fun pushCustomServerToFirestore(server: AeroServer): Boolean =
        withContext(Dispatchers.IO) {
            runCatching {
                val db = FirebaseFirestore.getInstance()
                withTimeoutOrNull(4000L) {
                    db.collection("aerotunnel_servers")
                        .document(server.id)
                        .set(
                            mapOf(
                                "id" to server.id,
                                "name" to server.name,
                                "host" to server.host,
                                "port" to server.port,
                                "recommendedMethod" to server.recommendedMethod,
                                "flagTopHex" to server.flagTopHex,
                                "flagMidHex" to server.flagMidHex,
                                "flagBotHex" to server.flagBotHex,
                                "protocol" to server.protocol,
                                "username" to server.username,
                                "password" to server.password,
                                "uuid" to server.uuid,
                                "alterId" to server.alterId,
                                "security" to server.security,
                                "network" to server.network,
                                "path" to server.path,
                                "grpcMode" to server.grpcMode,
                                "tls" to server.tls,
                                "sni" to server.sni,
                                "allowInsecure" to server.allowInsecure,
                                "realityPublicKey" to server.realityPublicKey,
                                "realityShortId" to server.realityShortId,
                                "realityFingerprint" to server.realityFingerprint,
                                "flow" to server.flow,
                                "obfsType" to server.obfsType,
                                "obfsPassword" to server.obfsPassword,
                                "portHopping" to server.portHopping,
                                "upMbps" to server.upMbps,
                                "downMbps" to server.downMbps,
                                "alpn" to server.alpn,
                                "remoteProxyHost" to server.remoteProxyHost,
                                "remoteProxyPort" to server.remoteProxyPort,
                                "remoteProxyUser" to server.remoteProxyUser,
                                "remoteProxyPass" to server.remoteProxyPass,
                                "sshPrivateKey" to server.sshPrivateKey,
                                "sshCompression" to server.sshCompression,
                                "udpgwPort" to server.udpgwPort,
                                "httpHostHeader" to server.httpHostHeader,
                                "realitySpiderX" to server.realitySpiderX,
                                "muxEnabled" to server.muxEnabled,
                                "muxConcurrency" to server.muxConcurrency,
                                "customXrayJson" to server.customXrayJson,
                                "slowDnsResolver" to server.slowDnsResolver
                            )
                        )
                        .await()
                } != null
            }.getOrDefault(false)
        }
}
