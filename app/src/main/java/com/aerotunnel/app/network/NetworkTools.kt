package com.aerotunnel.app.network

import com.aerotunnel.app.vpn.AeroVpnService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.net.Authenticator
import java.net.HttpURLConnection
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.PasswordAuthentication
import java.net.Proxy
import java.net.ServerSocket
import java.net.Socket
import java.net.URL
import java.security.MessageDigest
import java.util.Base64
import java.util.Locale
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import kotlin.math.abs
import kotlin.system.measureTimeMillis

data class NetworkScanResult(
    val success: Boolean,
    val lines: List<String>,
    val latencyMs: Long = 0L,
    val targetValue: String? = null,
    val secondaryValue: String? = null
) {
    val bestIp: String? get() = targetValue
}

object NetworkTools {

    /**
     * Alias compatible hacia el servidor proxy Wi-Fi extraído en [com.aerotunnel.app.network.AeroWifiProxyServer].
     */
    val AeroWifiProxyServer: com.aerotunnel.app.network.AeroWifiProxyServer =
        com.aerotunnel.app.network.AeroWifiProxyServer

    fun hasDelaySplit(rawPayload: String): Boolean =
        PayloadExpander.hasDelaySplit(rawPayload)

    fun expandPayload(
        rawPayload: String,
        serverHost: String,
        serverPort: Int,
        sniHost: String = "cdn.aerotunnel.net",
        proxyUser: String = "",
        proxyPass: String = ""
    ): List<String> = PayloadExpander.expandPayload(
        rawPayload = rawPayload,
        serverHost = serverHost,
        serverPort = serverPort,
        sniHost = sniHost,
        proxyUser = proxyUser,
        proxyPass = proxyPass
    )

    fun getLocalIpv4Addresses(): List<String> {
        val result = mutableListOf<String>()
        runCatching {
            val interfaces = NetworkInterface.getNetworkInterfaces()
            while (interfaces != null && interfaces.hasMoreElements()) {
                val iface = interfaces.nextElement()
                if (!iface.isUp || iface.isLoopback) continue
                val addrs = iface.inetAddresses
                while (addrs.hasMoreElements()) {
                    val addr = addrs.nextElement()
                    if (addr is Inet4Address && !addr.isLoopbackAddress) {
                        addr.hostAddress?.let { ip ->
                            result += "${iface.name}: $ip"
                        }
                    }
                }
            }
        }
        return result.ifEmpty { listOf("lo: 127.0.0.1") }
    }

    private fun isValidSniHostname(host: String): Boolean {
        if (host.isBlank() || host.contains(':') || host.contains('/')) return false
        return !Regex("^\\d{1,3}(\\.\\d{1,3}){3}$").matches(host)
    }

    suspend fun scanSni(host: String, port: Int = 443): NetworkScanResult =
        withContext(Dispatchers.IO) {
            val stripped = host.trim()
                .removePrefix("https://")
                .removePrefix("http://")
                .substringBefore("/")
            val cleanHost = stripped.substringBefore(":").ifBlank { "www.google.com" }
            val targetPort = stripped.substringAfter(":", "").toIntOrNull()?.coerceIn(1, 65535) ?: port

            val logs = mutableListOf<String>()
            try {
                val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
                var protocol = ""
                var cipher = ""
                var peerPrincipal: String? = null
                var pinSha256: String? = null
                val elapsed = measureTimeMillis {
                    (factory.createSocket() as SSLSocket).use { socket ->
                        socket.connect(InetSocketAddress(cleanHost, targetPort), 4500)
                        socket.soTimeout = 4500
                        val params: SSLParameters = socket.sslParameters
                        if (isValidSniHostname(cleanHost)) {
                            params.serverNames = listOf(SNIHostName(cleanHost))
                        }
                        params.endpointIdentificationAlgorithm = "HTTPS"
                        socket.sslParameters = params
                        socket.startHandshake()
                        protocol = socket.session.protocol
                        cipher = socket.session.cipherSuite
                        peerPrincipal = runCatching { socket.session.peerPrincipal?.name }.getOrNull()
                        pinSha256 = runCatching {
                            val cert = socket.session.peerCertificates.firstOrNull()
                            if (cert != null) {
                                MessageDigest.getInstance("SHA-256")
                                    .digest(cert.encoded)
                                    .joinToString(":") { b -> "%02X".format(b) }
                            } else {
                                null
                            }
                        }.getOrNull()
                    }
                }
                logs += "Host SNI: $cleanHost:$targetPort"
                logs += "✓ Handshake TLS OK ($protocol)"
                logs += "Cipher: $cipher"
                if (!peerPrincipal.isNullOrBlank()) {
                    logs += "Cert: $peerPrincipal"
                }
                if (!pinSha256.isNullOrBlank()) {
                    logs += "Pin SHA-256: $pinSha256"
                }
                logs += "Latencia TLS: $elapsed ms"
                NetworkScanResult(
                    success = true,
                    lines = logs,
                    latencyMs = elapsed,
                    targetValue = cleanHost
                )
            } catch (e: Exception) {
                logs += "Host SNI: $cleanHost:$targetPort"
                logs += "✗ Error TLS: ${e.message ?: "Tiempo agotado"}"
                NetworkScanResult(false, logs)
            }
        }

    suspend fun huntCleanIps(candidates: List<String>): NetworkScanResult =
        withContext(Dispatchers.IO) {
            val cleanCandidates = candidates.map { it.trim() }.filter { it.isNotEmpty() }
                .ifEmpty { listOf("1.1.1.1", "104.18.32.149", "104.16.132.229") }

            data class Probe(val ip: String, val port: Int, val ms: Long, val ok: Boolean)

            val probes = coroutineScope {
                cleanCandidates.map { ip ->
                    async {
                        val ms443 = runCatching {
                            measureTimeMillis {
                                Socket().use { s ->
                                    s.connect(InetSocketAddress(ip, 443), 2000)
                                }
                            }
                        }.getOrNull()
                        if (ms443 != null) {
                            Probe(ip, 443, ms443, true)
                        } else {
                            val ms80 = runCatching {
                                measureTimeMillis {
                                    Socket().use { s ->
                                        s.connect(InetSocketAddress(ip, 80), 2000)
                                    }
                                }
                            }.getOrNull()
                            if (ms80 != null) {
                                Probe(ip, 80, ms80, true)
                            } else {
                                Probe(ip, 443, Long.MAX_VALUE, false)
                            }
                        }
                    }
                }.awaitAll()
            }

            val logs = mutableListOf<String>()
            var bestProbe: Probe? = null

            probes.forEach { p ->
                if (p.ok) {
                    if (bestProbe == null || p.ms < bestProbe!!.ms) {
                        bestProbe = p
                    }
                    logs += "✓ ${p.ip}:${p.port} -> ${p.ms} ms (LIMPIA)"
                } else {
                    logs += "✗ ${p.ip}:443/:80 -> sin respuesta"
                }
            }

            bestProbe?.let { best ->
                logs += "★ Mejor IP limpia: ${best.ip} (${best.ms} ms) [OK]"
            }

            NetworkScanResult(
                success = bestProbe != null,
                lines = logs,
                latencyMs = bestProbe?.ms ?: 0L,
                targetValue = bestProbe?.ip
            )
        }

    suspend fun testDnsResolution(domain: String): NetworkScanResult =
        benchmarkDns("1.1.1.1", "1.0.0.1", domain)

    suspend fun benchmarkDns(
        primaryIp: String,
        secondaryIp: String,
        testDomain: String
    ): NetworkScanResult = withContext(Dispatchers.IO) {
        val cleanPrimary = primaryIp.trim().ifBlank { "1.1.1.1" }
        val cleanSecondary = secondaryIp.trim().ifBlank { "1.0.0.1" }
        val cleanDomain = testDomain.trim().ifBlank { "cloudflare.com" }
        val logs = mutableListOf<String>()

        suspend fun probeDnsNode(ip: String): Pair<Int, Long>? {
            for (port in listOf(53, 443)) {
                val ms = runCatching {
                    measureTimeMillis {
                        Socket().use { s ->
                            s.connect(InetSocketAddress(ip, port), 2000)
                        }
                    }
                }.getOrNull()
                if (ms != null) return port to ms
            }
            return null
        }

        val p1 = probeDnsNode(cleanPrimary)
        val p2 = probeDnsNode(cleanSecondary)

        if (p1 != null) {
            logs += "✓ DNS Primario $cleanPrimary:${p1.first} -> ${p1.second} ms [OK]"
        } else {
            logs += "• DNS Primario $cleanPrimary -> sin ping TCP directo"
        }

        if (p2 != null) {
            logs += "✓ DNS Secundario $cleanSecondary:${p2.first} -> ${p2.second} ms [OK]"
        } else {
            logs += "• DNS Secundario $cleanSecondary -> sin ping TCP directo"
        }

        var resolveMs = 0L
        var resolvedOk = false
        try {
            var addresses: Array<InetAddress> = emptyArray()
            resolveMs = measureTimeMillis {
                addresses = InetAddress.getAllByName(cleanDomain)
            }
            resolvedOk = addresses.isNotEmpty()
            logs += "Dominio: $cleanDomain"
            addresses.take(3).forEach { addr ->
                logs += "→ ${addr.hostAddress}"
            }
            logs += "✓ Resolución DNS: $resolveMs ms [OK]"
        } catch (e: Exception) {
            logs += "✗ Fallo DNS para $cleanDomain: ${e.message ?: "Error de red"}"
        }

        val effectiveLatency = p1?.second ?: resolveMs
        NetworkScanResult(
            success = p1 != null || resolvedOk,
            lines = logs,
            latencyMs = effectiveLatency,
            targetValue = cleanPrimary,
            secondaryValue = cleanSecondary
        )
    }

    private val loopbackAuthenticatorInstalled = AtomicBoolean(false)

    private fun ensureLoopbackProxyAuthenticator() {
        if (!loopbackAuthenticatorInstalled.compareAndSet(false, true)) return
        runCatching {
            System.setProperty("jdk.http.auth.tunneling.disabledSchemes", "")
            Authenticator.setDefault(object : Authenticator() {
                override fun getPasswordAuthentication(): PasswordAuthentication? {
                    if (requestorType != RequestorType.PROXY) return null
                    val host = requestingHost.orEmpty()
                    val isLoopback = host == "127.0.0.1" || host == "localhost" ||
                        requestingSite?.isLoopbackAddress == true
                    if (!isLoopback) return null
                    val port = requestingPort
                    val matchesLocalVpnProxy = (port > 0) &&
                        (port == AeroVpnService.activeLocalHttpProxyPort || port == AeroVpnService.activeLocalSocksPort)
                    if (!matchesLocalVpnProxy) return null
                    val user = AeroVpnService.activeLocalProxyUser
                    val pass = AeroVpnService.activeLocalProxyPass
                    if (user.isBlank() || pass.isBlank()) return null
                    return PasswordAuthentication(user, pass.toCharArray())
                }
            })
        }.onFailure {
            loopbackAuthenticatorInstalled.set(false)
        }
    }

    private fun openConnectionWithOptionalLocalProxy(url: URL, proxy: Proxy): HttpURLConnection {
        if (proxy != Proxy.NO_PROXY) {
            ensureLoopbackProxyAuthenticator()
        }
        val conn = url.openConnection(proxy) as HttpURLConnection
        if (proxy != Proxy.NO_PROXY) {
            val user = AeroVpnService.activeLocalProxyUser
            val pass = AeroVpnService.activeLocalProxyPass
            if (user.isNotBlank() && pass.isNotBlank()) {
                val b64 = Base64.getEncoder().encodeToString("$user:$pass".toByteArray(Charsets.UTF_8))
                conn.setRequestProperty("Proxy-Authorization", "Basic $b64")
            }
        }
        return conn
    }

    suspend fun runSpeedtest(useActiveVpnProxy: Boolean = true): NetworkScanResult =
        withContext(Dispatchers.IO) {
            val logs = mutableListOf<String>()
            try {
                val vpnHttpPort = if (useActiveVpnProxy && AeroVpnService.vpnState.value.isConnected) {
                    AeroVpnService.activeLocalHttpProxyPort
                } else {
                    -1
                }
                val javaProxy = if (vpnHttpPort > 0) {
                    logs += "• Midiendo a través del túnel VPN activo (127.0.0.1:$vpnHttpPort)"
                    Proxy(Proxy.Type.HTTP, InetSocketAddress("127.0.0.1", vpnHttpPort))
                } else {
                    Proxy.NO_PROXY
                }

                val pingSamples = mutableListOf<Long>()
                repeat(3) {
                    val sample = measureTimeMillis {
                        if (vpnHttpPort > 0) {
                            val pingConn = openConnectionWithOptionalLocalProxy(
                                URL("https://cp.cloudflare.com/generate_204"),
                                javaProxy
                            )
                            try {
                                pingConn.requestMethod = "HEAD"
                                pingConn.connectTimeout = 3000
                                pingConn.readTimeout = 3000
                                pingConn.responseCode
                            } finally {
                                pingConn.disconnect()
                            }
                        } else {
                            Socket().use { s ->
                                s.connect(InetSocketAddress("1.1.1.1", 443), 2500)
                            }
                        }
                    }
                    pingSamples += sample
                }
                val avgPing = pingSamples.average().toLong()
                val jitter = (pingSamples.maxOrNull() ?: avgPing) - (pingSamples.minOrNull() ?: avgPing)

                var totalBytes = 0L
                val dlMs = measureTimeMillis {
                    val conn = openConnectionWithOptionalLocalProxy(
                        URL("https://speed.cloudflare.com/__down?bytes=500000"),
                        javaProxy
                    )
                    try {
                        conn.connectTimeout = 5000
                        conn.readTimeout = 6000
                        conn.getInputStream().use { input ->
                            val buffer = ByteArray(8192)
                            while (true) {
                                val read = input.read(buffer)
                                if (read <= 0) break
                                totalBytes += read
                            }
                        }
                    } finally {
                        conn.disconnect()
                    }
                }.coerceAtLeast(1L)

                val dlMbps = (totalBytes * 8.0) / (dlMs / 1000.0) / 1_000_000.0

                val ulBytes = 128 * 1024
                val ulMbps = runCatching {
                    val payloadBytes = ByteArray(ulBytes) { 0x41 }
                    val ulMs = measureTimeMillis {
                        val conn = openConnectionWithOptionalLocalProxy(
                            URL("https://speed.cloudflare.com/__up"),
                            javaProxy
                        ).apply {
                            requestMethod = "POST"
                            doOutput = true
                            connectTimeout = 4500
                            readTimeout = 4500
                            setFixedLengthStreamingMode(payloadBytes.size)
                            setRequestProperty("Content-Type", "application/octet-stream")
                        }
                        try {
                            conn.outputStream.use { it.write(payloadBytes) }
                            runCatching { conn.inputStream.use { it.readBytes() } }
                        } finally {
                            conn.disconnect()
                        }
                    }.coerceAtLeast(1L)
                    (ulBytes * 8.0) / (ulMs / 1000.0) / 1_000_000.0
                }.getOrNull()

                logs += "✓ Ping TCP (${if (vpnHttpPort > 0) "Túnel Local" else "1.1.1.1:443"}): $avgPing ms (Jitter: ${abs(jitter)} ms)"
                logs += "✓ Descarga: ${totalBytes / 1024} KB en $dlMs ms"
                logs += "✓ Velocidad Bajada: ${String.format(Locale.US, "%.2f", dlMbps)} Mbps"
                if (ulMbps != null) {
                    logs += "✓ Velocidad Subida: ${String.format(Locale.US, "%.2f", ulMbps)} Mbps [OK]"
                } else {
                    logs += "• Subida: servidor ocupado (bajada verificada [OK])"
                }

                NetworkScanResult(
                    success = true,
                    lines = logs,
                    latencyMs = avgPing,
                    targetValue = String.format(Locale.US, "%.2f Mbps", dlMbps)
                )
            } catch (e: Exception) {
                logs += "✗ Error Speedtest: ${e.message ?: "Sin conexión a red"}"
                NetworkScanResult(false, logs)
            }
        }

    suspend fun checkHttpHost(
        targetHost: String,
        port: Int = 80,
        method: String = "HEAD",
        proxyHost: String = "",
        proxyPort: Int = 8080,
        useTls: Boolean = false
    ): NetworkScanResult = withContext(Dispatchers.IO) {
        val cleanTarget = targetHost.trim()
            .replace("\r", "")
            .replace("\n", "")
            .removePrefix("https://")
            .removePrefix("http://")
            .substringBefore("/")
        val cleanHost = cleanTarget.substringBefore(":").ifBlank { "www.google.com" }
        val effectivePort = cleanTarget.substringAfter(":", "").toIntOrNull()?.coerceIn(1, 65535) ?: port
        val effectiveMethod = method.trim()
            .replace("\r", "")
            .replace("\n", "")
            .uppercase(Locale.US)
            .ifBlank { "HEAD" }
        val logs = mutableListOf<String>()

        try {
            var statusLine = ""
            val headers = linkedMapOf<String, String>()
            val elapsed = measureTimeMillis {
                val useProxy = proxyHost.trim().isNotEmpty()
                val connectHost = if (useProxy) proxyHost.trim() else cleanHost
                val connectPort = if (useProxy) proxyPort.coerceIn(1, 65535) else effectivePort
                val wantTls = useTls || (!useProxy && effectivePort == 443)

                val sock = Socket()
                var tunnelOnlyResponse: Pair<String, Map<String, String>>? = null
                val activeSock: Socket = try {
                    sock.connect(InetSocketAddress(connectHost, connectPort), 4500)
                    sock.soTimeout = 4500
                    if (useProxy && (wantTls || effectiveMethod == "CONNECT")) {
                        val connectReq = "CONNECT $cleanHost:$effectivePort HTTP/1.1\r\n" +
                            "Host: $cleanHost:$effectivePort\r\n" +
                            "User-Agent: Mozilla/5.0 (Linux; Android 14; AeroTunnelPro/3.0)\r\n\r\n"
                        val proxyOut = sock.getOutputStream()
                        proxyOut.write(connectReq.toByteArray(Charsets.ISO_8859_1))
                        proxyOut.flush()

                        val proxyReply = AeroHttpProxyUtils.readHttpHeaderBytes(sock.getInputStream())
                            ?: error("Sin respuesta HTTP del proxy $connectHost:$connectPort")
                        val replyText = String(proxyReply.bytes, 0, proxyReply.headerEndIndex, Charsets.ISO_8859_1)
                        val replyLines = replyText.split("\r\n")
                        val proxyStatus = replyLines.firstOrNull().orEmpty()
                        val proxyHeaders = linkedMapOf<String, String>()
                        replyLines.drop(1).forEach { line ->
                            val idx = line.indexOf(':')
                            if (idx > 0) {
                                proxyHeaders[line.substring(0, idx).trim()] = line.substring(idx + 1).trim()
                            }
                        }
                        val is200 = Regex("^HTTP/\\S+\\s+200\\b", RegexOption.IGNORE_CASE)
                            .containsMatchIn(proxyStatus.trim())
                        if (!is200) {
                            error("Proxy rechazó túnel CONNECT ($proxyStatus)")
                        }
                        if (effectiveMethod == "CONNECT") {
                            tunnelOnlyResponse = proxyStatus to proxyHeaders
                            sock
                        } else if (wantTls) {
                            val sslFactory = SSLSocketFactory.getDefault() as SSLSocketFactory
                            (sslFactory.createSocket(sock, cleanHost, effectivePort, true) as SSLSocket).apply {
                                val params = sslParameters
                                if (isValidSniHostname(cleanHost)) {
                                    params.serverNames = listOf(SNIHostName(cleanHost))
                                }
                                params.endpointIdentificationAlgorithm = "HTTPS"
                                sslParameters = params
                                startHandshake()
                            }
                        } else {
                            sock
                        }
                    } else if (!useProxy && wantTls) {
                        val sslFactory = SSLSocketFactory.getDefault() as SSLSocketFactory
                        (sslFactory.createSocket(sock, cleanHost, connectPort, true) as SSLSocket).apply {
                            val params = sslParameters
                            if (isValidSniHostname(cleanHost)) {
                                params.serverNames = listOf(SNIHostName(cleanHost))
                            }
                            params.endpointIdentificationAlgorithm = "HTTPS"
                            sslParameters = params
                            startHandshake()
                        }
                    } else {
                        sock
                    }
                } catch (t: Throwable) {
                    runCatching { sock.close() }
                    throw t
                }

                activeSock.use { s ->
                    val precomputed = tunnelOnlyResponse
                    if (precomputed != null) {
                        statusLine = precomputed.first
                        headers.putAll(precomputed.second)
                    } else {
                        val reqTarget = if (useProxy && !wantTls && effectiveMethod != "CONNECT") {
                            "http://$cleanHost:$effectivePort/"
                        } else if (effectiveMethod == "CONNECT") {
                            "$cleanHost:$effectivePort"
                        } else {
                            "/"
                        }
                        val req = "$effectiveMethod $reqTarget HTTP/1.1\r\n" +
                            "Host: $cleanHost\r\n" +
                            "User-Agent: Mozilla/5.0 (Linux; Android 14; AeroTunnelPro/3.0)\r\n" +
                            "Connection: close\r\n\r\n"
                        val out = s.getOutputStream()
                        out.write(req.toByteArray(Charsets.ISO_8859_1))
                        out.flush()

                        val reader = s.getInputStream().bufferedReader(Charsets.ISO_8859_1)
                        statusLine = reader.readLine().orEmpty()
                        while (true) {
                            val line = reader.readLine() ?: break
                            if (line.isBlank()) break
                            val idx = line.indexOf(':')
                            if (idx > 0) {
                                headers[line.substring(0, idx).trim()] = line.substring(idx + 1).trim()
                            }
                        }
                    }
                }
            }

            logs += "Host: $cleanHost:$effectivePort ($effectiveMethod)"
            if (proxyHost.isNotBlank()) {
                logs += "Vía Proxy: ${proxyHost.trim()}:$proxyPort"
            }
            logs += "✓ Respuesta: ${statusLine.ifBlank { "Conexión establecida" }}"
            headers.entries.firstOrNull { it.key.equals("Server", ignoreCase = true) }?.let {
                logs += "Server: ${it.value}"
            }
            headers.entries.firstOrNull { it.key.equals("Location", ignoreCase = true) }?.let {
                logs += "Location: ${it.value}"
            }
            val cfRay = headers.entries.firstOrNull { it.key.equals("CF-RAY", ignoreCase = true) }?.value
            val isCloudflare = cfRay != null || headers.values.any { it.contains("cloudflare", ignoreCase = true) }
            if (isCloudflare) {
                logs += "★ CDN Detectada: Cloudflare${if (cfRay != null) " (CF-RAY: $cfRay)" else ""}"
            }
            logs += "Latencia HTTP: $elapsed ms [OK]"

            NetworkScanResult(
                success = statusLine.isNotEmpty(),
                lines = logs,
                latencyMs = elapsed,
                targetValue = cleanHost,
                secondaryValue = statusLine
            )
        } catch (e: Exception) {
            logs += "Host: $cleanHost:$effectivePort"
            logs += "✗ Error Host Checker: ${e.message ?: "Tiempo agotado"}"
            NetworkScanResult(false, logs)
        }
    }

    suspend fun huntLocalIpPrefixes(prefixesSpec: String): NetworkScanResult =
        withContext(Dispatchers.IO) {
            val prefixes = prefixesSpec.split(",", ";")
                .map { it.trim() }
                .filter { it.isNotEmpty() }
            val interfaces = getLocalIpv4Addresses()
            val logs = mutableListOf<String>()
            var matchedIp: String? = null

            if (prefixes.isEmpty()) {
                logs += "• Ingresa prefijos IP separados por ; (ej. 10.;100.80.;192.168.)"
                interfaces.forEach { logs += "→ Interfaz actual: $it" }
                return@withContext NetworkScanResult(false, logs)
            }

            interfaces.forEach { ifaceLine ->
                val ip = ifaceLine.substringAfter(": ").trim()
                val match = prefixes.firstOrNull { p -> ip.startsWith(p) }
                if (match != null) {
                    if (matchedIp == null) matchedIp = ip
                    logs += "✓ COINCIDENCIA ($match) en $ifaceLine [OK]"
                } else {
                    logs += "• $ifaceLine (no coincide)"
                }
            }

            if (matchedIp == null) {
                logs += "✗ Ninguna IP local coincide con: ${prefixes.joinToString(", ")}"
                logs += "Tip: Activa/desactiva Modo Avión para renovar tu IP móvil."
            }
            NetworkScanResult(
                success = matchedIp != null,
                lines = logs,
                targetValue = matchedIp
            )
        }

    suspend fun fetchSubscriptionText(
        url: String,
        maxBytes: Int = 2 * 1024 * 1024
    ): NetworkScanResult =
        withContext(Dispatchers.IO) {
            val cleanUrl = url.trim()
            val logs = mutableListOf<String>()
            if (!cleanUrl.startsWith("https://", ignoreCase = true)) {
                logs += "✗ Solo se permiten suscripciones HTTPS seguras (usa https://)"
                return@withContext NetworkScanResult(false, logs)
            }
            try {
                var body = ""
                val elapsed = measureTimeMillis {
                    val vpnHttpPort = if (AeroVpnService.vpnState.value.isConnected) {
                        AeroVpnService.activeLocalHttpProxyPort
                    } else {
                        -1
                    }
                    val proxy = if (vpnHttpPort > 0) {
                        Proxy(Proxy.Type.HTTP, InetSocketAddress("127.0.0.1", vpnHttpPort))
                    } else {
                        Proxy.NO_PROXY
                    }
                    var currentUrl = URL(cleanUrl)
                    var redirectsLeft = 3
                    while (true) {
                        val targetHost = currentUrl.host.orEmpty()
                        if (!currentUrl.protocol.equals("https", ignoreCase = true) ||
                            AeroWifiProxyServer.isForbiddenProxyTarget(targetHost, allowUnresolvedDomain = vpnHttpPort > 0)
                        ) {
                            error("Destino de suscripción bloqueado por seguridad ($targetHost)")
                        }
                        val conn = openConnectionWithOptionalLocalProxy(currentUrl, proxy).apply {
                            requestMethod = "GET"
                            instanceFollowRedirects = false
                            connectTimeout = 8000
                            readTimeout = 8000
                            setRequestProperty("User-Agent", "AeroTunnelPro/3.0")
                        }
                        try {
                            val code = conn.responseCode
                            if (code in setOf(301, 302, 303, 307, 308) && redirectsLeft > 0) {
                                val loc = conn.getHeaderField("Location").orEmpty().trim()
                                if (loc.isBlank()) error("Redirección HTTP $code sin Location")
                                currentUrl = URL(currentUrl, loc)
                                redirectsLeft--
                                continue
                            }
                            val stream = if (code in 200..299) conn.inputStream else conn.errorStream
                            val out = ByteArrayOutputStream()
                            if (stream != null) {
                                stream.use { input ->
                                    val buf = ByteArray(8192)
                                    while (true) {
                                        val read = input.read(buf)
                                        if (read <= 0) break
                                        if (out.size() + read > maxBytes) {
                                            error("Respuesta excede el límite de ${maxBytes / 1024} KB")
                                        }
                                        out.write(buf, 0, read)
                                    }
                                }
                            }
                            body = out.toString(Charsets.UTF_8.name())
                            if (code !in 200..299) {
                                error("HTTP $code")
                            }
                            break
                        } finally {
                            conn.disconnect()
                        }
                    }
                }
                logs += "✓ Suscripción descargada (${body.length} bytes en $elapsed ms) [OK]"
                NetworkScanResult(
                    success = body.isNotBlank(),
                    lines = logs,
                    latencyMs = elapsed,
                    targetValue = body
                )
            } catch (e: Exception) {
                logs += "✗ Error descargando suscripción: ${e.message ?: "Error de red"}"
                NetworkScanResult(false, logs)
            }
        }

    suspend fun inspectWifiZone(proxySpec: String): NetworkScanResult =
        withContext(Dispatchers.IO) {
            val logs = mutableListOf<String>()
            val port = proxySpec.substringAfter(":", "8080").toIntOrNull()?.coerceIn(1, 65535) ?: 8080
            getLocalIpv4Addresses().forEach { logs += "✓ Interfaz $it" }

            if (AeroWifiProxyServer.isRunning.value) {
                logs += "✓ Proxy Wi-Fi ACTIVO en :${AeroWifiProxyServer.activePort.value} (Clientes: ${AeroWifiProxyServer.connectedClients.value}) [OK]"
                NetworkScanResult(true, logs, targetValue = AeroWifiProxyServer.activePort.value.toString())
            } else {
                try {
                    ServerSocket(port).use { server ->
                        server.reuseAddress = true
                        logs += "✓ Puerto :$port disponible para Proxy HTTP/SOCKS [OK]"
                    }
                    NetworkScanResult(true, logs, targetValue = port.toString())
                } catch (e: Exception) {
                    logs += "Estado puerto :$port -> ${e.message ?: "en uso"}"
                    NetworkScanResult(false, logs)
                }
            }
        }
}
