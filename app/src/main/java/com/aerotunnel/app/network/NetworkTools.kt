package com.aerotunnel.app.network

import com.aerotunnel.app.vpn.AeroVpnService
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.HttpURLConnection
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.Proxy
import java.net.ServerSocket
import java.net.Socket
import java.net.URI
import java.net.URL
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import java.util.Collections
import java.util.Locale
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.atomic.AtomicInteger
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

    private val splitTagRegex = Regex("\\[(?:instant_|delay_)?split]", RegexOption.IGNORE_CASE)
    private val rotateTagRegex = Regex("\\[rotate=([^\\]]+)]", RegexOption.IGNORE_CASE)
    private val rotateCounter = AtomicInteger(0)

    fun hasDelaySplit(rawPayload: String): Boolean =
        rawPayload.contains("[delay_split]", ignoreCase = true)

    fun expandPayload(
        rawPayload: String,
        serverHost: String,
        serverPort: Int,
        sniHost: String = "cdn.aerotunnel.net",
        proxyUser: String = "",
        proxyPass: String = ""
    ): List<String> {
        val cleanHost = serverHost.trim().ifBlank { "1.1.1.1" }
        val callIdx = rotateCounter.getAndIncrement() and Int.MAX_VALUE

        val sniCandidates = sniHost.split(";")
            .map { it.trim() }
            .filter { it.isNotEmpty() }
        val cleanSni = if (sniCandidates.isNotEmpty()) {
            sniCandidates[callIdx % sniCandidates.size]
        } else {
            cleanHost
        }

        val authHeader = if (proxyUser.isNotBlank() || proxyPass.isNotBlank()) {
            val encoded = Base64.getEncoder()
                .encodeToString("$proxyUser:$proxyPass".toByteArray(Charsets.UTF_8))
            "Proxy-Authorization: Basic $encoded\r\n"
        } else {
            ""
        }
        val randomToken = UUID.randomUUID().toString().replace("-", "").take(8)

        val source = rawPayload.trim().ifBlank {
            "CONNECT [host_port] [protocol][crlf]Host: [sni][crlf]Connection: Keep-Alive[crlf][crlf]"
        }

        val rotated = rotateTagRegex.replace(source) { match ->
            val options = match.groupValues[1].split(";")
                .map { it.trim() }
                .filter { it.isNotEmpty() }
            if (options.isEmpty()) cleanSni else options[callIdx % options.size]
        }

        val normalized = rotated
            .replace("[crlf]\r\n", "[crlf]", ignoreCase = true)
            .replace("[crlf]\n", "[crlf]", ignoreCase = true)
            .replace("[lf]\r\n", "[lf]", ignoreCase = true)
            .replace("[lf]\n", "[lf]", ignoreCase = true)
            .replace("\r\n", "\n")

        val segments = normalized.split(splitTagRegex)
            .map { segment ->
                segment
                    .replace("[real_raw]", "CONNECT $cleanHost:$serverPort HTTP/1.1\r\n\r\n", ignoreCase = true)
                    .replace("[netData]", "CONNECT $cleanHost:$serverPort HTTP/1.1", ignoreCase = true)
                    .replace("[raw]", "CONNECT $cleanHost:$serverPort HTTP/1.1", ignoreCase = true)
                    .replace("[ssh]", "$cleanHost:$serverPort", ignoreCase = true)
                    .replace("[ip_port]", "$cleanHost:$serverPort", ignoreCase = true)
                    .replace("[method]", "CONNECT", ignoreCase = true)
                    .replace("[host_port]", "$cleanHost:$serverPort", ignoreCase = true)
                    .replace("[host]", cleanHost, ignoreCase = true)
                    .replace("[port]", serverPort.toString(), ignoreCase = true)
                    .replace("[sni]", cleanSni, ignoreCase = true)
                    .replace("[protocol]", "HTTP/1.1", ignoreCase = true)
                    .replace("[auth]", authHeader, ignoreCase = true)
                    .replace("[random]", randomToken, ignoreCase = true)
                    .replace(
                        "[ua]",
                        "Mozilla/5.0 (Linux; Android 14; AeroTunnelPro/3.0)",
                        ignoreCase = true
                    )
                    .replace("[lfcr]", "\n\r", ignoreCase = true)
                    .replace("[crlf]", "\r\n", ignoreCase = true)
                    .replace("[lf]", "\n", ignoreCase = true)
                    .replace("[cr]", "\r", ignoreCase = true)
                    .let { replaced ->
                        if (replaced.contains("\n") && !replaced.contains("\r\n")) {
                            replaced.replace("\n", "\r\n")
                        } else {
                            replaced
                        }
                    }
            }
            .filter { it.isNotEmpty() }

        return if (segments.isEmpty()) {
            listOf("CONNECT $cleanHost:$serverPort HTTP/1.1\r\nHost: $cleanSni\r\n\r\n")
        } else {
            segments
        }
    }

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

    object AeroWifiProxyServer {
        private val _isRunning = MutableStateFlow(false)
        val isRunning: StateFlow<Boolean> = _isRunning.asStateFlow()

        private val _activePort = MutableStateFlow(8080)
        val activePort: StateFlow<Int> = _activePort.asStateFlow()

        private val _connectedClients = MutableStateFlow(0)
        val connectedClients: StateFlow<Int> = _connectedClients.asStateFlow()

        private val _bindAddresses = MutableStateFlow<List<String>>(emptyList())
        val bindAddresses: StateFlow<List<String>> = _bindAddresses.asStateFlow()

        private val _sessionUser = MutableStateFlow("aero")
        val sessionUser: StateFlow<String> = _sessionUser.asStateFlow()

        private val _sessionPass = MutableStateFlow("")
        val sessionPass: StateFlow<String> = _sessionPass.asStateFlow()

        @Volatile
        private var requireAuthFlag: Boolean = true

        private val activeSockets: MutableSet<Socket> = ConcurrentHashMap.newKeySet()

        private var serverSocket: ServerSocket? = null
        private var sessionScope: CoroutineScope? = null
        private var acceptJob: Job? = null

        private fun generateSessionPassword(): String {
            val alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789"
            val rng = SecureRandom()
            return buildString(10) {
                repeat(10) { append(alphabet[rng.nextInt(alphabet.length)]) }
            }
        }

        internal fun isForbiddenProxyTarget(host: String): Boolean {
            val clean = host.trim().trim('[', ']').lowercase(Locale.US)
            if (clean.isEmpty() ||
                clean == "localhost" ||
                clean.endsWith(".localhost") ||
                clean.endsWith(".local") ||
                clean == "0.0.0.0" ||
                clean == "::" ||
                clean == "::1"
            ) {
                return true
            }
            val looksLikeIpLiteral = clean.contains(':') || clean.all { it.isDigit() || it == '.' }
            val resolved = runCatching { InetAddress.getAllByName(clean) }.getOrNull()
            if (resolved == null) {
                return looksLikeIpLiteral
            }
            return resolved.any { addr ->
                if (addr.isLoopbackAddress ||
                    addr.isAnyLocalAddress ||
                    addr.isLinkLocalAddress ||
                    addr.isSiteLocalAddress ||
                    addr.isMulticastAddress
                ) {
                    return@any true
                }
                val bytes = addr.address
                if (bytes.size == 4) {
                    val b0 = bytes[0].toInt() and 0xFF
                    val b1 = bytes[1].toInt() and 0xFF
                    // 0.0.0.0/8 o 100.64.0.0/10 (CGNAT)
                    b0 == 0 || (b0 == 100 && (b1 and 0xC0) == 64)
                } else if (bytes.size == 16) {
                    val b0 = bytes[0].toInt() and 0xFF
                    // ULA fc00::/7
                    (b0 and 0xFE) == 0xFC
                } else {
                    false
                }
            }
        }

        @Synchronized
        fun start(
            port: Int = 8080,
            requireAuth: Boolean = true,
            authUser: String = "aero",
            authPass: String = "",
            onLog: (String) -> Unit = {}
        ): NetworkScanResult {
            val validPort = port.coerceIn(0, 65535)
            val existing = serverSocket
            if (existing != null && !existing.isClosed && _isRunning.value) {
                if (validPort == 0 || validPort == _activePort.value) {
                    val lines = buildList {
                        add("✓ Proxy Wi-Fi ya activo en :${_activePort.value} [OK]")
                        if (requireAuthFlag) {
                            add("→ Usuario: ${_sessionUser.value} • Clave: ${_sessionPass.value}")
                        }
                        _bindAddresses.value.forEach { add("→ Escuchando en $it:${_activePort.value}") }
                    }
                    return NetworkScanResult(
                        success = true,
                        lines = lines,
                        targetValue = _activePort.value.toString()
                    )
                }
                stop(onLog)
            }

            return try {
                val cleanUser = authUser.trim().ifBlank { "aero" }
                val effectivePass = if (requireAuth) authPass.trim().ifBlank { generateSessionPassword() } else ""
                val server = ServerSocket().apply {
                    reuseAddress = true
                    bind(InetSocketAddress("0.0.0.0", validPort))
                }
                val boundPort = server.localPort
                val ips = getLocalIpv4Addresses().map { it.substringAfter(": ").trim() }

                serverSocket = server
                requireAuthFlag = requireAuth
                _sessionUser.value = cleanUser
                _sessionPass.value = effectivePass
                _activePort.value = boundPort
                _connectedClients.value = 0
                _bindAddresses.value = ips
                _isRunning.value = true

                val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
                sessionScope = scope
                acceptJob = scope.launch {
                    while (isActive && !server.isClosed) {
                        val client = try {
                            server.accept()
                        } catch (_: Exception) {
                            break
                        }
                        val remoteAddr = client.inetAddress
                        if (remoteAddr == null || (!remoteAddr.isLoopbackAddress && !remoteAddr.isSiteLocalAddress)) {
                            runCatching { client.close() }
                            continue
                        }
                        activeSockets.add(client)
                        val launched = AeroRelayPool.tryLaunch(scope) {
                            _connectedClients.update { it + 1 }
                            try {
                                handleProxyClient(client)
                            } finally {
                                activeSockets.remove(client)
                                _connectedClients.update { (it - 1).coerceAtLeast(0) }
                                runCatching { client.close() }
                            }
                        }
                        if (launched == null) {
                            activeSockets.remove(client)
                            runCatching {
                                client.getOutputStream().write(
                                    "HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n"
                                        .toByteArray(Charsets.ISO_8859_1)
                                )
                            }
                            runCatching { client.close() }
                        }
                    }
                }

                val lines = buildList {
                    add("✓ Proxy HTTP/CONNECT iniciado en puerto :$boundPort [OK]")
                    if (requireAuth) {
                        add("→ Usuario: $cleanUser • Clave: $effectivePass")
                    }
                    ips.forEach { ip ->
                        add("→ Configura Proxy Wi-Fi: $ip:$boundPort")
                    }
                }
                lines.forEach(onLog)
                NetworkScanResult(
                    success = true,
                    lines = lines,
                    targetValue = boundPort.toString()
                )
            } catch (e: Exception) {
                _isRunning.value = false
                val msg = "✗ No se pudo iniciar Proxy Wi-Fi en :$validPort (${e.message ?: "error"})"
                onLog(msg)
                NetworkScanResult(success = false, lines = listOf(msg))
            }
        }

        @Synchronized
        fun stop(onLog: (String) -> Unit = {}): NetworkScanResult {
            val port = _activePort.value
            runCatching { serverSocket?.close() }
            serverSocket = null
            activeSockets.forEach { sock -> runCatching { sock.close() } }
            activeSockets.clear()
            acceptJob?.cancel()
            acceptJob = null
            sessionScope?.coroutineContext?.get(Job)?.cancel()
            sessionScope = null
            _isRunning.value = false
            _connectedClients.value = 0
            _sessionPass.value = ""

            val line = "Proxy Wi-Fi detenido (puerto :$port) [OK]"
            onLog(line)
            return NetworkScanResult(success = true, lines = listOf(line))
        }

        private fun isAuthorizedRequest(headerLines: List<String>): Boolean {
            if (!requireAuthFlag) return true
            val authLine = headerLines.firstOrNull {
                it.startsWith("Proxy-Authorization:", ignoreCase = true)
            } ?: return false
            val authValue = authLine.substringAfter(":", "").trim()
            if (!authValue.startsWith("Basic ", ignoreCase = true)) return false
            val b64Token = authValue.substring(6).trim()
            val decodedBytes = runCatching { Base64.getDecoder().decode(b64Token) }.getOrNull() ?: return false
            val expectedBytes = "${_sessionUser.value}:${_sessionPass.value}".toByteArray(Charsets.UTF_8)
            return MessageDigest.isEqual(decodedBytes, expectedBytes)
        }

        private suspend fun handleProxyClient(client: Socket) {
            client.soTimeout = 15_000
            val clientIn = client.getInputStream()
            val clientOut = client.getOutputStream()

            val headerData = readHttpHeaderBytes(clientIn) ?: return
            val headerEndIdx = headerData.headerEndIndex
            val headerText = String(headerData.bytes, 0, headerEndIdx, Charsets.ISO_8859_1)
            val lines = headerText.split("\r\n")
            val requestLine = lines.firstOrNull()?.trim() ?: return
            val parts = requestLine.split(" ")
            if (parts.size < 2) return

            if (!isAuthorizedRequest(lines.drop(1))) {
                runCatching {
                    clientOut.write(
                        ("HTTP/1.1 407 Proxy Authentication Required\r\n" +
                            "Proxy-Authenticate: Basic realm=\"AeroTunnel Hotshare\"\r\n" +
                            "Connection: close\r\n\r\n").toByteArray(Charsets.ISO_8859_1)
                    )
                    clientOut.flush()
                }
                return
            }

            val method = parts[0].uppercase(Locale.US)
            val target = parts[1]
            val version = parts.getOrElse(2) { "HTTP/1.1" }
            val leftoverOffset = headerData.bodyStartOffset
            val leftoverLen = (headerData.bytes.size - leftoverOffset).coerceAtLeast(0)
            val hostHeader = lines.drop(1)
                .firstOrNull { it.startsWith("Host:", ignoreCase = true) }
                ?.substringAfter(":")?.trim()

            val targetHostForCheck = if (method == "CONNECT") {
                parseHostPort(target, 443).first
            } else {
                parseHttpTarget(target, hostHeader).first
            }
            if (isForbiddenProxyTarget(targetHostForCheck)) {
                runCatching {
                    clientOut.write(
                        "HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n".toByteArray(Charsets.ISO_8859_1)
                    )
                    clientOut.flush()
                }
                return
            }

            var upstream: Socket? = null
            try {
                val vpnHttpPort = if (AeroVpnService.vpnState.value.isConnected) {
                    AeroVpnService.activeLocalHttpProxyPort
                } else {
                    -1
                }
                if (vpnHttpPort > 0) {
                    val sock = Socket().also {
                        upstream = it
                        activeSockets.add(it)
                    }
                    sock.connect(InetSocketAddress("127.0.0.1", vpnHttpPort), 8000)
                    sock.soTimeout = 0
                    client.soTimeout = 0
                    val sanitizedHeader = buildString {
                        append(requestLine).append("\r\n")
                        lines.drop(1).forEach { hdr ->
                            if (hdr.isNotBlank() && !hdr.startsWith("Proxy-Authorization:", ignoreCase = true)) {
                                append(hdr).append("\r\n")
                            }
                        }
                        append("\r\n")
                    }.toByteArray(Charsets.ISO_8859_1)
                    val upOut = sock.getOutputStream()
                    upOut.write(sanitizedHeader)
                    if (leftoverLen > 0) {
                        upOut.write(headerData.bytes, leftoverOffset, leftoverLen)
                    }
                    upOut.flush()
                    relayBidirectional(client, sock)
                } else if (method == "CONNECT") {
                    val (host, port) = parseHostPort(target, 443)
                    val sock = Socket().also {
                        upstream = it
                        activeSockets.add(it)
                    }
                    sock.connect(InetSocketAddress(host, port), 8000)
                    sock.soTimeout = 0
                    client.soTimeout = 0

                    clientOut.write(
                        "HTTP/1.1 200 Connection Established\r\nProxy-Agent: AeroTunnel-Pro/3.0\r\n\r\n"
                            .toByteArray(Charsets.ISO_8859_1)
                    )
                    clientOut.flush()

                    if (leftoverLen > 0) {
                        sock.getOutputStream().write(headerData.bytes, leftoverOffset, leftoverLen)
                        sock.getOutputStream().flush()
                    }

                    relayBidirectional(client, sock)
                } else {
                    val (host, port, requestPath) = parseHttpTarget(target, hostHeader)
                    if (host.isBlank()) return

                    val sock = Socket().also {
                        upstream = it
                        activeSockets.add(it)
                    }
                    sock.connect(InetSocketAddress(host, port), 8000)
                    sock.soTimeout = 0
                    client.soTimeout = 0

                    val rebuilt = buildString {
                        append("$method $requestPath $version\r\n")
                        lines.drop(1).forEach { hdr ->
                            if (hdr.isNotBlank() &&
                                !hdr.startsWith("Proxy-Connection:", ignoreCase = true) &&
                                !hdr.startsWith("Proxy-Authorization:", ignoreCase = true)
                            ) {
                                append("$hdr\r\n")
                            }
                        }
                        append("Connection: close\r\n\r\n")
                    }

                    val upOut = sock.getOutputStream()
                    upOut.write(rebuilt.toByteArray(Charsets.ISO_8859_1))
                    if (leftoverLen > 0) {
                        upOut.write(headerData.bytes, leftoverOffset, leftoverLen)
                    }
                    upOut.flush()

                    relayBidirectional(client, sock)
                }
            } catch (_: Exception) {
                runCatching {
                    clientOut.write("HTTP/1.1 502 Bad Gateway\r\n\r\n".toByteArray(Charsets.ISO_8859_1))
                    clientOut.flush()
                }
            } finally {
                upstream?.let {
                    activeSockets.remove(it)
                    runCatching { it.close() }
                }
            }
        }

        private suspend fun relayBidirectional(client: Socket, upstream: Socket) = coroutineScope {
            val clientIn = client.getInputStream()
            val clientOut = client.getOutputStream()
            val upIn = upstream.getInputStream()
            val upOut = upstream.getOutputStream()

            try {
                val job1 = launch(AeroRelayPool.dispatcher) {
                    copyStream(clientIn, upOut)
                    runCatching { upstream.shutdownOutput() }
                }
                val job2 = launch(AeroRelayPool.dispatcher) {
                    copyStream(upIn, clientOut)
                    runCatching { client.shutdownOutput() }
                }
                job1.join()
                job2.join()
            } catch (_: RejectedExecutionException) {
                runCatching { upstream.close() }
                runCatching { client.close() }
            }
        }

        private fun copyStream(input: InputStream, output: OutputStream) {
            val buffer = ByteArray(16 * 1024)
            try {
                while (true) {
                    val read = input.read(buffer)
                    if (read <= 0) break
                    output.write(buffer, 0, read)
                    output.flush()
                }
            } catch (_: Exception) {
                // Socket cerrado al finalizar la sesión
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
                val crlfIdx = indexOfCrlfCrlf(current)
                if (crlfIdx >= 0) {
                    return HeaderReadResult(current, crlfIdx, crlfIdx + 4)
                }
            }
            return null
        }

        private fun indexOfCrlfCrlf(data: ByteArray): Int {
            for (i in 0..data.size - 4) {
                if (data[i] == '\r'.code.toByte() &&
                    data[i + 1] == '\n'.code.toByte() &&
                    data[i + 2] == '\r'.code.toByte() &&
                    data[i + 3] == '\n'.code.toByte()
                ) {
                    return i
                }
            }
            return -1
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
                            val pingConn = URL("https://cp.cloudflare.com/generate_204")
                                .openConnection(javaProxy) as HttpURLConnection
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
                    val conn = URL("https://speed.cloudflare.com/__down?bytes=500000").openConnection(javaProxy)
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
                }.coerceAtLeast(1L)

                val dlMbps = (totalBytes * 8.0) / (dlMs / 1000.0) / 1_000_000.0

                val ulBytes = 128 * 1024
                val ulMbps = runCatching {
                    val payloadBytes = ByteArray(ulBytes) { 0x41 }
                    val ulMs = measureTimeMillis {
                        val conn = (URL("https://speed.cloudflare.com/__up").openConnection(javaProxy) as HttpURLConnection).apply {
                            requestMethod = "POST"
                            doOutput = true
                            connectTimeout = 4500
                            readTimeout = 4500
                            setFixedLengthStreamingMode(payloadBytes.size)
                            setRequestProperty("Content-Type", "application/octet-stream")
                        }
                        conn.outputStream.use { it.write(payloadBytes) }
                        runCatching { conn.inputStream.use { it.readBytes() } }
                        conn.disconnect()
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
            .removePrefix("https://")
            .removePrefix("http://")
            .substringBefore("/")
        val cleanHost = cleanTarget.substringBefore(":").ifBlank { "www.google.com" }
        val effectivePort = cleanTarget.substringAfter(":", "").toIntOrNull()?.coerceIn(1, 65535) ?: port
        val effectiveMethod = method.trim().uppercase(Locale.US).ifBlank { "HEAD" }
        val logs = mutableListOf<String>()

        try {
            var statusLine = ""
            val headers = linkedMapOf<String, String>()
            val elapsed = measureTimeMillis {
                val useProxy = proxyHost.trim().isNotEmpty()
                val connectHost = if (useProxy) proxyHost.trim() else cleanHost
                val connectPort = if (useProxy) proxyPort.coerceIn(1, 65535) else effectivePort

                val sock = Socket()
                val activeSock: Socket = try {
                    sock.connect(InetSocketAddress(connectHost, connectPort), 4500)
                    sock.soTimeout = 4500
                    if (useTls || (!useProxy && effectivePort == 443)) {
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
                    val reqTarget = if (useProxy && effectiveMethod != "CONNECT") {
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
                    val conn = (URL(cleanUrl).openConnection(proxy) as HttpURLConnection).apply {
                        requestMethod = "GET"
                        connectTimeout = 8000
                        readTimeout = 8000
                        setRequestProperty("User-Agent", "AeroTunnelPro/3.0")
                    }
                    try {
                        val code = conn.responseCode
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
                    } finally {
                        conn.disconnect()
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
