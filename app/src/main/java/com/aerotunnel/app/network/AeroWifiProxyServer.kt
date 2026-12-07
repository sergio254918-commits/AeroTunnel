package com.aerotunnel.app.network

import com.aerotunnel.app.vpn.AeroVpnService
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.RejectedExecutionException

/**
 * Servidor proxy HTTP/CONNECT para compartir conexión VPN por Wi-Fi/Hotspot local (RFC 1918),
 * con autenticación Proxy-Authorization Basic, bloqueo anti-SSRF/anti-DNS-rebinding y
 * protección contra request smuggling sobre conexiones persistentes.
 */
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

    private val HEX_OR_DEC_SEGMENT = Regex("^(?:0[xX][0-9a-fA-F]+|[0-9]+)$")
    private val CANONICAL_DEC_OCTET = Regex("^(?:0|[1-9][0-9]{0,2})$")

    private fun isForbiddenIpv4Bytes(b0: Int, b1: Int, b2: Int, b3: Int): Boolean =
        b0 == 0 ||
            b0 == 10 ||
            b0 == 127 ||
            (b0 == 100 && (b1 and 0xC0) == 64) ||
            (b0 == 169 && b1 == 254) ||
            (b0 == 172 && b1 in 16..31) ||
            (b0 == 192 && b1 == 0 && b2 == 0) ||
            (b0 == 192 && b1 == 168) ||
            (b0 == 198 && (b1 == 18 || b1 == 19)) ||
            b0 >= 224

    private fun isForbiddenAddress(addr: InetAddress): Boolean {
        if (addr.isLoopbackAddress ||
            addr.isAnyLocalAddress ||
            addr.isLinkLocalAddress ||
            addr.isSiteLocalAddress ||
            addr.isMulticastAddress
        ) {
            return true
        }
        val bytes = addr.address
        return if (bytes.size == 4) {
            isForbiddenIpv4Bytes(
                bytes[0].toInt() and 0xFF,
                bytes[1].toInt() and 0xFF,
                bytes[2].toInt() and 0xFF,
                bytes[3].toInt() and 0xFF
            )
        } else if (bytes.size == 16) {
            val b0 = bytes[0].toInt() and 0xFF
            val b1 = bytes[1].toInt() and 0xFF
            val b2 = bytes[2].toInt() and 0xFF
            val b3 = bytes[3].toInt() and 0xFF
            // ULA fc00::/7 o multicast ff00::/8
            if ((b0 and 0xFE) == 0xFC || b0 == 0xFF) return true
            // IPv4-compatible ::/96
            val isV4Compatible = (0 until 12).all { bytes[it].toInt() == 0 }
            if (isV4Compatible) {
                return isForbiddenIpv4Bytes(
                    bytes[12].toInt() and 0xFF,
                    bytes[13].toInt() and 0xFF,
                    bytes[14].toInt() and 0xFF,
                    bytes[15].toInt() and 0xFF
                )
            }
            // NAT64 well-known prefix 64:ff9b::/96
            val isNat64 = b0 == 0x00 && b1 == 0x64 && b2 == 0xFF && b3 == 0x9B &&
                (4 until 12).all { bytes[it].toInt() == 0 }
            if (isNat64) {
                return isForbiddenIpv4Bytes(
                    bytes[12].toInt() and 0xFF,
                    bytes[13].toInt() and 0xFF,
                    bytes[14].toInt() and 0xFF,
                    bytes[15].toInt() and 0xFF
                )
            }
            // 6to4 2002::/16
            val is6to4 = b0 == 0x20 && b1 == 0x02
            if (is6to4) {
                return isForbiddenIpv4Bytes(
                    b2,
                    b3,
                    bytes[4].toInt() and 0xFF,
                    bytes[5].toInt() and 0xFF
                )
            }
            false
        } else {
            false
        }
    }

    private fun isObfuscatedNumericIpv4(clean: String): Boolean {
        if (clean.isEmpty() || clean.contains(':')) return false
        val parts = clean.split('.')
        if (parts.isEmpty() || parts.size > 4) return false
        if (!parts.all { HEX_OR_DEC_SEGMENT.matches(it) }) return false
        if (parts.size != 4) return true
        val isCanonicalDecimal = parts.all { part ->
            CANONICAL_DEC_OCTET.matches(part) && (part.toIntOrNull() in 0..255)
        }
        return !isCanonicalDecimal
    }

    private fun isForbiddenHostLiteral(clean: String): Boolean =
        clean.isEmpty() ||
            clean == "localhost" ||
            clean.endsWith(".localhost") ||
            clean.endsWith(".local") ||
            clean.endsWith(".internal") ||
            clean.endsWith(".home.arpa") ||
            clean.endsWith(".lan") ||
            clean == "metadata.google.internal" ||
            clean == "metadata.goog" ||
            clean == "0.0.0.0" ||
            clean == "::" ||
            clean == "::1" ||
            isObfuscatedNumericIpv4(clean)

    internal fun isForbiddenProxyTarget(
        host: String,
        allowUnresolvedDomain: Boolean = false
    ): Boolean {
        val clean = host.trim().trim('[', ']').trimEnd('.').lowercase(Locale.US)
        if (isForbiddenHostLiteral(clean)) {
            return true
        }
        val looksLikeIpLiteral = clean.contains(':') || clean.all { it.isDigit() || it == '.' }
        val resolved = runCatching { InetAddress.getAllByName(clean) }.getOrNull()
        if (resolved == null || resolved.isEmpty()) {
            return if (allowUnresolvedDomain && !looksLikeIpLiteral) false else true
        }
        return resolved.any { isForbiddenAddress(it) }
    }

    internal fun resolveSafeTargetAddress(host: String): InetAddress? {
        val clean = host.trim().trim('[', ']').trimEnd('.').lowercase(Locale.US)
        if (isForbiddenHostLiteral(clean)) return null
        val resolved = runCatching { InetAddress.getAllByName(clean) }.getOrNull() ?: return null
        if (resolved.isEmpty() || resolved.any { isForbiddenAddress(it) }) return null
        return resolved.first()
    }

    internal fun hasConflictingFramingHeaders(headerLines: List<String>): Boolean {
        var hasTransferEncoding = false
        val contentLengthValues = mutableListOf<Long>()
        for (line in headerLines) {
            when {
                line.startsWith("Transfer-Encoding:", ignoreCase = true) -> {
                    hasTransferEncoding = true
                }
                line.startsWith("Content-Length:", ignoreCase = true) -> {
                    val rawVal = line.substringAfter(":", "").trim()
                    if (rawVal.isEmpty()) return true
                    val parts = rawVal.split(",")
                    for (part in parts) {
                        val parsed = part.trim().toLongOrNull()
                        if (parsed == null || parsed < 0L) return true
                        contentLengthValues.add(parsed)
                    }
                }
            }
        }
        if (hasTransferEncoding && contentLengthValues.isNotEmpty()) return true
        if (contentLengthValues.distinct().size > 1) return true
        return false
    }

    internal fun extractRequestBodyLimit(headerLines: List<String>): Long {
        val hasChunked = headerLines.any {
            it.startsWith("Transfer-Encoding:", ignoreCase = true) &&
                it.substringAfter(":", "").contains("chunked", ignoreCase = true)
        }
        if (hasChunked) return -1L
        val contentLengthLine = headerLines.firstOrNull {
            it.startsWith("Content-Length:", ignoreCase = true)
        } ?: return 0L
        return contentLengthLine.substringAfter(":", "").trim().toLongOrNull()?.coerceAtLeast(0L) ?: 0L
    }

    private fun copyExactBytes(input: InputStream, output: OutputStream, maxBytes: Long) {
        var remaining = maxBytes
        val buffer = ByteArray(16 * 1024)
        while (remaining > 0L) {
            val toRead = minOf(buffer.size.toLong(), remaining).toInt()
            val read = try {
                input.read(buffer, 0, toRead)
            } catch (_: Exception) {
                break
            }
            if (read <= 0) break
            output.write(buffer, 0, read)
            remaining -= read
        }
        output.flush()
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
                        add("→ Auth Basic activa (usuario: ${_sessionUser.value} • clave visible en Zona Wi-Fi)")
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
            val ips = NetworkTools.getLocalIpv4Addresses().map { it.substringAfter(": ").trim() }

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
                            runCatching { handleProxyClient(client) }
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

            val logLines = buildList {
                add("✓ Proxy HTTP/CONNECT iniciado en puerto :$boundPort [OK]")
                if (requireAuth) {
                    add("→ Auth Basic activa (usuario: $cleanUser • clave visible en Zona Wi-Fi)")
                }
                ips.forEach { ip ->
                    add("→ Configura Proxy Wi-Fi: $ip:$boundPort")
                }
            }
            logLines.forEach(onLog)
            NetworkScanResult(
                success = true,
                lines = logLines,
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

        val headerData = AeroHttpProxyUtils.readHttpHeaderBytes(clientIn) ?: return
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

        if (method != "CONNECT" && hasConflictingFramingHeaders(lines.drop(1))) {
            runCatching {
                clientOut.write(
                    "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n"
                        .toByteArray(Charsets.ISO_8859_1)
                )
                clientOut.flush()
            }
            return
        }

        val vpnHttpPort = if (AeroVpnService.vpnState.value.isConnected) {
            AeroVpnService.activeLocalHttpProxyPort
        } else {
            -1
        }
        val targetHostForCheck = if (method == "CONNECT") {
            AeroHttpProxyUtils.parseHostPort(target, 443).first
        } else {
            AeroHttpProxyUtils.parseHttpTarget(target, hostHeader).first
        }
        if (isForbiddenProxyTarget(targetHostForCheck, allowUnresolvedDomain = vpnHttpPort > 0)) {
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
            if (vpnHttpPort > 0) {
                val sock = Socket().also {
                    upstream = it
                    activeSockets.add(it)
                }
                sock.connect(InetSocketAddress("127.0.0.1", vpnHttpPort), 8000)
                sock.soTimeout = 0
                client.soTimeout = 0
                val localProxyUser = AeroVpnService.activeLocalProxyUser
                val localProxyPass = AeroVpnService.activeLocalProxyPass
                val localAuthHeader = if (localProxyUser.isNotBlank() && localProxyPass.isNotBlank()) {
                    val b64 = Base64.getEncoder()
                        .encodeToString("$localProxyUser:$localProxyPass".toByteArray(Charsets.UTF_8))
                    "Proxy-Authorization: Basic $b64\r\n"
                } else {
                    ""
                }
                val sanitizedHeader = buildString {
                    append(requestLine).append("\r\n")
                    lines.drop(1).forEach { hdr ->
                        if (hdr.isNotBlank() &&
                            !hdr.startsWith("Proxy-Authorization:", ignoreCase = true) &&
                            !hdr.startsWith("Proxy-Connection:", ignoreCase = true) &&
                            !hdr.startsWith("Connection:", ignoreCase = true)
                        ) {
                            append(hdr).append("\r\n")
                        }
                    }
                    if (localAuthHeader.isNotEmpty()) {
                        append(localAuthHeader)
                    }
                    append("Connection: close\r\n\r\n")
                }.toByteArray(Charsets.ISO_8859_1)
                val upOut = sock.getOutputStream()
                upOut.write(sanitizedHeader)
                if (method == "CONNECT") {
                    if (leftoverLen > 0) {
                        upOut.write(headerData.bytes, leftoverOffset, leftoverLen)
                    }
                    upOut.flush()
                    relayBidirectional(client, sock)
                } else {
                    val bodyLimit = extractRequestBodyLimit(lines.drop(1))
                    if (bodyLimit >= 0L) {
                        val fromLeftover = minOf(leftoverLen.toLong(), bodyLimit).toInt()
                        if (fromLeftover > 0) {
                            upOut.write(headerData.bytes, leftoverOffset, fromLeftover)
                        }
                        upOut.flush()
                        val remaining = bodyLimit - fromLeftover
                        if (remaining > 0L) {
                            copyExactBytes(clientIn, upOut, remaining)
                        }
                        // Cerrar salida upstream para impedir peticiones pipelined/Keep-Alive sin revalidar
                        runCatching { sock.shutdownOutput() }
                        AeroHttpProxyUtils.copyStream(sock.getInputStream(), clientOut)
                        runCatching { client.shutdownOutput() }
                    } else {
                        if (leftoverLen > 0) {
                            upOut.write(headerData.bytes, leftoverOffset, leftoverLen)
                        }
                        upOut.flush()
                        relayBidirectional(client, sock)
                    }
                }
            } else if (method == "CONNECT") {
                val (host, port) = AeroHttpProxyUtils.parseHostPort(target, 443)
                val safeAddr = resolveSafeTargetAddress(host)
                if (safeAddr == null) {
                    clientOut.write("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n".toByteArray(Charsets.ISO_8859_1))
                    clientOut.flush()
                    return
                }
                val sock = Socket().also {
                    upstream = it
                    activeSockets.add(it)
                }
                sock.connect(InetSocketAddress(safeAddr, port), 8000)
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
                val (host, port, requestPath) = AeroHttpProxyUtils.parseHttpTarget(target, hostHeader)
                if (host.isBlank()) return
                val safeAddr = resolveSafeTargetAddress(host)
                if (safeAddr == null) {
                    clientOut.write("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n".toByteArray(Charsets.ISO_8859_1))
                    clientOut.flush()
                    return
                }

                val sock = Socket().also {
                    upstream = it
                    activeSockets.add(it)
                }
                sock.connect(InetSocketAddress(safeAddr, port), 8000)
                sock.soTimeout = 0
                client.soTimeout = 0

                val rebuilt = buildString {
                    append("$method $requestPath $version\r\n")
                    lines.drop(1).forEach { hdr ->
                        if (hdr.isNotBlank() &&
                            !hdr.startsWith("Proxy-Connection:", ignoreCase = true) &&
                            !hdr.startsWith("Proxy-Authorization:", ignoreCase = true) &&
                            !hdr.startsWith("Connection:", ignoreCase = true)
                        ) {
                            append("$hdr\r\n")
                        }
                    }
                    append("Connection: close\r\n\r\n")
                }

                val upOut = sock.getOutputStream()
                upOut.write(rebuilt.toByteArray(Charsets.ISO_8859_1))
                val bodyLimit = extractRequestBodyLimit(lines.drop(1))
                if (bodyLimit >= 0L) {
                    val fromLeftover = minOf(leftoverLen.toLong(), bodyLimit).toInt()
                    if (fromLeftover > 0) {
                        upOut.write(headerData.bytes, leftoverOffset, fromLeftover)
                    }
                    upOut.flush()
                    val remaining = bodyLimit - fromLeftover
                    if (remaining > 0L) {
                        copyExactBytes(clientIn, upOut, remaining)
                    }
                    runCatching { sock.shutdownOutput() }
                    AeroHttpProxyUtils.copyStream(sock.getInputStream(), clientOut)
                    runCatching { client.shutdownOutput() }
                } else {
                    if (leftoverLen > 0) {
                        upOut.write(headerData.bytes, leftoverOffset, leftoverLen)
                    }
                    upOut.flush()
                    relayBidirectional(client, sock)
                }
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
                AeroHttpProxyUtils.copyStream(clientIn, upOut)
                runCatching { upstream.shutdownOutput() }
            }
            val job2 = launch(AeroRelayPool.dispatcher) {
                AeroHttpProxyUtils.copyStream(upIn, clientOut)
                runCatching { client.shutdownOutput() }
            }
            job1.join()
            job2.join()
        } catch (_: RejectedExecutionException) {
            runCatching { upstream.close() }
            runCatching { client.close() }
        }
    }
}
