package com.aerotunnel.app.vpn

import com.aerotunnel.app.network.AeroHttpProxyUtils
import com.aerotunnel.app.network.AeroRelayPool
import com.aerotunnel.app.network.PayloadExpander
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.MessageDigest
import java.util.Base64
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.RejectedExecutionException
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import kotlin.system.measureTimeMillis

/**
 * Proxy HTTP/CONNECT local en `127.0.0.1` utilizado como upstream de Xray-core para modos
 * HTTP/SSL Payload (inyección de payloads, fragmentación TLS y protección `VpnService.protect`).
 */
internal class LocalHttpTunnelProxy(
    private val protectSocket: (Socket) -> Boolean
) {

    data class Config(
        val serverHost: String,
        val serverPort: Int,
        val tunnelMethod: String,
        val sniHost: String,
        val rawPayload: String,
        val useRemoteProxy: Boolean,
        val proxyUser: String,
        val proxyPass: String,
        val fragmentTls: Boolean,
        val localAuthUser: String = "",
        val localAuthPass: String = ""
    )

    data class HandshakeResult(
        val success: Boolean,
        val pingMs: Long,
        val banner: String?
    )

    private var serverSocket: ServerSocket? = null
    private var acceptJob: Job? = null
    private val activeSockets: MutableSet<Socket> = ConcurrentHashMap.newKeySet()

    fun bindLoopbackSocket(): ServerSocket = ServerSocket().apply {
        reuseAddress = true
        bind(InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0))
    }

    fun attachAndStart(server: ServerSocket, scope: CoroutineScope, config: Config) {
        stop()
        serverSocket = server
        acceptJob = scope.launch {
            while (isActive && !server.isClosed) {
                val client = try {
                    server.accept()
                } catch (_: Exception) {
                    break
                }
                activeSockets.add(client)
                val launched = AeroRelayPool.tryLaunch(scope) {
                    try {
                        runCatching { handleClient(client, config) }
                    } finally {
                        activeSockets.remove(client)
                        runCatching { client.close() }
                    }
                }
                if (launched == null) {
                    activeSockets.remove(client)
                    runCatching { client.close() }
                }
            }
        }
    }

    fun stop() {
        runCatching { serverSocket?.close() }
        serverSocket = null
        activeSockets.forEach { sock -> runCatching { sock.close() } }
        activeSockets.clear()
        acceptJob?.cancel()
        acceptJob = null
    }

    suspend fun performHandshake(
        serverHost: String,
        serverPort: Int,
        tunnelMethod: String,
        ecosystem: String,
        sniHost: String,
        expandedChunks: List<String>,
        useDelaySplit: Boolean = false
    ): HandshakeResult {
        var measuredPing = 48L
        var banner: String? = null
        val sniTarget = sniHost.trim().ifBlank { serverHost }

        val ok = runCatching {
            measuredPing = measureTimeMillis {
                if (tunnelMethod == "SSL" || ecosystem.contains("V2RAY", ignoreCase = true)) {
                    val cleanSni = sniTarget.substringBefore(';').trim()
                    val sslFactory = SSLSocketFactory.getDefault() as SSLSocketFactory
                    Socket().use { raw ->
                        if (!protectSocket(raw)) error("protect failed")
                        raw.connect(InetSocketAddress(serverHost, serverPort), 3500)
                        (sslFactory.createSocket(raw, cleanSni.ifBlank { serverHost }, serverPort, true) as SSLSocket).use { ssl ->
                            ssl.soTimeout = 3500
                            val params = ssl.sslParameters
                            if (cleanSni.isNotBlank() &&
                                !cleanSni.contains(':') &&
                                !IPV4_LITERAL_REGEX.matches(cleanSni)
                            ) {
                                params.serverNames = listOf(SNIHostName(cleanSni))
                            }
                            params.endpointIdentificationAlgorithm = "HTTPS"
                            ssl.sslParameters = params
                            ssl.startHandshake()
                            banner = "TLS ${ssl.session.protocol}"
                        }
                    }
                } else {
                    Socket().use { sock ->
                        if (!protectSocket(sock)) error("VpnService.protect falló en handshake")
                        sock.connect(InetSocketAddress(serverHost, serverPort), 3500)
                        sock.soTimeout = 1500
                        val out = sock.getOutputStream()
                        expandedChunks.forEachIndexed { idx, chunk ->
                            out.write(chunk.toByteArray(Charsets.ISO_8859_1))
                            out.flush()
                            if (idx < expandedChunks.lastIndex) {
                                delay(if (useDelaySplit) 250L else 35L)
                            }
                        }
                        banner = runCatching {
                            sock.getInputStream().bufferedReader().readLine()
                        }.getOrNull()
                        val statusLine = banner.orEmpty().trim()
                        if (statusLine.startsWith("HTTP/", ignoreCase = true) &&
                            !isHttpSuccessStatus(statusLine)
                        ) {
                            error("Proxy/Payload rechazó handshake: $statusLine")
                        }
                    }
                }
            }
            true
        }.getOrDefault(false)

        return HandshakeResult(ok, measuredPing, banner)
    }

    private suspend fun openUpstreamSocket(
        config: Config,
        targetHost: String,
        targetPort: Int
    ): Socket {
        val isCustomProxyNode = config.useRemoteProxy || config.serverHost !in DEFAULT_DIRECT_HOSTS
        val sock = Socket()
        activeSockets.add(sock)
        var wrappedSsl: Socket? = null
        try {
            if (!protectSocket(sock)) {
                error("VpnService.protect falló para socket upstream")
            }
            if (!isCustomProxyNode) {
                sock.connect(InetSocketAddress(targetHost, targetPort), 8000)
                sock.soTimeout = 0
                return sock
            }

            sock.connect(InetSocketAddress(config.serverHost, config.serverPort), 5000)
            sock.soTimeout = 5000

            val activeSock: Socket = if (config.tunnelMethod.equals("SSL", ignoreCase = true)) {
                val cleanSni = config.sniHost.trim().substringBefore(';').trim().ifBlank { config.serverHost }
                val sslFactory = SSLSocketFactory.getDefault() as SSLSocketFactory
                (sslFactory.createSocket(sock, cleanSni, config.serverPort, true) as SSLSocket).apply {
                    wrappedSsl = this
                    activeSockets.add(this)
                    val params = sslParameters
                    if (cleanSni.isNotBlank() &&
                        !cleanSni.contains(':') &&
                        !IPV4_LITERAL_REGEX.matches(cleanSni)
                    ) {
                        params.serverNames = listOf(SNIHostName(cleanSni))
                    }
                    params.endpointIdentificationAlgorithm = "HTTPS"
                    sslParameters = params
                    startHandshake()
                }
            } else {
                sock
            }

            val chunks = PayloadExpander.expandPayload(
                rawPayload = config.rawPayload,
                serverHost = targetHost,
                serverPort = targetPort,
                sniHost = config.sniHost,
                proxyUser = config.proxyUser,
                proxyPass = config.proxyPass
            )
            val useDelay = PayloadExpander.hasDelaySplit(config.rawPayload)
            val upOut = activeSock.getOutputStream()
            chunks.forEachIndexed { idx, chunk ->
                upOut.write(chunk.toByteArray(Charsets.ISO_8859_1))
                upOut.flush()
                if (idx < chunks.lastIndex) {
                    delay(if (useDelay) 250L else 35L)
                }
            }
            val proxyHdr = AeroHttpProxyUtils.readHttpHeaderBytes(activeSock.getInputStream())
                ?: error("Sin respuesta HTTP del proxy ${config.serverHost}:${config.serverPort}")
            val status = String(proxyHdr.bytes, 0, proxyHdr.headerEndIndex, Charsets.ISO_8859_1)
                .lineSequence().firstOrNull().orEmpty()
            if (!isHttpSuccessStatus(status)) {
                error("Proxy upstream rechazó ($status)")
            }
            activeSock.soTimeout = 0
            if (activeSock !== sock) {
                activeSockets.remove(sock)
            }
            return activeSock
        } catch (err: Throwable) {
            wrappedSsl?.let {
                activeSockets.remove(it)
                runCatching { it.close() }
            }
            activeSockets.remove(sock)
            runCatching { sock.close() }
            throw err
        }
    }

    private suspend fun handleClient(client: Socket, config: Config) {
        client.soTimeout = 15_000
        val clientIn = client.getInputStream()
        val clientOut = client.getOutputStream()

        val headerData = AeroHttpProxyUtils.readHttpHeaderBytes(clientIn) ?: return
        val headerText = String(headerData.bytes, 0, headerData.headerEndIndex, Charsets.ISO_8859_1)
        val lines = headerText.split("\r\n")
        val requestLine = lines.firstOrNull()?.trim() ?: return
        val parts = requestLine.split(" ")
        if (parts.size < 2) return

        if (!isBasicAuthorized(lines.drop(1), config.localAuthUser, config.localAuthPass)) {
            runCatching {
                clientOut.write(
                    ("HTTP/1.1 407 Proxy Authentication Required\r\n" +
                        "Proxy-Authenticate: Basic realm=\"AeroTunnel Local\"\r\n" +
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

        var upstream: Socket? = null
        try {
            if (method == "CONNECT") {
                val (targetHost, targetPort) = AeroHttpProxyUtils.parseHostPort(target, 443)
                val activeUpstream = openUpstreamSocket(config, targetHost, targetPort)
                upstream = activeUpstream
                client.soTimeout = 0

                clientOut.write(
                    "HTTP/1.1 200 Connection Established\r\nProxy-Agent: AeroTunnel-Pro/3.0\r\n\r\n"
                        .toByteArray(Charsets.ISO_8859_1)
                )
                clientOut.flush()

                if (leftoverLen > 0) {
                    writeWithOptionalTlsSplit(
                        output = activeUpstream.getOutputStream(),
                        data = headerData.bytes,
                        offset = leftoverOffset,
                        length = leftoverLen,
                        enableSplit = config.fragmentTls
                    )
                }

                relayBidirectional(
                    client = client,
                    upstream = activeUpstream,
                    fragmentFirstClientTls = config.fragmentTls && leftoverLen == 0
                )
            } else {
                val hostHeader = lines.drop(1)
                    .firstOrNull { it.startsWith("Host:", ignoreCase = true) }
                    ?.substringAfter(":")?.trim()
                val (targetHost, targetPort, requestPath) = AeroHttpProxyUtils.parseHttpTarget(target, hostHeader)
                if (targetHost.isBlank()) return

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
                }.toByteArray(Charsets.ISO_8859_1)

                val activeUpstream = openUpstreamSocket(config, targetHost, targetPort)
                upstream = activeUpstream
                client.soTimeout = 0

                val upOut = activeUpstream.getOutputStream()
                upOut.write(rebuilt)
                if (leftoverLen > 0) {
                    upOut.write(headerData.bytes, leftoverOffset, leftoverLen)
                }
                upOut.flush()

                relayBidirectional(
                    client = client,
                    upstream = activeUpstream,
                    fragmentFirstClientTls = false
                )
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

    private suspend fun relayBidirectional(
        client: Socket,
        upstream: Socket,
        fragmentFirstClientTls: Boolean
    ) = coroutineScope {
        val clientIn = client.getInputStream()
        val clientOut = client.getOutputStream()
        val upIn = upstream.getInputStream()
        val upOut = upstream.getOutputStream()

        try {
            val j1 = launch(AeroRelayPool.dispatcher) {
                copyTunnelStream(clientIn, upOut, fragmentFirstTls = fragmentFirstClientTls)
                runCatching { upstream.shutdownOutput() }
            }
            val j2 = launch(AeroRelayPool.dispatcher) {
                copyTunnelStream(upIn, clientOut, fragmentFirstTls = false)
                runCatching { client.shutdownOutput() }
            }
            j1.join()
            j2.join()
        } catch (_: RejectedExecutionException) {
            runCatching { upstream.close() }
            runCatching { client.close() }
        }
    }

    private fun copyTunnelStream(
        input: InputStream,
        output: OutputStream,
        fragmentFirstTls: Boolean
    ) {
        val buffer = ByteArray(16 * 1024)
        var firstPacket = true
        try {
            while (true) {
                val read = input.read(buffer)
                if (read <= 0) break
                if (firstPacket && fragmentFirstTls) {
                    writeWithOptionalTlsSplit(output, buffer, 0, read, enableSplit = true)
                } else {
                    output.write(buffer, 0, read)
                    output.flush()
                }
                firstPacket = false
            }
        } catch (_: Exception) {
            // Cierre limpio
        }
    }

    private fun writeWithOptionalTlsSplit(
        output: OutputStream,
        data: ByteArray,
        offset: Int,
        length: Int,
        enableSplit: Boolean
    ) {
        val isTlsClientHello = enableSplit && length > 6 && (data[offset].toInt() and 0xFF) == 0x16
        if (isTlsClientHello) {
            output.write(data, offset, 5)
            output.flush()
            output.write(data, offset + 5, length - 5)
            output.flush()
        } else {
            output.write(data, offset, length)
            output.flush()
        }
    }

    companion object {
        private val HTTP_SUCCESS_STATUS_REGEX = Regex("^HTTP/\\S+\\s+(101|200)\\b", RegexOption.IGNORE_CASE)
        private val IPV4_LITERAL_REGEX = Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")
        private val DEFAULT_DIRECT_HOSTS = setOf(
            "1.1.1.1",
            "1.0.0.1",
            "8.8.8.8",
            "8.8.4.4",
            "104.16.132.229",
            "104.18.32.149",
            "www.google.com"
        )

        internal fun isHttpSuccessStatus(statusLine: String): Boolean =
            HTTP_SUCCESS_STATUS_REGEX.containsMatchIn(statusLine.trim())

        internal fun isBasicAuthorized(
            headerLines: List<String>,
            expectedUser: String,
            expectedPass: String
        ): Boolean {
            if (expectedUser.isBlank() || expectedPass.isBlank()) return true
            val authLine = headerLines.firstOrNull {
                it.startsWith("Proxy-Authorization:", ignoreCase = true)
            } ?: return false
            val authVal = authLine.substringAfter(":", "").trim()
            if (!authVal.startsWith("Basic ", ignoreCase = true)) return false
            val decoded = runCatching { Base64.getDecoder().decode(authVal.substring(6).trim()) }.getOrNull()
                ?: return false
            val expected = "$expectedUser:$expectedPass".toByteArray(Charsets.UTF_8)
            return MessageDigest.isEqual(decoded, expected)
        }
    }
}
