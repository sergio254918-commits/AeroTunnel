package com.aerotunnel.app.vpn

import com.aerotunnel.app.network.NetworkTools
import com.jcraft.jsch.ChannelDirectTCPIP
import com.jcraft.jsch.JSch
import com.jcraft.jsch.Session
import com.jcraft.jsch.SocketFactory
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.DataInputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.util.Locale
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

class SshTunnelManager {

    @Volatile
    private var session: Session? = null

    @Volatile
    private var socksServerSocket: ServerSocket? = null

    private var socksScope: CoroutineScope? = null
    private var socksAcceptJob: Job? = null

    @Volatile
    var localSocksPort: Int = -1
        private set

    fun isConnected(): Boolean = session?.isConnected == true

    fun connect(
        host: String,
        port: Int,
        username: String,
        password: String,
        tunnelMethod: String,
        sniHost: String,
        rawPayload: String,
        protectSocket: (Socket) -> Boolean,
        onLog: (String) -> Unit,
        connectionMode: String = "",
        remoteProxyHost: String = "",
        remoteProxyPort: Int = 8080,
        remoteProxyUser: String = "",
        remoteProxyPass: String = "",
        privateKeyPem: String = "",
        enableCompression: Boolean = false,
        keepAliveSec: Int = 15
    ): Boolean {
        disconnect()

        val effectiveMode = when (connectionMode.uppercase(Locale.US)) {
            "SSH_DIRECT", "SSH_PAYLOAD", "SSH_PROXY_PAYLOAD", "SSH_SSL", "SSH_SSL_PAYLOAD" ->
                connectionMode.uppercase(Locale.US)
            else -> when (tunnelMethod.uppercase(Locale.US)) {
                "SSL", "SSH_STUNNEL" -> "SSH_SSL"
                "HTTP", "SSH_WS", "NOOBZVPN" ->
                    if (remoteProxyHost.isNotBlank()) "SSH_PROXY_PAYLOAD" else "SSH_PAYLOAD"
                else -> "SSH_DIRECT"
            }
        }

        return try {
            val jsch = JSch()
            if (privateKeyPem.isNotBlank()) {
                runCatching {
                    jsch.addIdentity(
                        "aero_key",
                        privateKeyPem.trim().toByteArray(StandardCharsets.UTF_8),
                        null,
                        null
                    )
                    onLog("[SSH] Llave privada PEM cargada [OK]")
                }.onFailure { err ->
                    onLog("[SSH] Aviso clave privada: ${err.message ?: "formato no reconocido"}")
                }
            }

            val s = jsch.getSession(username, host, port).apply {
                if (password.isNotEmpty()) {
                    setPassword(password)
                }
                setConfig("StrictHostKeyChecking", "no")
                setConfig(
                    "PreferredAuthentications",
                    if (privateKeyPem.isNotBlank()) "publickey,password,keyboard-interactive"
                    else "password,keyboard-interactive"
                )
                if (enableCompression) {
                    setConfig("compression.s2c", "zlib@openssh.com,zlib,none")
                    setConfig("compression.c2s", "zlib@openssh.com,zlib,none")
                    setConfig("compression_level", "6")
                }
                setServerAliveInterval(keepAliveSec.coerceIn(5, 120) * 1000)
                setServerAliveCountMax(3)

                setSocketFactory(object : SocketFactory {
                    override fun createSocket(h: String, p: Int): Socket {
                        val useRemoteProxy = effectiveMode == "SSH_PROXY_PAYLOAD" ||
                            (effectiveMode == "SSH_SSL_PAYLOAD" && remoteProxyHost.isNotBlank())
                        val tcpTargetHost = if (useRemoteProxy && remoteProxyHost.isNotBlank()) {
                            remoteProxyHost.trim()
                        } else {
                            h
                        }
                        val tcpTargetPort = if (useRemoteProxy && remoteProxyHost.isNotBlank()) {
                            remoteProxyPort.coerceIn(1, 65535)
                        } else {
                            p
                        }

                        val raw = Socket()
                        protectSocket(raw)
                        raw.connect(InetSocketAddress(tcpTargetHost, tcpTargetPort), 8500)
                        raw.soTimeout = 12_000

                        return when (effectiveMode) {
                            "SSH_SSL" -> {
                                val targetSni = sniHost.trim().ifBlank { h }
                                val ssl = upgradeToTls(raw, targetSni, tcpTargetPort)
                                onLog("[SSH+SSL] TLS ${ssl.session.protocol} conectado (SNI: $targetSni)")
                                ssl
                            }
                            "SSH_PAYLOAD", "SSH_PROXY_PAYLOAD" -> {
                                val chunks = NetworkTools.expandPayload(
                                    rawPayload = rawPayload,
                                    serverHost = h,
                                    serverPort = p,
                                    sniHost = sniHost,
                                    proxyUser = remoteProxyUser,
                                    proxyPass = remoteProxyPass
                                )
                                val useDelay = NetworkTools.hasDelaySplit(rawPayload)
                                sendPayloadChunks(raw.getOutputStream(), chunks, useDelay)
                                val statusBlock = readUntilDoubleCrlf(raw.getInputStream())
                                val firstLine = statusBlock.lineSequence().firstOrNull()?.take(72).orEmpty()
                                if (firstLine.isNotBlank()) {
                                    onLog("[$effectiveMode] Respuesta: $firstLine")
                                }
                                raw
                            }
                            "SSH_SSL_PAYLOAD" -> {
                                val targetSni = sniHost.trim().ifBlank { tcpTargetHost }
                                val ssl = upgradeToTls(raw, targetSni, tcpTargetPort)
                                onLog("[SSH+SSL+Payload] TLS ${ssl.session.protocol} (SNI: $targetSni)")
                                val chunks = NetworkTools.expandPayload(
                                    rawPayload = rawPayload,
                                    serverHost = h,
                                    serverPort = p,
                                    sniHost = targetSni,
                                    proxyUser = remoteProxyUser,
                                    proxyPass = remoteProxyPass
                                )
                                val useDelay = NetworkTools.hasDelaySplit(rawPayload)
                                sendPayloadChunks(ssl.getOutputStream(), chunks, useDelay)
                                val statusBlock = readUntilDoubleCrlf(ssl.getInputStream())
                                val firstLine = statusBlock.lineSequence().firstOrNull()?.take(72).orEmpty()
                                if (firstLine.isNotBlank()) {
                                    onLog("[SSH+SSL+Payload] Respuesta: $firstLine")
                                }
                                ssl
                            }
                            else -> raw // SSH_DIRECT
                        }
                    }

                    override fun getInputStream(socket: Socket): InputStream = socket.getInputStream()
                    override fun getOutputStream(socket: Socket): OutputStream = socket.getOutputStream()
                })
            }
            s.connect(12_000)
            session = s
            onLog("[SSH] Sesión autenticada ($effectiveMode) como $username@$host:$port [OK]")
            true
        } catch (e: Exception) {
            onLog("[SSH] Error de autenticación/túnel ($effectiveMode): ${e.message ?: "Conexión rechazada"}")
            disconnect()
            false
        }
    }

    @Synchronized
    fun startLocalSocks5Server(onLog: (String) -> Unit = {}): Int {
        if (!isConnected()) return -1
        val existing = socksServerSocket
        if (existing != null && !existing.isClosed && localSocksPort > 0) {
            return localSocksPort
        }
        stopLocalSocks5Server()

        return runCatching {
            val server = ServerSocket().apply {
                reuseAddress = true
                bind(InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0))
            }
            socksServerSocket = server
            val port = server.localPort
            localSocksPort = port

            val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
            socksScope = scope
            socksAcceptJob = scope.launch {
                while (isActive && !server.isClosed) {
                    val client = try {
                        server.accept()
                    } catch (_: Exception) {
                        break
                    }
                    launch {
                        runCatching { handleSocks5Client(client) }
                        runCatching { client.close() }
                    }
                }
            }
            onLog("[SSH-SOCKS5] Servidor RFC 1928 en 127.0.0.1:$port [OK]")
            port
        }.getOrDefault(-1)
    }

    @Synchronized
    fun stopLocalSocks5Server() {
        runCatching { socksServerSocket?.close() }
        socksServerSocket = null
        socksAcceptJob?.cancel()
        socksAcceptJob = null
        socksScope?.coroutineContext?.get(Job)?.cancel()
        socksScope = null
        localSocksPort = -1
    }

    private suspend fun handleSocks5Client(client: Socket) {
        client.soTimeout = 15_000
        val input = DataInputStream(client.getInputStream())
        val output = client.getOutputStream()

        // 1. Handshake RFC 1928: VER, NMETHODS, METHODS[]
        val ver = input.readUnsignedByte()
        if (ver != 0x05) return
        val nMethods = input.readUnsignedByte()
        if (nMethods <= 0) return
        val methods = ByteArray(nMethods)
        input.readFully(methods)
        // Aceptar NO AUTH (0x00)
        output.write(byteArrayOf(0x05, 0x00))
        output.flush()

        // 2. Request: VER, CMD, RSV, ATYP, DST.ADDR, DST.PORT
        val reqVer = input.readUnsignedByte()
        val cmd = input.readUnsignedByte()
        input.readUnsignedByte() // RSV
        val atyp = input.readUnsignedByte()

        if (reqVer != 0x05 || cmd != 0x01) {
            output.write(byteArrayOf(0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
            output.flush()
            return
        }

        val targetHost = when (atyp) {
            0x01 -> {
                val addr = ByteArray(4)
                input.readFully(addr)
                InetAddress.getByAddress(addr).hostAddress ?: ""
            }
            0x03 -> {
                val len = input.readUnsignedByte()
                val domainBytes = ByteArray(len)
                input.readFully(domainBytes)
                String(domainBytes, StandardCharsets.UTF_8)
            }
            0x04 -> {
                val addr = ByteArray(16)
                input.readFully(addr)
                InetAddress.getByAddress(addr).hostAddress ?: ""
            }
            else -> ""
        }
        val targetPort = input.readUnsignedShort()
        if (targetHost.isBlank() || targetPort !in 1..65535) {
            output.write(byteArrayOf(0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
            output.flush()
            return
        }

        val channel = openDirectChannel(targetHost, targetPort)
        if (channel == null) {
            output.write(byteArrayOf(0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
            output.flush()
            return
        }

        try {
            client.soTimeout = 0
            output.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
            output.flush()
            relayChannel(client.getInputStream(), output, channel.inputStream, channel.outputStream)
        } finally {
            runCatching { channel.disconnect() }
        }
    }

    private suspend fun relayChannel(
        clientIn: InputStream,
        clientOut: OutputStream,
        chIn: InputStream,
        chOut: OutputStream
    ) = coroutineScope {
        val j1 = launch(Dispatchers.IO) {
            copyStream(clientIn, chOut)
        }
        val j2 = launch(Dispatchers.IO) {
            copyStream(chIn, clientOut)
        }
        j1.join()
        j2.join()
    }

    private fun copyStream(input: InputStream, output: OutputStream) {
        val buf = ByteArray(16 * 1024)
        try {
            while (true) {
                val read = input.read(buf)
                if (read <= 0) break
                output.write(buf, 0, read)
                output.flush()
            }
        } catch (_: Exception) {
            // Canal cerrado limpiamente
        }
    }

    fun openDirectChannel(targetHost: String, targetPort: Int): ChannelDirectTCPIP? {
        val s = session ?: return null
        if (!s.isConnected) return null
        return runCatching {
            val ch = s.openChannel("direct-tcpip") as ChannelDirectTCPIP
            ch.setHost(targetHost)
            ch.setPort(targetPort)
            ch.connect(8000)
            ch
        }.getOrNull()
    }

    fun disconnect() {
        stopLocalSocks5Server()
        runCatching { session?.disconnect() }
        session = null
    }

    private fun upgradeToTls(raw: Socket, targetSni: String, port: Int): SSLSocket {
        val sslFactory = SSLSocketFactory.getDefault() as SSLSocketFactory
        val ssl = sslFactory.createSocket(raw, targetSni, port, true) as SSLSocket
        val params = ssl.sslParameters
        params.serverNames = listOf(SNIHostName(targetSni))
        ssl.sslParameters = params
        ssl.startHandshake()
        return ssl
    }

    private fun sendPayloadChunks(out: OutputStream, chunks: List<String>, useDelaySplit: Boolean) {
        chunks.forEachIndexed { idx, chunk ->
            out.write(chunk.toByteArray(Charsets.ISO_8859_1))
            out.flush()
            if (idx < chunks.lastIndex) {
                Thread.sleep(if (useDelaySplit) 250L else 35L)
            }
        }
    }

    private fun readUntilDoubleCrlf(input: InputStream): String {
        val sb = StringBuilder()
        var matched = 0
        while (sb.length < 4096) {
            val b = input.read()
            if (b == -1) break
            val ch = b.toChar()
            sb.append(ch)
            matched = when {
                (matched == 0 || matched == 2) && ch == '\r' -> matched + 1
                (matched == 1 || matched == 3) && ch == '\n' -> matched + 1
                ch == '\r' -> 1
                else -> 0
            }
            if (matched == 4) break
        }
        return sb.toString()
    }
}
