package com.aerotunnel.app.vpn

import com.aerotunnel.app.network.AeroRelayPool
import com.aerotunnel.app.network.NetworkTools
import com.jcraft.jsch.ChannelDirectTCPIP
import com.jcraft.jsch.HostKey
import com.jcraft.jsch.HostKeyRepository
import com.jcraft.jsch.JSch
import com.jcraft.jsch.Session
import com.jcraft.jsch.SocketFactory
import com.jcraft.jsch.UserInfo
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.DataInputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.io.PushbackInputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Base64
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.RejectedExecutionException
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

interface SshHostKeyStore {
    fun getFingerprint(hostKeyId: String): String?
    fun saveFingerprint(hostKeyId: String, sha256Fingerprint: String)
    fun clearAll()
}

internal class InMemorySshHostKeyStore : SshHostKeyStore {
    private val keys = ConcurrentHashMap<String, String>()
    override fun getFingerprint(hostKeyId: String): String? = keys[hostKeyId]
    override fun saveFingerprint(hostKeyId: String, sha256Fingerprint: String) {
        keys[hostKeyId] = sha256Fingerprint
    }
    override fun clearAll() {
        keys.clear()
    }
}

internal class TofuHostKeyRepository(
    private val expectedHostPort: String,
    private val store: SshHostKeyStore,
    private val onLog: (String) -> Unit,
    private val maskHostInLogs: Boolean = false
) : HostKeyRepository {

    override fun check(host: String?, key: ByteArray?): Int {
        if (key == null || key.isEmpty()) return HostKeyRepository.NOT_INCLUDED
        val digest = MessageDigest.getInstance("SHA-256").digest(key)
        val fp = Base64.getEncoder().encodeToString(digest)
        val keyType = SshTunnelManager.extractSshKeyType(key)
        val scopedKeyId = if (keyType != null) "$expectedHostPort|$keyType" else expectedHostPort
        val savedScoped = store.getFingerprint(scopedKeyId)
        val savedLegacy = if (keyType != null) store.getFingerprint(expectedHostPort) else null
        val displayTarget = if (maskHostInLogs) "🔒 [Protegido]" else expectedHostPort
        val typeLabel = if (keyType != null) " ($keyType)" else ""
        return when {
            savedScoped != null -> {
                if (savedScoped == fp) {
                    HostKeyRepository.OK
                } else {
                    onLog("✗ [SSH] ALERTA MITM: la huella del host $displayTarget$typeLabel cambió. Conexión rechazada.")
                    HostKeyRepository.CHANGED
                }
            }
            savedLegacy != null -> {
                store.saveFingerprint(scopedKeyId, fp)
                if (savedLegacy != fp) {
                    onLog("[SSH] Huella del servidor registrada (TOFU) [$displayTarget$typeLabel]: SHA256:$fp")
                }
                HostKeyRepository.OK
            }
            else -> {
                store.saveFingerprint(scopedKeyId, fp)
                onLog("[SSH] Huella del servidor registrada (TOFU) [$displayTarget$typeLabel]: SHA256:$fp")
                HostKeyRepository.OK
            }
        }
    }

    override fun add(hostkey: HostKey?, ui: UserInfo?) {}
    override fun remove(host: String?, type: String?) {}
    override fun remove(host: String?, type: String?, key: ByteArray?) {}
    override fun getKnownHostsRepositoryID(): String = "AeroTunnel-TOFU"
    override fun getHostKey(): Array<HostKey> = emptyArray()
    override fun getHostKey(host: String?, type: String?): Array<HostKey> = emptyArray()
}

class SshTunnelManager {

    @Volatile
    private var session: Session? = null

    @Volatile
    private var socksServerSocket: ServerSocket? = null

    private val activeClientSockets: MutableSet<Socket> = ConcurrentHashMap.newKeySet()
    private val activeChannels: MutableSet<ChannelDirectTCPIP> = ConcurrentHashMap.newKeySet()

    private var socksScope: CoroutineScope? = null
    private var socksAcceptJob: Job? = null

    @Volatile
    private var socksAuthUser: String = ""

    @Volatile
    private var socksAuthPass: String = ""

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
        keepAliveSec: Int = 15,
        hostKeyStore: SshHostKeyStore? = null,
        maskHostInLogs: Boolean = false
    ): Boolean {
        disconnect()
        val displayEndpoint = if (maskHostInLogs) "🔒 [Protegido]" else "$host:$port"
        val displayUser = if (maskHostInLogs) "***" else username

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
            val effectiveStore = hostKeyStore ?: InMemorySshHostKeyStore()
            jsch.hostKeyRepository = TofuHostKeyRepository(
                expectedHostPort = "$host:$port",
                store = effectiveStore,
                onLog = onLog,
                maskHostInLogs = maskHostInLogs
            )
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
                setConfig("StrictHostKeyChecking", "yes")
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
                        if (!protectSocket(raw)) {
                            runCatching { raw.close() }
                            throw IOException("VpnService.protect falló para el socket SSH")
                        }
                        try {
                            raw.connect(InetSocketAddress(tcpTargetHost, tcpTargetPort), 8500)
                            raw.soTimeout = 12_000

                            return when (effectiveMode) {
                                "SSH_SSL" -> {
                                    val targetSni = sniHost.trim().ifBlank { h }
                                    val ssl = upgradeToTls(raw, targetSni, tcpTargetPort)
                                    val sniLabel = if (maskHostInLogs) "🔒" else targetSni
                                    onLog("[SSH+SSL] TLS ${ssl.session.protocol} conectado (SNI: $sniLabel)")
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
                                    val pbIn = PushbackInputStream(raw.getInputStream(), 8)
                                    val statusBlock = readHttpReplyOrPreserveSshBanner(pbIn)
                                    val firstLine = statusBlock.lineSequence().firstOrNull()?.take(72).orEmpty()
                                    if (firstLine.isNotBlank()) {
                                        onLog("[$effectiveMode] Respuesta: $firstLine")
                                        val okStatus = HTTP_SUCCESS_STATUS_REGEX.containsMatchIn(firstLine)
                                        if (firstLine.startsWith("HTTP/", ignoreCase = true) && !okStatus) {
                                            throw IOException("Proxy/Payload rechazado: $firstLine")
                                        }
                                    }
                                    wrapSocketWithInputStream(raw, pbIn)
                                }
                                "SSH_SSL_PAYLOAD" -> {
                                    val targetSni = sniHost.trim().ifBlank { tcpTargetHost }
                                    val ssl = upgradeToTls(raw, targetSni, tcpTargetPort)
                                    val sniLabel = if (maskHostInLogs) "🔒" else targetSni
                                    onLog("[SSH+SSL+Payload] TLS ${ssl.session.protocol} (SNI: $sniLabel)")
                                    try {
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
                                        val pbIn = PushbackInputStream(ssl.getInputStream(), 8)
                                        val statusBlock = readHttpReplyOrPreserveSshBanner(pbIn)
                                        val firstLine = statusBlock.lineSequence().firstOrNull()?.take(72).orEmpty()
                                        if (firstLine.isNotBlank()) {
                                            onLog("[SSH+SSL+Payload] Respuesta: $firstLine")
                                            val okStatus = HTTP_SUCCESS_STATUS_REGEX.containsMatchIn(firstLine)
                                            if (firstLine.startsWith("HTTP/", ignoreCase = true) && !okStatus) {
                                                throw IOException("Proxy/SSL Payload rechazado: $firstLine")
                                            }
                                        }
                                        wrapSocketWithInputStream(ssl, pbIn)
                                    } catch (err: Throwable) {
                                        runCatching { ssl.close() }
                                        throw err
                                    }
                                }
                                else -> raw // SSH_DIRECT
                            }
                        } catch (t: Throwable) {
                            runCatching { raw.close() }
                            throw t
                        }
                    }

                    override fun getInputStream(socket: Socket): InputStream = socket.getInputStream()
                    override fun getOutputStream(socket: Socket): OutputStream = socket.getOutputStream()
                })
            }
            s.connect(12_000)
            session = s
            onLog("[SSH] Sesión autenticada ($effectiveMode) como $displayUser@$displayEndpoint [OK]")
            true
        } catch (e: Exception) {
            onLog("[SSH] Error de autenticación/túnel ($effectiveMode): ${e.message ?: "Conexión rechazada"}")
            disconnect()
            false
        }
    }

    @Synchronized
    fun startLocalSocks5Server(
        authUser: String = "",
        authPass: String = "",
        onLog: (String) -> Unit = {}
    ): Int {
        if (!isConnected()) return -1
        val existing = socksServerSocket
        if (existing != null && !existing.isClosed && localSocksPort > 0 &&
            socksAuthUser == authUser && socksAuthPass == authPass
        ) {
            return localSocksPort
        }
        stopLocalSocks5Server()

        return runCatching {
            val server = ServerSocket().apply {
                reuseAddress = true
                bind(InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0))
            }
            socksServerSocket = server
            socksAuthUser = authUser
            socksAuthPass = authPass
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
                    activeClientSockets.add(client)
                    val launched = AeroRelayPool.tryLaunch(scope) {
                        try {
                            runCatching { handleSocks5Client(client, authUser, authPass) }
                        } finally {
                            activeClientSockets.remove(client)
                            runCatching { client.close() }
                        }
                    }
                    if (launched == null) {
                        activeClientSockets.remove(client)
                        runCatching { client.close() }
                    }
                }
            }
            val authLabel = if (authUser.isNotBlank() && authPass.isNotBlank()) "RFC 1929 Auth" else "noauth"
            onLog("[SSH-SOCKS5] Servidor RFC 1928 ($authLabel) en 127.0.0.1:$port [OK]")
            port
        }.getOrDefault(-1)
    }

    @Synchronized
    fun stopLocalSocks5Server() {
        runCatching { socksServerSocket?.close() }
        socksServerSocket = null
        activeClientSockets.forEach { sock -> runCatching { sock.close() } }
        activeClientSockets.clear()
        activeChannels.forEach { ch -> runCatching { ch.disconnect() } }
        activeChannels.clear()
        socksAcceptJob?.cancel()
        socksAcceptJob = null
        socksScope?.coroutineContext?.get(Job)?.cancel()
        socksScope = null
        socksAuthUser = ""
        socksAuthPass = ""
        localSocksPort = -1
    }

    private suspend fun handleSocks5Client(client: Socket, expectedUser: String, expectedPass: String) {
        client.soTimeout = 15_000
        val input = DataInputStream(client.getInputStream())
        val output = client.getOutputStream()

        // 1. Handshake RFC 1928 (+ autenticación RFC 1929 si se configuraron credenciales de sesión)
        if (!authenticateSocks5Client(input, output, expectedUser, expectedPass)) {
            return
        }

        // 2. Request: VER, CMD, RSV, ATYP, DST.ADDR, DST.PORT
        val req = readSocks5ConnectRequest(input) ?: return
        if (req.errorCode != 0) {
            output.write(byteArrayOf(0x05, req.errorCode.toByte(), 0x00, 0x01, 0, 0, 0, 0, 0, 0))
            output.flush()
            return
        }

        val channel = openDirectChannel(req.targetHost, req.targetPort)
        if (channel == null) {
            output.write(byteArrayOf(0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
            output.flush()
            return
        }

        activeChannels.add(channel)
        try {
            client.soTimeout = 0
            output.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
            output.flush()
            relayChannel(client, channel)
        } finally {
            activeChannels.remove(channel)
            runCatching { channel.disconnect() }
        }
    }

    private suspend fun relayChannel(
        client: Socket,
        channel: ChannelDirectTCPIP
    ) = coroutineScope {
        val clientIn = client.getInputStream()
        val clientOut = client.getOutputStream()
        val chIn = channel.inputStream
        val chOut = channel.outputStream
        try {
            val j1 = launch(AeroRelayPool.dispatcher) {
                copyStream(clientIn, chOut)
                runCatching { chOut.close() }
            }
            val j2 = launch(AeroRelayPool.dispatcher) {
                copyStream(chIn, clientOut)
                runCatching { client.shutdownOutput() }
            }
            j1.join()
            j2.join()
        } catch (_: RejectedExecutionException) {
            runCatching { channel.disconnect() }
            runCatching { client.close() }
        }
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
        var ch: ChannelDirectTCPIP? = null
        return try {
            ch = s.openChannel("direct-tcpip") as ChannelDirectTCPIP
            ch.setHost(targetHost)
            ch.setPort(targetPort)
            ch.connect(8000)
            ch
        } catch (_: Exception) {
            runCatching { ch?.disconnect() }
            null
        }
    }

    fun disconnect() {
        stopLocalSocks5Server()
        runCatching { session?.disconnect() }
        session = null
    }

    private fun upgradeToTls(raw: Socket, targetSni: String, port: Int): SSLSocket {
        val cleanSni = targetSni.substringBefore(';').trim()
        val sslFactory = SSLSocketFactory.getDefault() as SSLSocketFactory
        val ssl = sslFactory.createSocket(raw, cleanSni.ifBlank { "localhost" }, port, true) as SSLSocket
        val params = ssl.sslParameters
        if (isValidSniHostname(cleanSni)) {
            params.serverNames = listOf(SNIHostName(cleanSni))
        }
        params.endpointIdentificationAlgorithm = "HTTPS"
        ssl.sslParameters = params
        ssl.startHandshake()
        return ssl
    }

    internal data class Socks5ConnectRequest(
        val cmd: Int,
        val targetHost: String,
        val targetPort: Int,
        val errorCode: Int = 0
    )

    companion object {
        private val HTTP_SUCCESS_STATUS_REGEX = Regex("^HTTP/\\S+\\s+(101|200)\\b", RegexOption.IGNORE_CASE)
        private val SSH_KEY_TYPE_REGEX = Regex("^(?:ssh|ecdsa|rsa|sk)-[a-z0-9._@-]+$")

        internal fun extractSshKeyType(key: ByteArray): String? {
            if (key.size < 8) return null
            val len = ((key[0].toInt() and 0xFF) shl 24) or
                ((key[1].toInt() and 0xFF) shl 16) or
                ((key[2].toInt() and 0xFF) shl 8) or
                (key[3].toInt() and 0xFF)
            if (len !in 3..64 || 4 + len > key.size) return null
            val candidate = String(key, 4, len, StandardCharsets.US_ASCII)
            return candidate.takeIf { SSH_KEY_TYPE_REGEX.matches(it) }
        }

        internal fun authenticateSocks5Client(
            input: DataInputStream,
            output: OutputStream,
            expectedUser: String,
            expectedPass: String
        ): Boolean {
            val ver = input.readUnsignedByte()
            if (ver != 0x05) return false
            val nMethods = input.readUnsignedByte()
            if (nMethods <= 0) return false
            val methods = ByteArray(nMethods)
            input.readFully(methods)

            val requireAuth = expectedUser.isNotBlank() && expectedPass.isNotBlank()
            if (!requireAuth) {
                val offersNoAuth = methods.any { (it.toInt() and 0xFF) == 0x00 }
                if (!offersNoAuth) {
                    output.write(byteArrayOf(0x05, 0xFF.toByte()))
                    output.flush()
                    return false
                }
                output.write(byteArrayOf(0x05, 0x00))
                output.flush()
                return true
            }

            val offersUserPass = methods.any { (it.toInt() and 0xFF) == 0x02 }
            if (!offersUserPass) {
                output.write(byteArrayOf(0x05, 0xFF.toByte()))
                output.flush()
                return false
            }
            output.write(byteArrayOf(0x05, 0x02))
            output.flush()

            // RFC 1929 Username/Password subnegotiation
            val subVer = input.readUnsignedByte()
            if (subVer != 0x01) {
                output.write(byteArrayOf(0x01, 0x01))
                output.flush()
                return false
            }
            val uLen = input.readUnsignedByte()
            val uBytes = ByteArray(uLen)
            input.readFully(uBytes)
            val pLen = input.readUnsignedByte()
            val pBytes = ByteArray(pLen)
            input.readFully(pBytes)

            val userOk = MessageDigest.isEqual(uBytes, expectedUser.toByteArray(StandardCharsets.UTF_8))
            val passOk = MessageDigest.isEqual(pBytes, expectedPass.toByteArray(StandardCharsets.UTF_8))
            val ok = userOk && passOk
            output.write(byteArrayOf(0x01, if (ok) 0x00 else 0x01))
            output.flush()
            return ok
        }

        internal fun readSocks5ConnectRequest(input: DataInputStream): Socks5ConnectRequest? {
            val reqVer = input.readUnsignedByte()
            if (reqVer != 0x05) return null
            val cmd = input.readUnsignedByte()
            input.readUnsignedByte() // RSV
            val atyp = input.readUnsignedByte()

            if (cmd != 0x01) {
                return Socks5ConnectRequest(cmd = cmd, targetHost = "", targetPort = 0, errorCode = 0x07)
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
                else -> return Socks5ConnectRequest(cmd = cmd, targetHost = "", targetPort = 0, errorCode = 0x08)
            }
            val targetPort = input.readUnsignedShort()
            if (targetHost.isBlank() || targetPort !in 1..65535) {
                return Socks5ConnectRequest(cmd = cmd, targetHost = targetHost, targetPort = targetPort, errorCode = 0x04)
            }
            return Socks5ConnectRequest(cmd = cmd, targetHost = targetHost, targetPort = targetPort, errorCode = 0)
        }
    }

    private fun isValidSniHostname(host: String): Boolean {
        if (host.isBlank() || host.contains(':') || host.contains('/')) return false
        val ipv4Regex = Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")
        return !ipv4Regex.matches(host)
    }

    private fun wrapSocketWithInputStream(delegate: Socket, customIn: InputStream): Socket {
        return object : Socket() {
            override fun getInputStream(): InputStream = customIn
            override fun getOutputStream(): OutputStream = delegate.getOutputStream()
            override fun close() = delegate.close()
            override fun isClosed(): Boolean = delegate.isClosed
            override fun isConnected(): Boolean = delegate.isConnected
            override fun isBound(): Boolean = delegate.isBound
            override fun setSoTimeout(timeout: Int) { delegate.soTimeout = timeout }
            override fun getSoTimeout(): Int = delegate.soTimeout
            override fun setTcpNoDelay(on: Boolean) { delegate.tcpNoDelay = on }
            override fun getTcpNoDelay(): Boolean = delegate.tcpNoDelay
            override fun setKeepAlive(on: Boolean) { delegate.keepAlive = on }
            override fun getKeepAlive(): Boolean = delegate.keepAlive
            override fun setSoLinger(on: Boolean, linger: Int) { delegate.setSoLinger(on, linger) }
            override fun getSoLinger(): Int = delegate.soLinger
            override fun setSendBufferSize(size: Int) { delegate.sendBufferSize = size }
            override fun getSendBufferSize(): Int = delegate.sendBufferSize
            override fun setReceiveBufferSize(size: Int) { delegate.receiveBufferSize = size }
            override fun getReceiveBufferSize(): Int = delegate.receiveBufferSize
            override fun getInetAddress(): InetAddress? = delegate.inetAddress
            override fun getPort(): Int = delegate.port
            override fun getLocalAddress(): InetAddress = delegate.localAddress
            override fun getLocalPort(): Int = delegate.localPort
            override fun getRemoteSocketAddress() = delegate.remoteSocketAddress
            override fun getLocalSocketAddress() = delegate.localSocketAddress
            override fun shutdownInput() = delegate.shutdownInput()
            override fun shutdownOutput() = delegate.shutdownOutput()
            override fun isInputShutdown(): Boolean = delegate.isInputShutdown
            override fun isOutputShutdown(): Boolean = delegate.isOutputShutdown
        }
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

    private fun readHttpReplyOrPreserveSshBanner(pbIn: PushbackInputStream): String {
        val prefix = ByteArray(4)
        var n = 0
        while (n < 4) {
            val b = pbIn.read()
            if (b == -1) break
            prefix[n++] = b.toByte()
        }
        if (n <= 0) return ""
        val head = String(prefix, 0, n, Charsets.ISO_8859_1)
        if (head.startsWith("SSH-", ignoreCase = false)) {
            pbIn.unread(prefix, 0, n)
            return ""
        }
        pbIn.unread(prefix, 0, n)
        return readUntilDoubleCrlf(pbIn)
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
