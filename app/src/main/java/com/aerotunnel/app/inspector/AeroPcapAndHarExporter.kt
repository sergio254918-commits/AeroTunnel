package com.aerotunnel.app.inspector

import com.aerotunnel.app.data.AeroProfile
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.BufferedOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong

object AeroPcapWriter {

    private const val PCAP_MAGIC_LE = 0xA1B2C3D4.toInt()
    private const val PCAP_VERSION_MAJOR = 2
    private const val PCAP_VERSION_MINOR = 4
    private const val PCAP_SNAPLEN = 65535
    private const val LINKTYPE_RAW = 101
    private const val WRITER_QUEUE_CAPACITY = 1024
    private val STOP_SENTINEL = ByteArray(0)

    val bytesWritten = AtomicLong(0L)
    val packetsWritten = AtomicLong(0L)
    val droppedPackets = AtomicLong(0L)

    private val outputLock = Any()

    @Volatile
    private var currentFile: File? = null

    @Volatile
    private var outputStream: BufferedOutputStream? = null

    @Volatile
    private var writeQueue: LinkedBlockingQueue<ByteArray>? = null

    @Volatile
    private var writerThread: Thread? = null

    @Volatile
    private var maxFileBytes: Long = 25L * 1024 * 1024

    @Volatile
    var isRecording: Boolean = false
        private set

    @Volatile
    var limitReached: Boolean = false
        private set

    fun buildGlobalHeaderBytes(): ByteArray {
        val hdr = ByteArray(24)
        putLeInt(hdr, 0, PCAP_MAGIC_LE)
        putLeShort(hdr, 4, PCAP_VERSION_MAJOR)
        putLeShort(hdr, 6, PCAP_VERSION_MINOR)
        putLeInt(hdr, 8, 0)
        putLeInt(hdr, 12, 0)
        putLeInt(hdr, 16, PCAP_SNAPLEN)
        putLeInt(hdr, 20, LINKTYPE_RAW)
        return hdr
    }

    fun buildPacketRecordBytes(data: ByteArray, length: Int, timestampMs: Long): ByteArray {
        val safeLen = length.coerceIn(0, minOf(data.size, PCAP_SNAPLEN))
        val rec = ByteArray(16 + safeLen)
        val tsSec = (timestampMs / 1000L).toInt()
        val tsUsec = ((timestampMs % 1000L) * 1000L).toInt()
        putLeInt(rec, 0, tsSec)
        putLeInt(rec, 4, tsUsec)
        putLeInt(rec, 8, safeLen)
        putLeInt(rec, 12, safeLen)
        if (safeLen > 0) {
            System.arraycopy(data, 0, rec, 16, safeLen)
        }
        return rec
    }

    @Synchronized
    fun start(file: File, maxBytes: Long = 25L * 1024 * 1024): Boolean {
        stop()
        return runCatching {
            file.parentFile?.mkdirs()
            val bos = BufferedOutputStream(FileOutputStream(file, false), 16 * 1024)
            val hdr = buildGlobalHeaderBytes()
            synchronized(outputLock) {
                bos.write(hdr)
                bos.flush()
                currentFile = file
                outputStream = bos
            }
            val queue = LinkedBlockingQueue<ByteArray>(WRITER_QUEUE_CAPACITY)
            writeQueue = queue
            maxFileBytes = maxBytes.coerceAtLeast(1024L * 64L)
            bytesWritten.set(hdr.size.toLong())
            packetsWritten.set(0L)
            droppedPackets.set(0L)
            limitReached = false
            isRecording = true

            val t = Thread({
                var sinceFlush = 0
                while (true) {
                    val rec = try {
                        queue.poll(250L, TimeUnit.MILLISECONDS)
                    } catch (_: InterruptedException) {
                        if (!isRecording && queue.isEmpty()) break
                        continue
                    }
                    if (rec == null) {
                        if (sinceFlush > 0) {
                            synchronized(outputLock) {
                                runCatching { bos.flush() }
                            }
                            sinceFlush = 0
                        }
                        if (!isRecording && queue.isEmpty()) break
                        continue
                    }
                    if (rec === STOP_SENTINEL) {
                        break
                    }
                    val written = synchronized(outputLock) {
                        if (bytesWritten.get() + rec.size > maxFileBytes) {
                            limitReached = true
                            false
                        } else {
                            runCatching {
                                bos.write(rec)
                                bytesWritten.addAndGet(rec.size.toLong())
                                packetsWritten.incrementAndGet()
                                true
                            }.getOrDefault(false)
                        }
                    }
                    if (written) {
                        sinceFlush++
                        if (sinceFlush >= 64) {
                            synchronized(outputLock) {
                                runCatching { bos.flush() }
                            }
                            sinceFlush = 0
                        }
                    }
                }
                synchronized(outputLock) {
                    runCatching { bos.flush() }
                }
            }, "aero-pcap-writer").apply {
                isDaemon = true
                start()
            }
            writerThread = t
            true
        }.getOrDefault(false)
    }

    fun writePacket(data: ByteArray, length: Int, timestampMs: Long) {
        if (!isRecording || limitReached || length <= 0) return
        val q = writeQueue ?: return
        val record = buildPacketRecordBytes(data, length, timestampMs)
        if (!q.offer(record)) {
            q.poll()
            droppedPackets.incrementAndGet()
            q.offer(record)
        }
    }

    @Synchronized
    fun flush() {
        synchronized(outputLock) {
            runCatching { outputStream?.flush() }
        }
    }

    @Synchronized
    fun stop() {
        isRecording = false
        val q = writeQueue
        val t = writerThread
        if (q != null) {
            if (!q.offer(STOP_SENTINEL)) {
                q.poll()
                droppedPackets.incrementAndGet()
                q.offer(STOP_SENTINEL)
            }
        }
        if (t != null) {
            runCatching { t.join(2500L) }
            if (t.isAlive) {
                t.interrupt()
            }
        }
        writerThread = null
        writeQueue = null
        synchronized(outputLock) {
            runCatching {
                outputStream?.flush()
                outputStream?.close()
            }
            outputStream = null
        }
    }

    @Synchronized
    fun clearCapture() {
        val f = currentFile
        val wasRec = isRecording
        stop()
        bytesWritten.set(0L)
        packetsWritten.set(0L)
        droppedPackets.set(0L)
        if (f != null && f.exists()) {
            runCatching { f.delete() }
        }
        if (wasRec && f != null) {
            start(f, maxFileBytes)
        }
    }

    @Synchronized
    fun copyCaptureTo(dest: OutputStream): Long {
        flush()
        synchronized(outputLock) {
            val f = currentFile ?: return 0L
            if (!f.exists() || f.length() == 0L) return 0L
            var total = 0L
            FileInputStream(f).use { input ->
                val buf = ByteArray(16 * 1024)
                while (true) {
                    val read = input.read(buf)
                    if (read <= 0) break
                    dest.write(buf, 0, read)
                    total += read
                }
                dest.flush()
            }
            return total
        }
    }

    fun getCaptureFile(): File? = currentFile

    private fun putLeShort(buf: ByteArray, offset: Int, value: Int) {
        buf[offset] = (value and 0xFF).toByte()
        buf[offset + 1] = ((value ushr 8) and 0xFF).toByte()
    }

    private fun putLeInt(buf: ByteArray, offset: Int, value: Int) {
        buf[offset] = (value and 0xFF).toByte()
        buf[offset + 1] = ((value ushr 8) and 0xFF).toByte()
        buf[offset + 2] = ((value ushr 16) and 0xFF).toByte()
        buf[offset + 3] = ((value ushr 24) and 0xFF).toByte()
    }
}

object AeroPcapOverIpServer {

    private val _isRunning = MutableStateFlow(false)
    val isRunning: StateFlow<Boolean> = _isRunning.asStateFlow()

    private val _activePort = MutableStateFlow(1234)
    val activePort: StateFlow<Int> = _activePort.asStateFlow()

    private val _connectedClients = MutableStateFlow(0)
    val connectedClients: StateFlow<Int> = _connectedClients.asStateFlow()

    private val clientQueues = CopyOnWriteArrayList<Channel<ByteArray>>()
    private val clientSockets = ConcurrentHashMap.newKeySet<Socket>()

    @Volatile
    private var serverSocket: ServerSocket? = null
    private var serverScope: CoroutineScope? = null
    private var acceptJob: Job? = null

    @Synchronized
    fun start(port: Int = 1234, onLog: (String) -> Unit = {}): Int {
        val safePort = port.coerceIn(1024, 65535)
        if (_isRunning.value && _activePort.value == safePort && serverSocket?.isClosed == false) {
            return safePort
        }
        stop()
        return try {
            val server = ServerSocket().apply {
                reuseAddress = true
                bind(InetSocketAddress("127.0.0.1", safePort))
            }
            val boundPort = server.localPort
            serverSocket = server
            _activePort.value = boundPort
            _connectedClients.value = 0
            _isRunning.value = true

            val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
            serverScope = scope
            acceptJob = scope.launch {
                while (isActive && !server.isClosed) {
                    val client = try {
                        server.accept()
                    } catch (_: Exception) {
                        break
                    }
                    clientSockets.add(client)
                    launch {
                        val queue = Channel<ByteArray>(capacity = 256, onBufferOverflow = BufferOverflow.DROP_OLDEST)
                        clientQueues.add(queue)
                        _connectedClients.update { it + 1 }
                        try {
                            val out = client.getOutputStream()
                            out.write(AeroPcapWriter.buildGlobalHeaderBytes())
                            out.flush()
                            for (pktRecord in queue) {
                                out.write(pktRecord)
                                out.flush()
                            }
                        } catch (_: Exception) {
                            // Cliente desconectado (Wireshark / nc cerrado)
                        } finally {
                            clientQueues.remove(queue)
                            clientSockets.remove(client)
                            queue.close()
                            _connectedClients.update { (it - 1).coerceAtLeast(0) }
                            runCatching { client.close() }
                        }
                    }
                }
            }
            onLog("[PCAP-over-IP] Servidor activo en 127.0.0.1:$boundPort (solo local / adb forward) [OK]")
            boundPort
        } catch (e: Exception) {
            _isRunning.value = false
            onLog("[PCAP-over-IP] No se pudo abrir puerto :$safePort (${e.message ?: "error"})")
            -1
        }
    }

    fun broadcastPacket(data: ByteArray, length: Int, timestampMs: Long) {
        if (!_isRunning.value || clientQueues.isEmpty() || length <= 0) return
        val record = AeroPcapWriter.buildPacketRecordBytes(data, length, timestampMs)
        for (q in clientQueues) {
            q.trySend(record)
        }
    }

    @Synchronized
    fun stop() {
        runCatching { serverSocket?.close() }
        serverSocket = null
        acceptJob?.cancel()
        acceptJob = null
        clientQueues.forEach { it.close() }
        clientQueues.clear()
        clientSockets.forEach { runCatching { it.close() } }
        clientSockets.clear()
        serverScope?.coroutineContext?.get(Job)?.cancel()
        serverScope = null
        _isRunning.value = false
        _connectedClients.value = 0
    }
}

object AeroHarWriter {

    private val SENSITIVE_HEADER_NAMES = setOf(
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "x-csrf-token",
        "x-xsrf-token",
        "x-session-token",
        "x-access-token",
        "api-key",
        "apikey",
        "x-secret",
        "x-token",
        "token"
    )

    private val SENSITIVE_QUERY_PARAM_NAMES = setOf(
        "token",
        "access_token",
        "id_token",
        "refresh_token",
        "auth",
        "apikey",
        "api_key",
        "key",
        "secret",
        "password",
        "passwd",
        "pwd",
        "session",
        "sessionid",
        "sid",
        "jwt",
        "sig",
        "signature",
        "code",
        "credential",
        "client_secret"
    )

    internal fun redactUrlQuerySecrets(url: String): String {
        val qIdx = url.indexOf('?')
        if (qIdx < 0) return url
        val fragIdx = url.indexOf('#', qIdx + 1)
        val base = url.substring(0, qIdx)
        val query = if (fragIdx >= 0) url.substring(qIdx + 1, fragIdx) else url.substring(qIdx + 1)
        val fragment = if (fragIdx >= 0) url.substring(fragIdx) else ""
        if (query.isEmpty()) return url
        val redactedQuery = query.split('&').joinToString("&") { part ->
            val eqIdx = part.indexOf('=')
            if (eqIdx <= 0) {
                part
            } else {
                val rawKey = part.substring(0, eqIdx)
                val normKey = rawKey.trim().lowercase(java.util.Locale.US)
                if (normKey in SENSITIVE_QUERY_PARAM_NAMES) {
                    "$rawKey=[REDACTED]"
                } else {
                    part
                }
            }
        }
        return "$base?$redactedQuery$fragment"
    }

    fun toHarJson(
        entries: List<CapturedHttpEntry>,
        appVersion: String = "1.0",
        redactSensitiveHeaders: Boolean = true
    ): String {
        return buildString {
            append("{\n")
            append("  \"log\": {\n")
            append("    \"version\": \"1.2\",\n")
            append("    \"creator\": {\n")
            append("      \"name\": \"AeroTunnel Pro\",\n")
            append("      \"version\": \"").append(esc(appVersion)).append("\"\n")
            append("    },\n")
            append("    \"entries\": [\n")
            entries.forEachIndexed { idx, entry ->
                val isoTime = DateTimeFormatter.ISO_INSTANT.format(
                    Instant.ofEpochMilli(entry.timestampMs).atOffset(ZoneOffset.UTC)
                )
                append("      {\n")
                append("        \"startedDateTime\": \"").append(esc(isoTime)).append("\",\n")
                append("        \"time\": 0,\n")
                append("        \"serverIPAddress\": \"").append(esc(entry.dstIp)).append("\",\n")
                append("        \"request\": {\n")
                val safeUrl = if (redactSensitiveHeaders) redactUrlQuerySecrets(entry.url) else entry.url
                append("          \"method\": \"").append(esc(entry.method.ifBlank { "GET" })).append("\",\n")
                append("          \"url\": \"").append(esc(safeUrl)).append("\",\n")
                append("          \"httpVersion\": \"HTTP/1.1\",\n")
                append("          \"cookies\": [],\n")
                append("          \"headers\": ").append(headersArrayJson(entry.requestHeaders, redactSensitiveHeaders)).append(",\n")
                append("          \"queryString\": [],\n")
                append("          \"headersSize\": -1,\n")
                append("          \"bodySize\": ").append(entry.bytesSize).append("\n")
                append("        },\n")
                append("        \"response\": {\n")
                append("          \"status\": ").append(entry.statusCode).append(",\n")
                append("          \"statusText\": \"").append(esc(entry.statusReason)).append("\",\n")
                append("          \"httpVersion\": \"HTTP/1.1\",\n")
                append("          \"cookies\": [],\n")
                append("          \"headers\": ").append(headersArrayJson(entry.responseHeaders, redactSensitiveHeaders)).append(",\n")
                append("          \"content\": {\n")
                append("            \"size\": ").append(entry.bytesSize).append(",\n")
                append("            \"mimeType\": \"").append(esc(entry.contentType.ifBlank { "application/octet-stream" })).append("\"\n")
                append("          },\n")
                append("          \"redirectURL\": \"\",\n")
                append("          \"headersSize\": -1,\n")
                append("          \"bodySize\": ").append(entry.bytesSize).append("\n")
                append("        },\n")
                append("        \"cache\": {},\n")
                append("        \"timings\": {\"send\": 0, \"wait\": 0, \"receive\": 0}\n")
                append("      }")
                if (idx < entries.lastIndex) append(",")
                append("\n")
            }
            append("    ]\n")
            append("  }\n")
            append("}")
        }
    }

    private fun headersArrayJson(
        headers: Map<String, String>,
        redactSensitiveHeaders: Boolean
    ): String {
        if (headers.isEmpty()) return "[]"
        return buildString {
            append("[")
            var first = true
            headers.forEach { (k, v) ->
                if (!first) append(", ")
                first = false
                val safeVal = if (redactSensitiveHeaders && k.trim().lowercase(java.util.Locale.US) in SENSITIVE_HEADER_NAMES) {
                    "[REDACTED]"
                } else {
                    v
                }
                append("{\"name\": \"").append(esc(k)).append("\", \"value\": \"").append(esc(safeVal)).append("\"}")
            }
            append("]")
        }
    }

    private fun esc(value: String): String = AeroProfile.escapeJsonString(value)
}
