package com.aerotunnel.app.inspector

import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.os.Build
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.net.InetSocketAddress
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedDeque
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

enum class ConnectionStatus {
    ACTIVE,
    CLOSED,
    BLOCKED
}

data class CapturedConnection(
    val id: String,
    val uid: Int,
    val appName: String,
    val packageName: String,
    val ipProtocol: Int,
    val l7Proto: String,
    val srcIp: String,
    val srcPort: Int,
    val dstIp: String,
    val dstPort: Int,
    val hostInfo: String,
    val sni: String,
    val dnsQuery: String,
    val url: String,
    val status: ConnectionStatus,
    val blockReason: String,
    val sentBytes: Long,
    val rcvdBytes: Long,
    val sentPkts: Int,
    val rcvdPkts: Int,
    val firstSeenMs: Long,
    val lastSeenMs: Long
)

data class AppTrafficStat(
    val uid: Int,
    val appName: String,
    val packageName: String,
    val sentBytes: Long,
    val rcvdBytes: Long,
    val totalConns: Int,
    val activeConns: Int,
    val blockedConns: Int
)

data class CapturedHttpEntry(
    val id: String,
    val timestampMs: Long,
    val appName: String,
    val packageName: String,
    val method: String,
    val host: String,
    val path: String,
    val url: String,
    val dstIp: String,
    val dstPort: Int,
    val statusCode: Int,
    val statusReason: String,
    val userAgent: String,
    val contentType: String,
    val requestHeaders: Map<String, String>,
    val responseHeaders: Map<String, String>,
    val bytesSize: Long
)

data class TrafficSummary(
    val totalConnections: Int = 0,
    val activeConnections: Int = 0,
    val blockedCount: Int = 0,
    val capturedPackets: Long = 0L,
    val totalBytesObserved: Long = 0L,
    val pcapBytesWritten: Long = 0L,
    val pcapPacketsWritten: Long = 0L,
    val tapBridgeActive: Boolean = false
)

object AeroTrafficRepository {

    private const val MAX_CONNECTIONS = 1500
    private const val MAX_HTTP_ENTRIES = 500

    private val connectionMap = ConcurrentHashMap<String, CapturedConnection>()
    private val ipToDomainCache = ConcurrentHashMap<String, String>()
    private val uidToAppCache = ConcurrentHashMap<Int, Pair<String, String>>()
    private val flowUidCache = ConcurrentHashMap<String, Int>()
    private val httpDeque = ConcurrentLinkedDeque<CapturedHttpEntry>()
    private val connLastHttpId = ConcurrentHashMap<String, String>()

    private val packetSeq = AtomicLong(0L)
    private val totalBytesCounter = AtomicLong(0L)
    private val tapActiveFlag = AtomicBoolean(false)

    @Volatile
    private var appContext: Context? = null

    private val _connections = MutableStateFlow<List<CapturedConnection>>(emptyList())
    val connections: StateFlow<List<CapturedConnection>> = _connections.asStateFlow()

    private val _appStats = MutableStateFlow<List<AppTrafficStat>>(emptyList())
    val appStats: StateFlow<List<AppTrafficStat>> = _appStats.asStateFlow()

    private val _httpEntries = MutableStateFlow<List<CapturedHttpEntry>>(emptyList())
    val httpEntries: StateFlow<List<CapturedHttpEntry>> = _httpEntries.asStateFlow()

    private val _summary = MutableStateFlow(TrafficSummary())
    val summary: StateFlow<TrafficSummary> = _summary.asStateFlow()

    fun initAppResolver(context: Context) {
        val ctx = context.applicationContext
        appContext = ctx
        runCatching {
            val pm = ctx.packageManager
            @Suppress("DEPRECATION")
            val apps = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getInstalledApplications(PackageManager.ApplicationInfoFlags.of(0L))
            } else {
                pm.getInstalledApplications(0)
            }
            apps.forEach { info ->
                val label = runCatching { pm.getApplicationLabel(info).toString() }
                    .getOrDefault(info.packageName)
                uidToAppCache.putIfAbsent(info.uid, label to info.packageName)
                AeroFirewallEngine.setPackageUidMapping(info.packageName, info.uid)
            }
        }
    }

    fun setTapBridgeActive(active: Boolean) {
        tapActiveFlag.set(active)
        refreshSnapshots()
    }

    fun resolveAppOwner(
        protocol: Int,
        srcIp: String,
        srcPort: Int,
        dstIp: String,
        dstPort: Int
    ): Triple<Int, String, String> {
        val ctx = appContext ?: return Triple(-1, "Sistema / Desconocido", "")
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q ||
            (protocol != AeroPacketParser.PROTO_TCP && protocol != AeroPacketParser.PROTO_UDP) ||
            srcPort <= 0 || dstPort <= 0
        ) {
            return Triple(-1, "Sistema / Kernel", "")
        }

        val flowKey = "$protocol|$srcIp:$srcPort|$dstIp:$dstPort"
        flowUidCache[flowKey]?.let { cachedUid ->
            if (cachedUid < 0) return Triple(-1, "Sistema / Kernel", "")
            uidToAppCache[cachedUid]?.let { return Triple(cachedUid, it.first, it.second) }
        }

        val uid = runCatching {
            val cm = ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
                ?: return@runCatching -1
            cm.getConnectionOwnerUid(
                protocol,
                InetSocketAddress(srcIp, srcPort),
                InetSocketAddress(dstIp, dstPort)
            )
        }.getOrDefault(-1)

        if (flowUidCache.size > 4096) {
            flowUidCache.clear()
        }
        flowUidCache[flowKey] = uid

        if (uid < 0) {
            return Triple(-1, "Sistema / Kernel", "")
        }

        val cached = uidToAppCache[uid]
        if (cached != null) {
            return Triple(uid, cached.first, cached.second)
        }

        val resolved = runCatching {
            val pm = ctx.packageManager
            val pkgs = pm.getPackagesForUid(uid)
            val primaryPkg = pkgs?.firstOrNull().orEmpty()
            if (primaryPkg.isNotEmpty()) {
                val appInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    pm.getApplicationInfo(primaryPkg, PackageManager.ApplicationInfoFlags.of(0L))
                } else {
                    @Suppress("DEPRECATION")
                    pm.getApplicationInfo(primaryPkg, 0)
                }
                val label = pm.getApplicationLabel(appInfo).toString()
                AeroFirewallEngine.setPackageUidMapping(primaryPkg, uid)
                label to primaryPkg
            } else {
                "UID $uid" to ""
            }
        }.getOrDefault("UID $uid" to "")

        uidToAppCache[uid] = resolved
        return Triple(uid, resolved.first, resolved.second)
    }

    fun lookupCachedHost(dstIp: String): String = ipToDomainCache[dstIp].orEmpty()

    fun recordOutboundPacket(
        parsed: ParsedIpPacket,
        dns: DnsParsedInfo?,
        tls: TlsClientHelloInfo?,
        http: HttpParsedInfo?,
        timestampMs: Long,
        uid: Int,
        appName: String,
        packageName: String,
        decision: FirewallDecision
    ): CapturedConnection {
        packetSeq.incrementAndGet()
        totalBytesCounter.addAndGet(parsed.totalLength.toLong())

        val key = "${parsed.protocol}:${parsed.srcIp}:${parsed.srcPort}->${parsed.dstIp}:${parsed.dstPort}"
        val existing = connectionMap[key]

        val cachedHost = ipToDomainCache[parsed.dstIp].orEmpty()
        val resolvedDnsQuery = dns?.queryDomain?.takeIf { it.isNotBlank() } ?: existing?.dnsQuery.orEmpty()
        val resolvedSni = tls?.sni?.takeIf { it.isNotBlank() } ?: existing?.sni.orEmpty()
        val httpHost = http?.host?.takeIf { it.isNotBlank() }.orEmpty()
        val resolvedHost = listOf(resolvedSni, httpHost, resolvedDnsQuery, existing?.hostInfo.orEmpty(), cachedHost)
            .firstOrNull { it.isNotBlank() }
            .orEmpty()

        val l7 = AeroPacketParser.classifyL7(parsed.protocol, parsed.dstPort, dns, tls, http)
        val effectiveL7 = if (existing != null && existing.l7Proto !in listOf("TCP", "UDP", "")) {
            if (l7 in listOf("DNS", "TLS", "HTTP")) l7 else existing.l7Proto
        } else {
            l7
        }

        val url = when {
            http != null && http.isRequest -> {
                val scheme = if (parsed.dstPort == 443) "https" else "http"
                val h = http.host.ifBlank { resolvedHost.ifBlank { parsed.dstIp } }
                if (http.path.startsWith("http://") || http.path.startsWith("https://")) {
                    http.path
                } else {
                    "$scheme://$h${http.path}"
                }
            }
            existing?.url?.isNotBlank() == true -> existing.url
            resolvedSni.isNotBlank() -> "https://$resolvedSni"
            else -> ""
        }

        val isTcpFinOrRst = parsed.protocol == AeroPacketParser.PROTO_TCP && (parsed.tcpFlags and 0x05) != 0
        val newStatus = when {
            !decision.allowed -> ConnectionStatus.BLOCKED
            existing?.status == ConnectionStatus.BLOCKED -> ConnectionStatus.BLOCKED
            isTcpFinOrRst -> ConnectionStatus.CLOSED
            else -> ConnectionStatus.ACTIVE
        }

        val updated = if (existing == null) {
            if (connectionMap.size >= MAX_CONNECTIONS) {
                trimOldestConnections()
            }
            CapturedConnection(
                id = key,
                uid = uid,
                appName = appName,
                packageName = packageName,
                ipProtocol = parsed.protocol,
                l7Proto = effectiveL7,
                srcIp = parsed.srcIp,
                srcPort = parsed.srcPort,
                dstIp = parsed.dstIp,
                dstPort = parsed.dstPort,
                hostInfo = resolvedHost,
                sni = resolvedSni,
                dnsQuery = resolvedDnsQuery,
                url = url,
                status = newStatus,
                blockReason = if (!decision.allowed) decision.reason else "",
                sentBytes = parsed.totalLength.toLong(),
                rcvdBytes = 0L,
                sentPkts = 1,
                rcvdPkts = 0,
                firstSeenMs = timestampMs,
                lastSeenMs = timestampMs
            )
        } else {
            existing.copy(
                uid = if (existing.uid >= 0) existing.uid else uid,
                appName = if (existing.uid >= 0) existing.appName else appName,
                packageName = if (existing.packageName.isNotEmpty()) existing.packageName else packageName,
                l7Proto = effectiveL7,
                hostInfo = resolvedHost,
                sni = resolvedSni,
                dnsQuery = resolvedDnsQuery,
                url = url,
                status = newStatus,
                blockReason = if (!decision.allowed) decision.reason else existing.blockReason,
                sentBytes = existing.sentBytes + parsed.totalLength.toLong(),
                sentPkts = existing.sentPkts + 1,
                lastSeenMs = timestampMs
            )
        }
        connectionMap[key] = updated

        if (http != null && http.isRequest && decision.allowed) {
            val entryId = "http_${timestampMs}_${packetSeq.get()}"
            val entry = CapturedHttpEntry(
                id = entryId,
                timestampMs = timestampMs,
                appName = updated.appName,
                packageName = updated.packageName,
                method = http.method,
                host = http.host.ifBlank { resolvedHost.ifBlank { parsed.dstIp } },
                path = http.path,
                url = url.ifBlank { "http://${parsed.dstIp}${http.path}" },
                dstIp = parsed.dstIp,
                dstPort = parsed.dstPort,
                statusCode = 0,
                statusReason = "Pending",
                userAgent = http.userAgent,
                contentType = http.contentType,
                requestHeaders = http.headers,
                responseHeaders = emptyMap(),
                bytesSize = parsed.payloadLength.toLong()
            )
            httpDeque.addFirst(entry)
            connLastHttpId[key] = entryId
            while (httpDeque.size > MAX_HTTP_ENTRIES) {
                httpDeque.pollLast()
            }
        }

        return updated
    }

    fun recordInboundPacket(
        parsed: ParsedIpPacket,
        dns: DnsParsedInfo?,
        http: HttpParsedInfo?,
        timestampMs: Long
    ) {
        packetSeq.incrementAndGet()
        totalBytesCounter.addAndGet(parsed.totalLength.toLong())

        if (dns != null && dns.isResponse && dns.queryDomain.isNotBlank()) {
            if (ipToDomainCache.size > 2048) ipToDomainCache.clear()
            dns.resolvedIps.forEach { ip ->
                ipToDomainCache[ip] = dns.queryDomain
            }
        }

        // La conexión almacenada usa clave outbound: app(dstIp:dstPort en inbound) -> remote(srcIp:srcPort en inbound)
        val key = "${parsed.protocol}:${parsed.dstIp}:${parsed.dstPort}->${parsed.srcIp}:${parsed.srcPort}"
        val isTcpFinOrRst = parsed.protocol == AeroPacketParser.PROTO_TCP && (parsed.tcpFlags and 0x05) != 0

        val updated = connectionMap.computeIfPresent(key) { _, existing ->
            val newStatus = when {
                existing.status == ConnectionStatus.BLOCKED -> ConnectionStatus.BLOCKED
                isTcpFinOrRst -> ConnectionStatus.CLOSED
                else -> existing.status
            }
            val extraHost = dns?.queryDomain?.takeIf { it.isNotBlank() } ?: existing.hostInfo
            val extraDns = dns?.queryDomain?.takeIf { it.isNotBlank() } ?: existing.dnsQuery
            existing.copy(
                hostInfo = extraHost,
                dnsQuery = extraDns,
                status = newStatus,
                rcvdBytes = existing.rcvdBytes + parsed.totalLength.toLong(),
                rcvdPkts = existing.rcvdPkts + 1,
                lastSeenMs = timestampMs
            )
        } ?: return

        if (http != null && !http.isRequest) {
            val entryId = connLastHttpId[key]
            if (entryId != null) {
                val target = httpDeque.firstOrNull { it.id == entryId }
                if (target != null) {
                    val updatedEntry = target.copy(
                        statusCode = http.statusCode,
                        statusReason = http.statusReason,
                        contentType = http.contentType.ifBlank { target.contentType },
                        responseHeaders = http.headers,
                        bytesSize = target.bytesSize + parsed.payloadLength.toLong()
                    )
                    httpDeque.remove(target)
                    httpDeque.addFirst(updatedEntry)
                }
            }
        }
    }

    fun refreshSnapshots() {
        val now = System.currentTimeMillis()
        // Marcar como CLOSED conexiones sin tráfico > 90s si estaban ACTIVE (atómico)
        val connsList = connectionMap.keys.mapNotNull { key ->
            connectionMap.computeIfPresent(key) { _, conn ->
                if (conn.status == ConnectionStatus.ACTIVE && (now - conn.lastSeenMs) > 90_000L) {
                    conn.copy(status = ConnectionStatus.CLOSED)
                } else {
                    conn
                }
            }
        }.sortedByDescending { it.lastSeenMs }

        _connections.value = connsList

        val grouped = connsList.groupBy { if (it.packageName.isNotEmpty()) it.packageName else it.appName }
        val stats = grouped.map { (_, items) ->
            val first = items.first()
            AppTrafficStat(
                uid = first.uid,
                appName = first.appName,
                packageName = first.packageName,
                sentBytes = items.sumOf { it.sentBytes },
                rcvdBytes = items.sumOf { it.rcvdBytes },
                totalConns = items.size,
                activeConns = items.count { it.status == ConnectionStatus.ACTIVE },
                blockedConns = items.count { it.status == ConnectionStatus.BLOCKED }
            )
        }.sortedByDescending { it.sentBytes + it.rcvdBytes }

        _appStats.value = stats
        _httpEntries.value = httpDeque.toList()
        _summary.value = TrafficSummary(
            totalConnections = connsList.size,
            activeConnections = connsList.count { it.status == ConnectionStatus.ACTIVE },
            blockedCount = connsList.count { it.status == ConnectionStatus.BLOCKED },
            capturedPackets = packetSeq.get(),
            totalBytesObserved = totalBytesCounter.get(),
            pcapBytesWritten = AeroPcapWriter.bytesWritten.get(),
            pcapPacketsWritten = AeroPcapWriter.packetsWritten.get(),
            tapBridgeActive = tapActiveFlag.get()
        )
    }

    fun clearAll() {
        connectionMap.clear()
        httpDeque.clear()
        connLastHttpId.clear()
        ipToDomainCache.clear()
        flowUidCache.clear()
        packetSeq.set(0L)
        totalBytesCounter.set(0L)
        _connections.value = emptyList()
        _appStats.value = emptyList()
        _httpEntries.value = emptyList()
        refreshSnapshots()
    }

    private fun trimOldestConnections() {
        val oldest = connectionMap.entries.sortedBy { it.value.lastSeenMs }.take(250)
        oldest.forEach { connectionMap.remove(it.key) }
    }
}
