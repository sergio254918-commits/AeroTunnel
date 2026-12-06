package com.aerotunnel.app.inspector

import android.os.ParcelFileDescriptor
import android.system.Os
import android.system.OsConstants
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.cancel
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.FileDescriptor
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * Puente TUN <-> Socketpair para inspección L3/L4/L7 en tiempo real, Firewall y exportación PCAP
 * antes de entregar el descriptor a Xray-core (`tun-in`).
 */
class AeroPacketTapBridge(
    private val tunPfd: ParcelFileDescriptor,
    private val inspectPackets: Boolean = true,
    private val onBlockLog: (String) -> Unit = {},
    private val onFatalError: (String) -> Unit = {}
) {
    private val bridgeFd = FileDescriptor()
    private val xraySideFd = FileDescriptor()
    private val running = AtomicBoolean(false)
    private val closed = AtomicBoolean(false)
    private val fatalReported = AtomicBoolean(false)
    private val tunWriteLock = Any()
    private val blockLogLastSeenMs = ConcurrentHashMap<String, Long>()
    private val bridgeThreadSeq = AtomicInteger(0)
    private val bridgeExecutor = Executors.newFixedThreadPool(2) { runnable ->
        Thread(runnable, "aero-tap-bridge-${bridgeThreadSeq.incrementAndGet()}").apply {
            isDaemon = true
        }
    }
    private val bridgeScope = CoroutineScope(SupervisorJob() + bridgeExecutor.asCoroutineDispatcher())

    private var outboundJob: Job? = null
    private var inboundJob: Job? = null

    val xrayTunFd: Int

    fun isRunning(): Boolean = running.get() && !closed.get()

    init {
        Os.socketpair(OsConstants.AF_UNIX, OsConstants.SOCK_DGRAM, 0, bridgeFd, xraySideFd)
        try {
            runCatching {
                Os.setsockoptInt(bridgeFd, OsConstants.SOL_SOCKET, OsConstants.SO_RCVBUF, 1024 * 1024)
                Os.setsockoptInt(bridgeFd, OsConstants.SOL_SOCKET, OsConstants.SO_SNDBUF, 1024 * 1024)
                Os.setsockoptInt(xraySideFd, OsConstants.SOL_SOCKET, OsConstants.SO_RCVBUF, 1024 * 1024)
                Os.setsockoptInt(xraySideFd, OsConstants.SOL_SOCKET, OsConstants.SO_SNDBUF, 1024 * 1024)
            }
            val duped = ParcelFileDescriptor.dup(xraySideFd)
            xrayTunFd = duped.detachFd()
        } catch (t: Throwable) {
            runCatching { Os.close(bridgeFd) }
            runCatching { Os.close(xraySideFd) }
            bridgeExecutor.shutdownNow()
            throw t
        }
        // Xray usará xrayTunFd; podemos cerrar xraySideFd local sin afectar el dup.
        runCatching { Os.close(xraySideFd) }
    }

    private fun reportFatal(msg: String) {
        if (fatalReported.compareAndSet(false, true)) {
            stop()
            onFatalError(msg)
        }
    }

    fun start() {
        if (!running.compareAndSet(false, true)) return
        AeroTrafficRepository.setTapBridgeActive(true)

        val tunFd = tunPfd.fileDescriptor

        outboundJob = bridgeScope.launch {
            val buf = ByteArray(32768)
            while (isActive && running.get()) {
                val len = try {
                    Os.read(tunFd, buf, 0, buf.size)
                } catch (e: Exception) {
                    if (running.get() && isActive) {
                        reportFatal("TapBridge interrumpido al leer TUN: ${e.message ?: e.javaClass.simpleName}")
                    }
                    break
                }
                if (len <= 0) {
                    if (running.get() && isActive) {
                        reportFatal("TapBridge interrumpido: EOF en TUN")
                    }
                    break
                }

                val nowMs = System.currentTimeMillis()
                if (AeroPcapWriter.isRecording) {
                    AeroPcapWriter.writePacket(buf, len, nowMs)
                }
                if (AeroPcapOverIpServer.isRunning.value) {
                    AeroPcapOverIpServer.broadcastPacket(buf, len, nowMs)
                }

                var shouldForward = true
                if (inspectPackets || AeroFirewallEngine.enabled || AeroFirewallEngine.adBlockEnabled) {
                    val parsed = AeroPacketParser.parseIpPacket(buf, len)
                    if (parsed != null) {
                        if (parsed.protocol == AeroPacketParser.PROTO_TCP &&
                            (parsed.tcpFlags and 0x02) != 0 &&
                            (parsed.tcpFlags and 0x10) == 0
                        ) {
                            AeroTrafficRepository.invalidateFlowUid(
                                protocol = parsed.protocol,
                                srcIp = parsed.srcIp,
                                srcPort = parsed.srcPort,
                                dstIp = parsed.dstIp,
                                dstPort = parsed.dstPort
                            )
                        }

                        val dns = if (parsed.protocol == AeroPacketParser.PROTO_UDP &&
                            (parsed.dstPort == 53 || parsed.srcPort == 53) &&
                            parsed.payloadLength >= 12
                        ) {
                            AeroPacketParser.parseDnsPacket(buf, parsed.payloadOffset, parsed.payloadLength)
                        } else null

                        val tls = if (parsed.protocol == AeroPacketParser.PROTO_TCP &&
                            parsed.payloadLength >= 45
                        ) {
                            AeroPacketParser.parseTlsClientHello(buf, parsed.payloadOffset, parsed.payloadLength)
                        } else null

                        val http = if (parsed.protocol == AeroPacketParser.PROTO_TCP &&
                            parsed.payloadLength >= 10 &&
                            tls == null
                        ) {
                            AeroPacketParser.parseHttpPayload(buf, parsed.payloadOffset, parsed.payloadLength)
                        } else null

                        val (uid, appName, pkgName) = AeroTrafficRepository.resolveAppOwner(
                            protocol = parsed.protocol,
                            srcIp = parsed.srcIp,
                            srcPort = parsed.srcPort,
                            dstIp = parsed.dstIp,
                            dstPort = parsed.dstPort
                        )

                        val sniHost = tls?.sni.orEmpty()
                        val httpHost = http?.host.orEmpty()
                        val dnsHost = dns?.queryDomain.orEmpty()
                        val effectiveHost = when {
                            sniHost.isNotBlank() -> sniHost
                            httpHost.isNotBlank() -> httpHost
                            dnsHost.isNotBlank() -> dnsHost
                            else -> AeroTrafficRepository.lookupCachedHost(parsed.dstIp)
                        }

                        val decision = AeroFirewallEngine.evaluate(
                            uid = uid,
                            packageName = pkgName,
                            dstIp = parsed.dstIp,
                            hostName = effectiveHost
                        )

                        AeroTrafficRepository.recordOutboundPacket(
                            parsed = parsed,
                            dns = dns,
                            tls = tls,
                            http = http,
                            timestampMs = nowMs,
                            uid = uid,
                            appName = appName,
                            packageName = pkgName,
                            decision = decision
                        )

                        if (!decision.allowed) {
                            shouldForward = false
                            val targetLabel = effectiveHost.ifBlank { parsed.dstIp }
                            val logKey = "$appName|$targetLabel|${parsed.dstPort}|${decision.reason}"
                            if (shouldEmitBlockLog(blockLogLastSeenMs, logKey, nowMs)) {
                                onBlockLog("[Firewall] Bloqueado $appName -> $targetLabel:${parsed.dstPort} (${decision.reason})")
                            }
                            if (dns != null && !dns.isResponse && parsed.dstPort == 53) {
                                val nxdomain = AeroPacketParser.buildDnsNxdomainReply(buf, len)
                                if (nxdomain != null) {
                                    runCatching {
                                        synchronized(tunWriteLock) {
                                            if (running.get()) {
                                                Os.write(tunFd, nxdomain, 0, nxdomain.size)
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                if (shouldForward) {
                    try {
                        Os.write(bridgeFd, buf, 0, len)
                    } catch (e: Exception) {
                        if (running.get() && isActive) {
                            reportFatal("TapBridge interrumpido al escribir a Xray: ${e.message ?: e.javaClass.simpleName}")
                        }
                        break
                    }
                }
            }
        }

        inboundJob = bridgeScope.launch {
            val buf = ByteArray(32768)
            while (isActive && running.get()) {
                val len = try {
                    Os.read(bridgeFd, buf, 0, buf.size)
                } catch (e: Exception) {
                    if (running.get() && isActive) {
                        reportFatal("TapBridge interrumpido al leer desde Xray: ${e.message ?: e.javaClass.simpleName}")
                    }
                    break
                }
                if (len <= 0) {
                    if (running.get() && isActive) {
                        reportFatal("TapBridge interrumpido: EOF desde Xray")
                    }
                    break
                }

                val nowMs = System.currentTimeMillis()
                if (AeroPcapWriter.isRecording) {
                    AeroPcapWriter.writePacket(buf, len, nowMs)
                }
                if (AeroPcapOverIpServer.isRunning.value) {
                    AeroPcapOverIpServer.broadcastPacket(buf, len, nowMs)
                }

                if (inspectPackets) {
                    val parsed = AeroPacketParser.parseIpPacket(buf, len)
                    if (parsed != null) {
                        val dns = if (parsed.protocol == AeroPacketParser.PROTO_UDP &&
                            (parsed.srcPort == 53 || parsed.dstPort == 53) &&
                            parsed.payloadLength >= 12
                        ) {
                            AeroPacketParser.parseDnsPacket(buf, parsed.payloadOffset, parsed.payloadLength)
                        } else null

                        val http = if (parsed.protocol == AeroPacketParser.PROTO_TCP &&
                            parsed.payloadLength >= 10
                        ) {
                            AeroPacketParser.parseHttpPayload(buf, parsed.payloadOffset, parsed.payloadLength)
                        } else null

                        AeroTrafficRepository.recordInboundPacket(
                            parsed = parsed,
                            dns = dns,
                            http = http,
                            timestampMs = nowMs
                        )
                    }
                }

                try {
                    synchronized(tunWriteLock) {
                        if (running.get()) {
                            Os.write(tunFd, buf, 0, len)
                        }
                    }
                } catch (e: Exception) {
                    if (running.get() && isActive) {
                        reportFatal("TapBridge interrumpido al escribir a TUN: ${e.message ?: e.javaClass.simpleName}")
                    }
                    break
                }
            }
        }
    }

    @Synchronized
    fun stop() {
        if (!closed.compareAndSet(false, true)) return
        synchronized(tunWriteLock) {
            running.set(false)
        }
        AeroTrafficRepository.setTapBridgeActive(false)
        outboundJob?.cancel()
        inboundJob?.cancel()
        outboundJob = null
        inboundJob = null
        runCatching { Os.shutdown(bridgeFd, OsConstants.SHUT_RDWR) }
        runCatching { Os.close(bridgeFd) }
        bridgeScope.cancel()
        bridgeExecutor.shutdownNow()
        blockLogLastSeenMs.clear()
    }

    companion object {
        private const val BLOCK_LOG_COOLDOWN_MS = 3_000L
        private const val MAX_BLOCK_LOG_KEYS = 512

        internal fun shouldEmitBlockLog(
            lastSeenMap: ConcurrentHashMap<String, Long>,
            key: String,
            nowMs: Long
        ): Boolean {
            val prev = lastSeenMap[key]
            if (prev != null && (nowMs - prev) < BLOCK_LOG_COOLDOWN_MS) {
                return false
            }
            if (lastSeenMap.size >= MAX_BLOCK_LOG_KEYS) {
                lastSeenMap.entries.removeIf { (nowMs - it.value) >= BLOCK_LOG_COOLDOWN_MS }
                if (lastSeenMap.size >= MAX_BLOCK_LOG_KEYS) {
                    lastSeenMap.clear()
                }
            }
            lastSeenMap[key] = nowMs
            return true
        }
    }
}
