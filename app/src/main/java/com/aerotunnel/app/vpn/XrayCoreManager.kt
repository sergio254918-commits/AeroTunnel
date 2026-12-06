package com.aerotunnel.app.vpn

import android.content.Context
import com.aerotunnel.app.inspector.AeroPacketParser
import com.aerotunnel.app.inspector.AeroTrafficRepository
import libv2ray.CoreCallbackHandler
import libv2ray.CoreController
import libv2ray.Libv2ray
import libv2ray.ProcessFinder
import java.io.File
import java.io.FileOutputStream
import java.util.Locale

/**
 * Encapsula el ciclo de vida del motor nativo `Xray-core` (`libv2ray.aar`),
 * la copia bajo demanda de geo-assets, sondas de latencia reales y consulta de métricas.
 */
internal class XrayCoreManager(
    private val appContext: Context,
    private val filesDir: File,
    private val onLog: (String) -> Unit
) {

    @Volatile
    private var controller: CoreController? = null

    fun isRunning(): Boolean = controller?.isRunning == true

    fun startWithTun(configJson: String, tunFd: Int): Boolean {
        stop()
        return runCatching {
            runCatching { go.Seq.setContext(appContext) }
            ensureGeoAssets(configJson)
            Libv2ray.initCoreEnv(filesDir.absolutePath, "")
            val coreVer = runCatching { Libv2ray.checkVersionX() }.getOrNull()
            if (!coreVer.isNullOrBlank()) {
                onLog("[Xray-core] Motor nativo $coreVer inicializado [OK]")
            }
            val created = Libv2ray.newCoreController(object : CoreCallbackHandler {
                override fun onEmitStatus(p0: Long, p1: String?): Long {
                    if (!p1.isNullOrBlank()) {
                        onLog("[Xray] $p1")
                    }
                    return 0L
                }

                override fun shutdown(): Long = 0L
                override fun startup(): Long = 0L
            })

            runCatching {
                created.registerProcessFinder(object : ProcessFinder {
                    override fun findProcessByConnection(
                        network: String?,
                        srcIp: String?,
                        srcPort: Long,
                        dstIp: String?,
                        dstPort: Long
                    ): Long {
                        val proto = if (network.equals("udp", ignoreCase = true)) {
                            AeroPacketParser.PROTO_UDP
                        } else {
                            AeroPacketParser.PROTO_TCP
                        }
                        val (uid, _, _) = AeroTrafficRepository.resolveAppOwner(
                            protocol = proto,
                            srcIp = srcIp.orEmpty(),
                            srcPort = srcPort.toInt(),
                            dstIp = dstIp.orEmpty(),
                            dstPort = dstPort.toInt()
                        )
                        return uid.toLong()
                    }
                })
            }

            created.startLoop(configJson, tunFd)
            controller = created
            created.isRunning
        }.onFailure { err ->
            onLog("[Xray-core] Error de arranque: ${err.message ?: "config inválida"}")
        }.getOrDefault(false)
    }

    fun stop() {
        runCatching {
            if (controller?.isRunning == true) {
                controller?.stopLoop()
            }
        }
        controller = null
    }

    fun verifyRealTunnelDelay(): Long? {
        val active = controller ?: return null
        if (!active.isRunning) return null
        val probeUrls = listOf(
            "https://www.google.com/generate_204",
            "https://cp.cloudflare.com/generate_204"
        )
        for (url in probeUrls) {
            val delayMs = runCatching { active.measureDelay(url) }.getOrNull()
            if (delayMs != null && delayMs > 0L) {
                return delayMs
            }
        }
        return null
    }

    fun queryUpDownBytes(): Pair<Long, Long>? {
        val active = controller ?: return null
        if (!active.isRunning) return null
        val raw = runCatching { active.queryAllOutboundTrafficStats() }.getOrNull().orEmpty()
        if (raw.isBlank()) return null
        var up = 0L
        var down = 0L
        raw.split(";").forEach { item ->
            val parts = item.trim().split(",")
            if (parts.size >= 3) {
                val tag = parts[0].trim()
                val dir = parts[1].trim().lowercase(Locale.US)
                val valBytes = parts[2].trim().toLongOrNull() ?: 0L
                if (tag != "blackhole") {
                    if (dir == "uplink" || dir == "up") up += valBytes
                    else if (dir == "downlink" || dir == "down") down += valBytes
                }
            }
        }
        return up to down
    }

    private fun ensureGeoAssets(configJson: String) {
        val neededAssets = buildList {
            if (configJson.contains("geoip:", ignoreCase = true)) {
                add("geoip.dat")
                add("geoip-only-cn-private.dat")
            }
            if (configJson.contains("geosite:", ignoreCase = true)) {
                add("geosite.dat")
            }
        }
        for (assetName in neededAssets) {
            val destFile = File(filesDir, assetName)
            if (destFile.exists() && destFile.length() > 0L) continue
            runCatching {
                appContext.assets.open(assetName).use { input ->
                    FileOutputStream(destFile).use { output ->
                        input.copyTo(output, bufferSize = 32 * 1024)
                    }
                }
            }
        }
    }
}
