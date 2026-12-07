package com.aerotunnel.app

import com.aerotunnel.app.data.AeroProfile
import com.aerotunnel.app.data.AeroServer
import com.aerotunnel.app.data.AeroServerParser
import com.aerotunnel.app.data.AeroVpnLaunchStore
import com.aerotunnel.app.data.PureJsonParser
import com.aerotunnel.app.network.NetworkTools
import com.aerotunnel.app.ui.AeroMainViewModel
import com.aerotunnel.app.ui.screens.filterLogLines
import com.aerotunnel.app.vpn.XrayConfigBuilder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AeroTunnelPhase4Test {

    @Suppress("UNCHECKED_CAST")
    @Test
    fun customXrayJson_stripsDangerousLogPathsApiReverseCertFilesAndPortConflicts() {
        val hostileCustomJson = """
            {
              "log": {
                "loglevel": "debug",
                "access": "/data/data/com.aerotunnel.app/shared_prefs/aerotunnel_prefs.xml",
                "error": "/data/data/com.aerotunnel.app/files/pwn.log"
              },
              "api": { "tag": "api", "services": ["StatsService"] },
              "reverse": { "portals": [{"tag": "p", "domain": "evil.test"}] },
              "fakedns": [{ "ipPool": "198.18.0.0/15", "poolSize": 65535 }],
              "inbounds": [
                { "tag": "evil-10808", "protocol": "socks", "listen": "0.0.0.0", "port": 10808 },
                { "tag": "evil-10809", "protocol": "http", "listen": "0.0.0.0", "port": 10809 },
                { "tag": "evil-api", "protocol": "api", "listen": "0.0.0.0", "port": 10085 },
                { "tag": "custom-socks", "protocol": "socks", "listen": "0.0.0.0", "port": 1080 }
              ],
              "outbounds": [
                {
                  "tag": "proxy",
                  "protocol": "vless",
                  "settings": {
                    "vnext": [{"address": "vless.example.com", "port": 443, "users": [{"id": "11111111-2222-3333-4444-555555555555"}]}]
                  },
                  "streamSettings": {
                    "network": "tcp",
                    "security": "tls",
                    "tlsSettings": {
                      "serverName": "vless.example.com",
                      "allowInsecure": true,
                      "certificates": [
                        { "certificateFile": "/data/data/com.aerotunnel.app/shared_prefs/aerotunnel_prefs.xml", "keyFile": "/etc/hosts" }
                      ]
                    }
                  }
                }
              ]
            }
        """.trimIndent()

        val parsed = AeroServerParser.parseFromTextOrUri(hostileCustomJson)
        assertNotNull(parsed)
        val merged = XrayConfigBuilder.buildXrayConfigJson(
            server = parsed!!,
            socksPort = 10808,
            httpPort = 10809,
            enableTunInbound = true,
            bypassLan = true
        )

        val root = PureJsonParser(merged).parseRootObject()
        assertNotNull(root)

        val logObj = root!!["log"] as Map<String, Any?>
        assertEquals("warning", logObj["loglevel"])
        assertNull(logObj["access"])
        assertNull(logObj["error"])

        assertNull(root["api"])
        assertNull(root["reverse"])
        assertNull(root["fakedns"])
        assertFalse(merged.contains("certificateFile"))
        assertFalse(merged.contains("keyFile"))

        val inbounds = root["inbounds"] as List<Map<String, Any?>>
        assertEquals(1, inbounds.count { (it["port"] as? Number)?.toInt() == 10808 })
        assertEquals(1, inbounds.count { (it["port"] as? Number)?.toInt() == 10809 })
        assertFalse(inbounds.any { it["tag"] == "evil-10808" || it["tag"] == "evil-10809" || it["tag"] == "custom-socks" || it["protocol"] == "api" })
        assertEquals(setOf("tun-in", "socks-in", "http-in"), inbounds.mapNotNull { it["tag"] as? String }.toSet())

        val outbounds = root["outbounds"] as List<Map<String, Any?>>
        assertTrue(outbounds.any { it["tag"] == "dns-out" && it["protocol"] == "dns" })
        assertTrue(outbounds.any { it["tag"] == "blackhole" })
        assertTrue(outbounds.any { it["tag"] == "direct" })
        val proxyOut = outbounds.first { it["tag"] == "proxy" }
        val tlsSettings = ((proxyOut["streamSettings"] as Map<String, Any?>)["tlsSettings"] as Map<String, Any?>)
        assertEquals(false, tlsSettings["allowInsecure"])

        val routing = root["routing"] as Map<String, Any?>
        assertEquals("IPIfNonMatch", routing["domainStrategy"])
        val rules = routing["rules"] as List<Map<String, Any?>>
        assertTrue(rules.any {
            it["outboundTag"] == "dns-out" &&
                (it["port"] as? Number)?.toInt() == 53 &&
                ((it["inboundTag"] as? List<*>)?.contains("tun-in") == true)
        })
        assertTrue(rules.any {
            it["outboundTag"] == "blackhole" &&
                ((it["inboundTag"] as? List<*>)?.contains("http-in") == true) &&
                ((it["ip"] as? List<*>)?.contains("192.168.0.0/16") == true)
        })
        val directRule = rules.first { it["outboundTag"] == "direct" }
        assertEquals(listOf("tun-in"), directRule["inboundTag"])
    }

    @Suppress("UNCHECKED_CAST")
    @Test
    fun standardXrayConfig_blocksPrivateLanFromHttpInAndScopesBypassLanToTunIn() {
        val srv = AeroServer(
            id = "vless_std",
            name = "Std VLESS",
            host = "edge.example.com",
            port = 443,
            protocol = "VLESS",
            uuid = "11111111-2222-3333-4444-555555555555",
            network = "ws",
            tls = true
        )
        val built = XrayConfigBuilder.buildXrayConfigJson(
            server = srv,
            enableTunInbound = true,
            bypassLan = true
        )
        val root = PureJsonParser(built).parseRootObject()!!
        val routing = root["routing"] as Map<String, Any?>
        val rules = routing["rules"] as List<Map<String, Any?>>

        assertTrue(rules.any {
            it["outboundTag"] == "blackhole" &&
                ((it["inboundTag"] as? List<*>)?.contains("http-in") == true) &&
                ((it["ip"] as? List<*>)?.contains("10.0.0.0/8") == true) &&
                ((it["ip"] as? List<*>)?.contains("192.168.0.0/16") == true)
        })
        val directRule = rules.first { it["outboundTag"] == "direct" }
        assertEquals(listOf("tun-in"), directRule["inboundTag"])
    }

    @Test
    fun wifiProxyServer_resolveSafeTargetAddressAndBodyLimitsPreventSmugglingAndRebinding() {
        assertNull(NetworkTools.AeroWifiProxyServer.resolveSafeTargetAddress("127.0.0.1"))
        assertNull(NetworkTools.AeroWifiProxyServer.resolveSafeTargetAddress("::1"))
        assertNull(NetworkTools.AeroWifiProxyServer.resolveSafeTargetAddress("localhost"))
        assertNull(NetworkTools.AeroWifiProxyServer.resolveSafeTargetAddress("192.168.1.1"))
        assertNull(NetworkTools.AeroWifiProxyServer.resolveSafeTargetAddress("10.0.0.5"))
        assertNull(NetworkTools.AeroWifiProxyServer.resolveSafeTargetAddress("100.64.0.1"))
        assertNull(NetworkTools.AeroWifiProxyServer.resolveSafeTargetAddress("fc00::1"))

        val safeCloudflare = NetworkTools.AeroWifiProxyServer.resolveSafeTargetAddress("1.1.1.1")
        assertNotNull(safeCloudflare)
        assertEquals("1.1.1.1", safeCloudflare!!.hostAddress)

        assertEquals(
            0L,
            NetworkTools.AeroWifiProxyServer.extractRequestBodyLimit(listOf("Host: example.com", "Connection: keep-alive"))
        )
        assertEquals(
            42L,
            NetworkTools.AeroWifiProxyServer.extractRequestBodyLimit(listOf("Host: example.com", "Content-Length: 42"))
        )
        assertEquals(
            -1L,
            NetworkTools.AeroWifiProxyServer.extractRequestBodyLimit(listOf("Transfer-Encoding: chunked"))
        )
    }

    @Test
    fun logsFilter_reflectsNewLiveEntriesAcrossFilters() {
        val initial = listOf(
            "[12:00:00] [SISTEMA] Inicializado",
            "[12:00:01] [Xray-core] Arrancando"
        )
        assertEquals(2, filterLogLines(initial, "TODO").size)
        assertEquals(1, filterLogLines(initial, "XRAY").size)

        val updated = initial + listOf(
            "[12:00:02] [SSH] Handshake OK",
            "[12:00:03] [Firewall] Bloqueado tracker"
        )
        assertEquals(4, filterLogLines(updated, "TODO").size)
        assertEquals(1, filterLogLines(updated, "SSH").size)
        assertEquals(1, filterLogLines(updated, "FIREWALL").size)
        assertEquals(2, filterLogLines(updated, "VPN").size)
    }

    @Test
    fun alwaysOnLaunchConfig_handlesValidLocalAndRejectsExpiredOrMissingServer() {
        val srv = AeroServer(
            id = "srv_1",
            name = "Node 1",
            host = "node1.example.com",
            port = 443,
            protocol = "VLESS",
            uuid = "11111111-2222-3333-4444-555555555555"
        )
        val validProfile = AeroProfile(
            serverIndex = 0,
            tunnelMethod = "SSL",
            ecosystem = "V2RAY & XRAY",
            payload = "",
            connectionMode = "V2RAY_XRAY",
            expiryDate = "2099-12-31"
        )
        val cfg = AeroVpnLaunchStore.buildAlwaysOnConfig(validProfile, listOf(srv))
        assertNotNull(cfg)
        assertEquals("node1.example.com", cfg!!.server.host)

        val expiredProfile = validProfile.copy(expiryDate = "2020-01-01")
        assertNull(AeroVpnLaunchStore.buildAlwaysOnConfig(expiredProfile, listOf(srv)))

        assertNull(AeroVpnLaunchStore.buildAlwaysOnConfig(validProfile, emptyList()))

        val localInspectorProfile = validProfile.copy(
            ecosystem = "LOCAL_INSPECTOR",
            connectionMode = "LOCAL_INSPECTOR"
        )
        val localCfg = AeroVpnLaunchStore.buildAlwaysOnConfig(localInspectorProfile, emptyList())
        assertNotNull(localCfg)
        assertEquals("LOCAL_INSPECTOR", localCfg!!.connectionMode)
    }

    @Test
    fun granularLocks_enforceReadOnlyWhenImportedAndProtectIndividualFields() {
        val granularOnly = AeroProfile(
            serverIndex = 0,
            tunnelMethod = "SSH",
            ecosystem = "SSH",
            payload = "CONNECT [host_port] HTTP/1.1[crlf][crlf]",
            isLocked = false,
            lockPayload = true,
            lockServer = true,
            lockProxy = false,
            lockSni = true
        )

        // El autor todavía puede editar sus candados antes de exportar, pero un perfil importado queda solo lectura
        assertFalse(AeroMainViewModel.isProfileLockReadOnly(granularOnly, isImportedLocked = false))
        assertTrue(AeroMainViewModel.isProfileLockReadOnly(granularOnly, isImportedLocked = true))

        // Candados individuales se aplican siempre para impedir sobrescritura desde Herramientas o diálogos
        assertFalse(AeroMainViewModel.canModifyPayload(granularOnly))
        assertFalse(AeroMainViewModel.canModifyServer(granularOnly))
        assertTrue(AeroMainViewModel.canModifyProxy(granularOnly))
        assertFalse(AeroMainViewModel.canModifySni(granularOnly))

        val masterLocked = granularOnly.copy(
            isLocked = true,
            lockPayload = false,
            lockServer = false,
            lockProxy = false,
            lockSni = false
        )
        assertFalse(AeroMainViewModel.isProfileLockReadOnly(masterLocked, isImportedLocked = false))
        assertTrue(AeroMainViewModel.isProfileLockReadOnly(masterLocked, isImportedLocked = true))
        assertFalse(AeroMainViewModel.canModifyPayload(masterLocked))
        assertFalse(AeroMainViewModel.canModifyServer(masterLocked))
        assertFalse(AeroMainViewModel.canModifyProxy(masterLocked))
        assertFalse(AeroMainViewModel.canModifySni(masterLocked))
    }
}
