package com.aerotunnel.app

import com.aerotunnel.app.data.AeroProfile
import com.aerotunnel.app.data.AeroServer
import com.aerotunnel.app.data.AeroVpnLaunchStore
import com.aerotunnel.app.data.ProtocolConfig
import com.aerotunnel.app.data.RemoteProxyConfig
import com.aerotunnel.app.data.TypedAeroServer
import com.aerotunnel.app.data.VpnLaunchConfig
import com.aerotunnel.app.data.aeroJsonFormat
import com.aerotunnel.app.data.toAeroServer
import com.aerotunnel.app.data.toTypedServer
import com.aerotunnel.app.network.AeroHttpProxyUtils
import com.aerotunnel.app.ui.AeroMainViewModel
import com.aerotunnel.app.vpn.SshTunnelManager
import com.aerotunnel.app.vpn.XrayConfigBuilder
import kotlinx.serialization.encodeToString
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.DataInputStream
import java.nio.charset.StandardCharsets

class AeroTunnelPhase3Test {

    @Test
    fun protocolConfig_serializationRoundTrip_preservesAllProtocols() {
        val samples = listOf(
            AeroServer(
                id = "vmess_1", name = "VMess", host = "vm.test.net", port = 443,
                protocol = "VMESS", uuid = "11111111-2222-3333-4444-555555555555",
                alterId = 0, security = "auto", network = "ws", path = "/vm", sni = "cdn.vm.net",
                httpHostHeader = "cdn.vm.net", muxEnabled = true, muxConcurrency = 16
            ),
            AeroServer(
                id = "vless_1", name = "VLESS Reality", host = "vl.test.net", port = 443,
                protocol = "VLESS", uuid = "22222222-3333-4444-5555-666666666666",
                network = "xhttp", path = "/edge", flow = "xtls-rprx-vision",
                realityPublicKey = "PBK_TEST", realityShortId = "abcd", realityFingerprint = "chrome",
                realitySpiderX = "/spx", sni = "www.microsoft.com"
            ),
            AeroServer(
                id = "trojan_1", name = "Trojan", host = "tr.test.net", port = 443,
                protocol = "TROJAN", password = "tr-password", network = "grpc", path = "tr-grpc",
                grpcMode = "multi", sni = "tr.test.net"
            ),
            AeroServer(
                id = "ss_1", name = "SS", host = "ss.test.net", port = 8388,
                protocol = "SHADOWSOCKS", password = "ss-pass", security = "chacha20-ietf-poly1305",
                network = "tcp", path = "/"
            ),
            AeroServer(
                id = "wg_1", name = "WG", host = "wg.test.net", port = 51820,
                protocol = "WIREGUARD", wgPrivateKey = "WG_PRIV=", wgPublicKey = "WG_PUB=",
                wgAddress = "10.66.66.2/32", flow = "1,2,3"
            ),
            AeroServer(
                id = "hy2_1", name = "HY2", host = "hy.test.net", port = 443,
                protocol = "HYSTERIA2", password = "hy-auth", sni = "www.bing.com",
                obfsType = "salamander", obfsPassword = "sala", alpn = "h3", upMbps = 50, downMbps = 200
            ),
            AeroServer(
                id = "ssh_1", name = "SSH", host = "ssh.test.net", port = 443,
                protocol = "SSH_STUNNEL", username = "user1", password = "pw1",
                sshPrivateKey = "PEM_DATA", sshCompression = true, tls = true, sni = "sni.ssh.net",
                remoteProxyHost = "10.0.0.2", remoteProxyPort = 8080, remoteProxyUser = "pu", remoteProxyPass = "pp"
            ),
            AeroServer(
                id = "xray_1", name = "Xray JSON", host = "x.test.net", port = 443,
                protocol = "XRAY_JSON", customXrayJson = """{"outbounds":[{"tag":"proxy","protocol":"freedom"}]}""",
                sni = "x.test.net"
            ),
            AeroServer(
                id = "dir_1", name = "Direct", host = "1.1.1.1", port = 443,
                protocol = "DIRECT"
            )
        )

        val expectedClasses = listOf(
            ProtocolConfig.VmessConfig::class.java,
            ProtocolConfig.VlessConfig::class.java,
            ProtocolConfig.TrojanConfig::class.java,
            ProtocolConfig.ShadowsocksConfig::class.java,
            ProtocolConfig.WireGuardConfig::class.java,
            ProtocolConfig.Hysteria2Config::class.java,
            ProtocolConfig.SshConfig::class.java,
            ProtocolConfig.XrayJsonConfig::class.java,
            ProtocolConfig.DirectConfig::class.java
        )

        samples.forEachIndexed { idx, original ->
            val typed = original.toTypedServer()
            assertEquals(expectedClasses[idx], typed.config::class.java)
            val json = aeroJsonFormat.encodeToString(typed)
            val decoded = aeroJsonFormat.decodeFromString<TypedAeroServer>(json)
            val roundTripped = decoded.toAeroServer()
            assertEquals("Mismatch for ${original.protocol}", original, roundTripped)
        }
    }

    @Test
    fun vpnLaunchStore_encodeAndDecode_preservesFullLaunchPayload() {
        val srv = AeroServer(
            id = "node_99",
            name = "VIP Node",
            host = "vip.example.net",
            port = 443,
            protocol = "VLESS",
            uuid = "11111111-2222-3333-4444-555555555555",
            network = "xhttp",
            path = "/api",
            sni = "cdn.example.net",
            tls = true
        )
        val cfg = VpnLaunchConfig(
            server = srv.toTypedServer(),
            tunnelMethod = "SSL",
            ecosystem = "V2RAY & XRAY",
            connectionMode = "V2RAY_XRAY",
            payload = "CONNECT [host_port] HTTP/1.1[crlf][crlf]",
            effectiveProxy = RemoteProxyConfig(host = "proxy.local", port = 3128, user = "u", pass = "p"),
            enableIpv6 = true,
            mtu = 1420,
            dnsMode = "DOH",
            splitTunnelMode = "BYPASS_SELECTED",
            splitTunnelPackages = listOf("com.whatsapp", "com.android.chrome"),
            enableFirewall = true,
            enableAdBlocklist = true,
            pcapOverIpEnabled = true,
            pcapOverIpPort = 2345,
            maskSensitiveLogs = true
        )

        val raw = AeroVpnLaunchStore.encode(cfg)
        val restored = AeroVpnLaunchStore.decode(raw)
        assertNotNull(restored)
        assertEquals(cfg, restored)
        assertEquals(srv, restored!!.server.toAeroServer())
    }

    @Test
    fun httpProxyUtils_parsesHeadersIpv6AuthoritiesAndTargets() {
        val raw = "POST /submit?a=1 HTTP/1.1\r\nHost: [2001:db8::1]:8443\r\nContent-Length: 4\r\n\r\nBODY"
        val header = AeroHttpProxyUtils.readHttpHeaderBytes(
            ByteArrayInputStream(raw.toByteArray(StandardCharsets.ISO_8859_1))
        )
        assertNotNull(header)
        assertEquals(
            "BODY",
            String(header!!.bytes, header.bodyStartOffset, header.bytes.size - header.bodyStartOffset, StandardCharsets.ISO_8859_1)
        )

        assertEquals("example.org" to 8443, AeroHttpProxyUtils.parseHostPort("example.org:8443", 443))
        assertEquals("2001:db8::1" to 8443, AeroHttpProxyUtils.parseHostPort("[2001:db8::1]:8443", 443))
        assertEquals(
            Triple("api.example.com", 8443, "/v1/items?limit=10"),
            AeroHttpProxyUtils.parseHttpTarget("https://api.example.com:8443/v1/items?limit=10", null)
        )
        assertEquals(
            Triple("2001:db8::1", 8080, "/ping"),
            AeroHttpProxyUtils.parseHttpTarget("/ping", "[2001:db8::1]:8080")
        )
    }

    @Test
    fun sshTunnelManager_socks5RequestParser_handlesIpv4DomainIpv6AndErrors() {
        // IPv4 93.184.216.34:443
        val v4Req = byteArrayOf(0x05, 0x01, 0x00, 0x01, 93, 184.toByte(), 216.toByte(), 34, 0x01, 0xBB.toByte())
        val parsedV4 = SshTunnelManager.readSocks5ConnectRequest(DataInputStream(ByteArrayInputStream(v4Req)))
        assertNotNull(parsedV4)
        assertEquals(0, parsedV4!!.errorCode)
        assertEquals("93.184.216.34", parsedV4.targetHost)
        assertEquals(443, parsedV4.targetPort)

        // Domain example.com:80
        val dom = "example.com".toByteArray(StandardCharsets.UTF_8)
        val domReq = byteArrayOf(0x05, 0x01, 0x00, 0x03, dom.size.toByte()) + dom + byteArrayOf(0x00, 80)
        val parsedDom = SshTunnelManager.readSocks5ConnectRequest(DataInputStream(ByteArrayInputStream(domReq)))
        assertNotNull(parsedDom)
        assertEquals(0, parsedDom!!.errorCode)
        assertEquals("example.com", parsedDom.targetHost)
        assertEquals(80, parsedDom.targetPort)

        // IPv6 2001:db8::1:8443
        val v6Addr = byteArrayOf(0x20, 0x01, 0x0D, 0xB8.toByte(), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1)
        val v6Req = byteArrayOf(0x05, 0x01, 0x00, 0x04) + v6Addr + byteArrayOf(0x20, 0xFB.toByte())
        val parsedV6 = SshTunnelManager.readSocks5ConnectRequest(DataInputStream(ByteArrayInputStream(v6Req)))
        assertNotNull(parsedV6)
        assertEquals(0, parsedV6!!.errorCode)
        assertEquals(8443, parsedV6.targetPort)
        assertTrue(parsedV6.targetHost.startsWith("2001:db8:"))

        // Unsupported CMD (BIND = 0x02) -> errorCode 0x07
        val badCmd = byteArrayOf(0x05, 0x02, 0x00, 0x01)
        val parsedBadCmd = SshTunnelManager.readSocks5ConnectRequest(DataInputStream(ByteArrayInputStream(badCmd)))
        assertNotNull(parsedBadCmd)
        assertEquals(0x07, parsedBadCmd!!.errorCode)

        // Wrong version (SOCKS4 = 0x04) -> null
        val badVer = byteArrayOf(0x04, 0x01, 0x00, 0x01)
        assertNull(SshTunnelManager.readSocks5ConnectRequest(DataInputStream(ByteArrayInputStream(badVer))))
    }

    @Test
    fun xrayConfigBuilder_typedServerOverload_generatesValidHardenedConfig() {
        val typed = AeroServer(
            id = "typed_vless",
            name = "Typed VLESS",
            host = "edge.typed.net",
            port = 443,
            protocol = "VLESS",
            uuid = "11111111-2222-3333-4444-555555555555",
            network = "ws\",\"hack\":true,\"a\":\"",
            path = "/ws",
            tls = true,
            sni = "edge.typed.net"
        ).toTypedServer()

        val json = XrayConfigBuilder.buildXrayConfigJson(server = typed, enableTunInbound = true, bypassLan = true)
        assertTrue(json.contains("\"protocol\": \"vless\""))
        assertTrue(json.contains("\"network\": \"tcp\""))
        assertFalse(json.contains("\"hack\":true"))
        assertTrue(json.contains("127.0.0.0/8"))
        assertTrue(json.contains("\"outboundTag\": \"blackhole\""))
    }

    @Test
    fun mainViewModelHelpers_boundLogsAndSyncEcosystemAccurately() {
        val initial = (1..500).map { "line_$it" }
        val bounded = AeroMainViewModel.appendLogBounded(initial, "line_501", maxSize = 500)
        assertEquals(500, bounded.size)
        assertEquals("line_2", bounded.first())
        assertEquals("line_501", bounded.last())

        val baseProfile = AeroProfile(
            serverIndex = 0,
            tunnelMethod = "SSH",
            ecosystem = "SSH",
            payload = "CONNECT [host_port] HTTP/1.1[crlf]"
        )

        val hySynced = AeroMainViewModel.syncEcosystemAndModeForServer(
            baseProfile,
            AeroServer(id = "1", name = "H", host = "h", port = 443, protocol = "HYSTERIA2")
        )
        assertEquals("UDP Y HYSTERIA", hySynced.ecosystem)
        assertEquals("HYSTERIA2", hySynced.connectionMode)
        assertEquals("SSL", hySynced.tunnelMethod)

        val vlessSynced = AeroMainViewModel.syncEcosystemAndModeForServer(
            baseProfile,
            AeroServer(id = "2", name = "V", host = "v", port = 443, protocol = "VLESS", tls = true)
        )
        assertEquals("V2RAY & XRAY", vlessSynced.ecosystem)
        assertEquals("V2RAY_XRAY", vlessSynced.connectionMode)
        assertEquals("SSL", vlessSynced.tunnelMethod)

        val sshProxySynced = AeroMainViewModel.syncEcosystemAndModeForServer(
            baseProfile,
            AeroServer(
                id = "3", name = "S", host = "s", port = 443, protocol = "SSH",
                tls = true, remoteProxyHost = "10.0.0.1", recommendedMethod = "SSL"
            )
        )
        assertEquals("SSH", sshProxySynced.ecosystem)
        assertEquals("SSH_SSL_PAYLOAD", sshProxySynced.connectionMode)
    }
}
