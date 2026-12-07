package com.aerotunnel.app

import com.aerotunnel.app.data.AeroProfile
import com.aerotunnel.app.data.AeroServerParser
import com.aerotunnel.app.network.NetworkTools
import com.aerotunnel.app.vpn.AeroVpnService
import com.aerotunnel.app.vpn.XrayConfigBuilder
import java.util.Base64
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetSocketAddress
import java.net.Socket

class ExampleUnitTest {

    @Test
    fun profileSerialization_roundTripPreservesAllFields() {
        val original = AeroProfile(
            serverIndex = 2,
            tunnelMethod = "SSL",
            ecosystem = "V2RAY & XRAY",
            payload = "GET /ws HTTP/1.1[crlf]\nHost: edge.aerotunnel.net[crlf][crlf]",
            autoReconnect = false,
            customDns = true,
            udpForwarding = false,
            wakeLock = true,
            dnsPrimary = "9.9.9.9",
            dnsSecondary = "149.112.112.112",
            sniHost = "edge.aerotunnel.net",
            proxyPort = 8888
        )

        val json = original.toArgJson()
        val parsed = AeroProfile.fromArgJson(json)

        assertNotNull(parsed)
        assertEquals(original, parsed)
    }

    @Test
    fun expandPayload_replacesAllTagsAndSplitsCorrectly() {
        val raw = "GET / HTTP/1.1[crlf]Host: [sni][crlf][split]CONNECT [host_port] HTTP/1.1[crlf]Host: [host]:[port][crlf]User-Agent: [ua][crlf][crlf]"

        val chunks = NetworkTools.expandPayload(
            rawPayload = raw,
            serverHost = "104.18.32.149",
            serverPort = 443,
            sniHost = "cdn.ejemplo.com"
        )

        assertEquals(2, chunks.size)
        assertEquals("GET / HTTP/1.1\r\nHost: cdn.ejemplo.com\r\n", chunks[0])
        assertTrue(chunks[1].startsWith("CONNECT 104.18.32.149:443 HTTP/1.1\r\n"))
        assertTrue(chunks[1].contains("Host: 104.18.32.149:443\r\n"))
        assertTrue(chunks[1].contains("User-Agent: Mozilla/5.0"))
        assertTrue(chunks[1].endsWith("\r\n\r\n"))
    }

    @Test
    fun wifiProxyServer_startsAndStopsOnEphemeralPort() {
        try {
            val startResult = NetworkTools.AeroWifiProxyServer.start(port = 0)
            assertTrue(startResult.success)
            assertTrue(NetworkTools.AeroWifiProxyServer.isRunning.value)

            val boundPort = NetworkTools.AeroWifiProxyServer.activePort.value
            assertTrue(boundPort > 0)

            Socket().use { client ->
                client.connect(InetSocketAddress("127.0.0.1", boundPort), 2000)
                assertTrue(client.isConnected)
            }

            val stopResult = NetworkTools.AeroWifiProxyServer.stop()
            assertTrue(stopResult.success)
            assertFalse(NetworkTools.AeroWifiProxyServer.isRunning.value)
        } finally {
            NetworkTools.AeroWifiProxyServer.stop()
        }
    }

    @Test
    fun ipv4UdpDnsReplyBuilder_generatesValidPacketAndChecksum() {
        val resolverIp = byteArrayOf(10, 8, 0, 1)
        val clientIp = byteArrayOf(10, 8, 0, 2)
        val dnsPayload = byteArrayOf(0x12, 0x34, 0x81.toByte(), 0x80.toByte(), 0x00, 0x01, 0x00, 0x01)

        val packet = AeroVpnService.buildUdpIpv4ReplyPacket(
            srcIp = resolverIp,
            dstIp = clientIp,
            srcPort = 53,
            dstPort = 54321,
            payload = dnsPayload
        )

        assertEquals(20 + 8 + dnsPayload.size, packet.size)
        assertEquals(4, (packet[0].toInt() ushr 4) and 0x0F)
        assertEquals(17, packet[9].toInt() and 0xFF)
        assertArrayEquals(resolverIp, packet.copyOfRange(12, 16))
        assertArrayEquals(clientIp, packet.copyOfRange(16, 20))

        val outSrcPort = ((packet[20].toInt() and 0xFF) shl 8) or (packet[21].toInt() and 0xFF)
        val outDstPort = ((packet[22].toInt() and 0xFF) shl 8) or (packet[23].toInt() and 0xFF)
        assertEquals(53, outSrcPort)
        assertEquals(54321, outDstPort)
        assertArrayEquals(dnsPayload, packet.copyOfRange(28, packet.size))
        assertEquals(0, AeroVpnService.computeIpv4Checksum(packet, 0, 20))
    }

    @Test
    fun sshOceanVmessTextBlock_parsesExactScreenshotFields() {
        val rawText = """
            Hostname: fr1.v2mess.online
            id (string):
            - I_Love_ssh0cean_5b8f
            id (UUID):
            - 4f093ff9-40fa-5e1a-a688-e9b2ebeebe23
            AlterId: 0
            network: ws/httpupgrade/gRPC
            ws path: /vmess
            httpupgrade path: /vmess-httpupgrade
            grpc mode: gun
            grpc serviceName: vmess-grpc
            Port:
            - 80, 8080, 8880, 2052, 2082, 2086, 2095
            Port TLS: Upgrade Network
            - 443, 2053, 2083, 2087, 2096, 8443
        """.trimIndent()

        val parsed = AeroServerParser.parseFromTextOrUri(rawText)
        assertNotNull(parsed)
        assertEquals("VMESS", parsed!!.protocol)
        assertEquals("fr1.v2mess.online", parsed.host)
        assertEquals(443, parsed.port)
        assertEquals("4f093ff9-40fa-5e1a-a688-e9b2ebeebe23", parsed.uuid)
        assertEquals(0, parsed.alterId)
        assertEquals("ws", parsed.network)
        assertEquals("/vmess", parsed.path)
        assertTrue(parsed.tls)

        val xrayJson = XrayConfigBuilder.buildXrayConfigJson(parsed)
        assertTrue(xrayJson.contains("\"protocol\": \"vmess\""))
        assertTrue(xrayJson.contains("\"address\": \"fr1.v2mess.online\""))
        assertTrue(xrayJson.contains("\"id\": \"4f093ff9-40fa-5e1a-a688-e9b2ebeebe23\""))
        assertTrue(xrayJson.contains("\"path\": \"/vmess\""))
        assertTrue(xrayJson.contains("\"serverName\": \"fr1.v2mess.online\""))
    }

    @Test
    fun vmessVlessTrojanSshUris_parseCorrectly() {
        val vmessRawJson = """{"v":"2","ps":"FR1-WS","add":"fr1.v2mess.online","port":"443","id":"4f093ff9-40fa-5e1a-a688-e9b2ebeebe23","aid":"0","net":"ws","path":"/vmess","tls":"tls","sni":"fr1.v2mess.online"}"""
        val vmessUri = "vmess://" + Base64.getEncoder().encodeToString(vmessRawJson.toByteArray(Charsets.UTF_8))
        val vmess = AeroServerParser.parseFromTextOrUri(vmessUri)
        assertNotNull(vmess)
        assertEquals("VMESS", vmess!!.protocol)
        assertEquals("FR1-WS", vmess.name)
        assertEquals(443, vmess.port)

        val vless = AeroServerParser.parseFromTextOrUri("vless://11111111-2222-3333-4444-555555555555@de1.ocean.net:443?type=grpc&security=tls&sni=cdn.net&serviceName=vless-grpc#DE1-gRPC")
        assertNotNull(vless)
        assertEquals("VLESS", vless!!.protocol)
        assertEquals("grpc", vless.network)
        assertEquals("vless-grpc", vless.path)

        val ssh = AeroServerParser.parseFromTextOrUri("ssh://oceanuser:secret123@sg1.ssh.net:443#SG1-SSL")
        assertNotNull(ssh)
        assertEquals("SSH", ssh!!.protocol)
        assertEquals("oceanuser", ssh.username)
        assertEquals("secret123", ssh.password)
        assertEquals(443, ssh.port)
    }

    @Test
    fun shadowsocksWireGuardAndSlowDns_parseAndBuildXrayConfigs() {
        val ssCreds = Base64.getEncoder().encodeToString("aes-256-gcm:myPass123".toByteArray())
        val ss = AeroServerParser.parseFromTextOrUri("ss://$ssCreds@us1.ss.net:8388#US1-SS")
        assertNotNull(ss)
        assertEquals("SHADOWSOCKS", ss!!.protocol)
        assertEquals("aes-256-gcm", ss.security)
        assertEquals("myPass123", ss.password)
        val ssJson = XrayConfigBuilder.buildXrayConfigJson(ss)
        assertTrue(ssJson.contains("\"protocol\": \"shadowsocks\""))

        val wgIni = """
            [Interface]
            PrivateKey = PRIVKEY12345=
            Address = 10.66.66.2/32
            [Peer]
            PublicKey = PUBKEY67890=
            Endpoint = fr1.wg.net:51820
        """.trimIndent()
        val wg = AeroServerParser.parseFromTextOrUri(wgIni)
        assertNotNull(wg)
        assertEquals("WIREGUARD", wg!!.protocol)
        assertEquals("fr1.wg.net", wg.host)
        assertEquals(51820, wg.port)
        val wgJson = XrayConfigBuilder.buildXrayConfigJson(wg)
        assertTrue(wgJson.contains("\"protocol\": \"wireguard\""))
        assertTrue(wgJson.contains("\"secretKey\": \"PRIVKEY12345=\""))

        val slowDns = AeroServerParser.parseFromTextOrUri(
            "Hostname: id1.slowdns.net\nNameserver: ns1.id1.slowdns.net\nPublic Key: abcd1234\nUsername: user1\nPassword: pass1"
        )
        assertNotNull(slowDns)
        assertEquals("SSH_SLOWDNS", slowDns!!.protocol)
        assertEquals("ns1.id1.slowdns.net", slowDns.nsDomain)
    }

    @Test
    fun evoziHysteria2AndSlowUdpAndVlessReality_parseCorrectly() {
        val hy2Uri = "hy2://myAuthPass@203.0.113.10:20000-50000/?insecure=1&sni=www.bing.com&obfs=salamander&obfs-password=obfsSecret&mport=20000-50000#HttpInjector-hysteria2"
        val hy2 = AeroServerParser.parseFromTextOrUri(hy2Uri)
        assertNotNull(hy2)
        assertEquals("HYSTERIA2", hy2!!.protocol)
        assertEquals("203.0.113.10", hy2.host)
        assertEquals(20000, hy2.port)
        assertEquals("myAuthPass", hy2.password)
        assertEquals("salamander", hy2.obfsType)
        assertEquals("obfsSecret", hy2.obfsPassword)
        assertEquals("20000-50000", hy2.portHopping)
        assertEquals("www.bing.com", hy2.sni)
        assertFalse(hy2.allowInsecure)

        val slowUdpUri = "hysteria://udp.evozi.net:443?protocol=udp&upmbps=50&downmbps=100&auth=slowAuth&obfsParam=xplusPass&peer=www.bing.com&insecure=1&alpn=h3&version=slowudp#HttpInjector-SlowUDP"
        val slowUdp = AeroServerParser.parseFromTextOrUri(slowUdpUri)
        assertNotNull(slowUdp)
        assertEquals("SLOWUDP", slowUdp!!.protocol)
        assertFalse(slowUdp.allowInsecure)
        assertEquals("slowAuth", slowUdp.password)
        assertEquals("xplusPass", slowUdp.obfsPassword)
        assertEquals(50, slowUdp.upMbps)
        assertEquals(100, slowUdp.downMbps)

        val realityUri = "vless://11111111-2222-3333-4444-555555555555@reality.evozi.net:443?type=tcp&security=reality&pbk=REALITY_PUB_KEY_123&sid=a1b2c3d4&fp=chrome&flow=xtls-rprx-vision&sni=www.microsoft.com#VLESS-REALITY"
        val reality = AeroServerParser.parseFromTextOrUri(realityUri)
        assertNotNull(reality)
        assertEquals("VLESS", reality!!.protocol)
        assertEquals("REALITY_PUB_KEY_123", reality.realityPublicKey)
        assertEquals("a1b2c3d4", reality.realityShortId)
        assertEquals("xtls-rprx-vision", reality.flow)

        val xrayJson = XrayConfigBuilder.buildXrayConfigJson(reality)
        assertTrue(xrayJson.contains("\"security\": \"reality\""))
        assertTrue(xrayJson.contains("\"publicKey\": \"REALITY_PUB_KEY_123\""))
        assertTrue(xrayJson.contains("\"shortId\": \"a1b2c3d4\""))
        assertTrue(xrayJson.contains("\"flow\": \"xtls-rprx-vision\""))
    }

    @Test
    fun evoziPayloadMacros_rotateAndNetDataAndDelaySplitWork() {
        val raw = "GET / HTTP/1.1[crlf]Host: [rotate=cdn1.net;cdn2.net][crlf][delay_split][netData][crlf]Host: [sni][crlf][crlf]"
        assertTrue(NetworkTools.hasDelaySplit(raw))

        val first = NetworkTools.expandPayload(raw, "104.18.32.149", 443, "sni.aero.net")
        val second = NetworkTools.expandPayload(raw, "104.18.32.149", 443, "sni.aero.net")

        assertEquals(2, first.size)
        assertEquals(2, second.size)
        assertTrue(first[1].startsWith("CONNECT 104.18.32.149:443 HTTP/1.1\r\n"))
        assertTrue(first[0].contains("Host: cdn1.net") || first[0].contains("Host: cdn2.net"))
        assertTrue(first[0] != second[0])
    }

    @Test
    fun lockedArgProfile_encryptsAndDecryptsRoundTrip() {
        val lockedProfile = AeroProfile(
            serverIndex = 1,
            tunnelMethod = "SSL",
            ecosystem = "V2RAY & XRAY",
            payload = "CONNECT [host_port] HTTP/1.1[crlf]Host: secret-bughost.net[crlf][crlf]",
            isLocked = true,
            authorNote = "Config oficial SATA v5"
        )

        val exported = lockedProfile.toArgJson(encryptIfLocked = true, exportPassword = "TestPass123!")
        assertTrue(exported.startsWith("AERO_LOCKED_V6:"))
        assertFalse(exported.contains("secret-bughost.net"))

        val decrypted = AeroProfile.fromArgJson(exported, importPassword = "TestPass123!")
        assertNotNull(decrypted)
        assertEquals(lockedProfile, decrypted)
    }

    @Test
    fun legacyV4LockedProfile_decodesCorrectly() {
        val plain = """{"app":"AERO_TUNNEL_PRO","version":4,"serverIndex":2,"tunnelMethod":"SSH","ecosystem":"SSH","payload":"CONNECT [host_port] HTTP/1.1[crlf]","isLocked":true,"authorNote":"Legacy V4"}"""
        val key = "AeroTunnelPro-Evozi-2026-Key".toByteArray(Charsets.UTF_8)
        val rawBytes = plain.toByteArray(Charsets.UTF_8)
        val xored = ByteArray(rawBytes.size) { i ->
            (rawBytes[i].toInt() xor key[i % key.size].toInt()).toByte()
        }
        val v4Text = "AERO_LOCKED_V4:" + Base64.getEncoder().encodeToString(xored)

        val decoded = AeroProfile.fromArgJson(v4Text)
        assertNotNull(decoded)
        assertEquals(2, decoded!!.serverIndex)
        assertEquals("Legacy V4", decoded.authorNote)
        assertTrue(decoded.isLocked)
    }
}
