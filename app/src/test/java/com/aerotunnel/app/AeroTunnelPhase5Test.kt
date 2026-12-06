package com.aerotunnel.app

import com.aerotunnel.app.data.AeroServer
import com.aerotunnel.app.data.AeroServerParser
import com.aerotunnel.app.data.FirewallRule
import com.aerotunnel.app.data.FirewallRuleType
import com.aerotunnel.app.data.ProtocolConfig
import com.aerotunnel.app.data.PureJsonParser
import com.aerotunnel.app.data.toAeroServer
import com.aerotunnel.app.data.toTypedServer
import com.aerotunnel.app.inspector.AeroFirewallEngine
import com.aerotunnel.app.inspector.AeroHarWriter
import com.aerotunnel.app.inspector.AeroPacketParser
import com.aerotunnel.app.inspector.AeroPacketTapBridge
import com.aerotunnel.app.inspector.AeroPcapWriter
import com.aerotunnel.app.inspector.AeroTrafficRepository
import com.aerotunnel.app.inspector.FirewallDecision
import com.aerotunnel.app.inspector.HttpParsedInfo
import com.aerotunnel.app.inspector.ParsedIpPacket
import com.aerotunnel.app.network.AeroRelayPool
import com.aerotunnel.app.vpn.SshTunnelManager
import com.aerotunnel.app.vpn.XrayConfigBuilder
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.File
import java.nio.charset.StandardCharsets
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Semaphore
import java.util.concurrent.TimeUnit

class AeroTunnelPhase5Test {

    @Test
    fun relayPool_tryLaunchWithSemaphore_rejectsWhenSaturatedAndReleasesOnCompletion() = runBlocking {
        val scope = CoroutineScope(SupervisorJob())
        val permits = Semaphore(2)
        val started = CountDownLatch(2)
        val releaseWork = CountDownLatch(1)
        try {
            val j1 = AeroRelayPool.tryLaunchWithSemaphore(scope, permits) {
                started.countDown()
                releaseWork.await(3, TimeUnit.SECONDS)
            }
            val j2 = AeroRelayPool.tryLaunchWithSemaphore(scope, permits) {
                started.countDown()
                releaseWork.await(3, TimeUnit.SECONDS)
            }
            assertNotNull(j1)
            assertNotNull(j2)
            assertTrue("Both workers should start", started.await(3, TimeUnit.SECONDS))
            assertEquals(0, permits.availablePermits())

            // Saturated: must synchronously reject with null without throwing
            val rejected = AeroRelayPool.tryLaunchWithSemaphore(scope, permits) {
                // should never run
            }
            assertNull(rejected)

            releaseWork.countDown()
            j1!!.join()
            j2!!.join()

            // Permits must be released back with zero leaks
            assertEquals(2, permits.availablePermits())
        } finally {
            releaseWork.countDown()
            scope.cancel()
        }
    }

    @Test
    fun sshSocks5Auth_enforcesRfc1929UsernamePasswordAndRejectsInvalid() {
        // 1. Client only offers NO_AUTH (0x00) while server requires credentials -> reject with 0x05 0xFF
        run {
            val req = byteArrayOf(0x05, 0x01, 0x00)
            val out = ByteArrayOutputStream()
            val ok = SshTunnelManager.authenticateSocks5Client(
                input = DataInputStream(ByteArrayInputStream(req)),
                output = out,
                expectedUser = "aero",
                expectedPass = "secret123"
            )
            assertFalse(ok)
            assertArrayEquals(byteArrayOf(0x05, 0xFF.toByte()), out.toByteArray())
        }

        // 2. Client offers USER/PASS (0x02) with wrong password -> select 0x02 then fail 0x01 0x01
        run {
            val user = "aero".toByteArray(StandardCharsets.UTF_8)
            val badPass = "wrong".toByteArray(StandardCharsets.UTF_8)
            val payload = ByteArrayOutputStream().apply {
                write(byteArrayOf(0x05, 0x02, 0x00, 0x02))
                write(0x01)
                write(user.size)
                write(user)
                write(badPass.size)
                write(badPass)
            }.toByteArray()
            val out = ByteArrayOutputStream()
            val ok = SshTunnelManager.authenticateSocks5Client(
                input = DataInputStream(ByteArrayInputStream(payload)),
                output = out,
                expectedUser = "aero",
                expectedPass = "secret123"
            )
            assertFalse(ok)
            assertArrayEquals(byteArrayOf(0x05, 0x02, 0x01, 0x01), out.toByteArray())
        }

        // 3. Client offers USER/PASS (0x02) with valid credentials -> select 0x02 then accept 0x01 0x00
        run {
            val user = "aero".toByteArray(StandardCharsets.UTF_8)
            val goodPass = "secret123".toByteArray(StandardCharsets.UTF_8)
            val payload = ByteArrayOutputStream().apply {
                write(byteArrayOf(0x05, 0x01, 0x02))
                write(0x01)
                write(user.size)
                write(user)
                write(goodPass.size)
                write(goodPass)
            }.toByteArray()
            val out = ByteArrayOutputStream()
            val ok = SshTunnelManager.authenticateSocks5Client(
                input = DataInputStream(ByteArrayInputStream(payload)),
                output = out,
                expectedUser = "aero",
                expectedPass = "secret123"
            )
            assertTrue(ok)
            assertArrayEquals(byteArrayOf(0x05, 0x02, 0x01, 0x00), out.toByteArray())
        }
    }

    @Suppress("UNCHECKED_CAST")
    @Test
    fun xrayConfigBuilder_emitsLoopbackAuthHysteria2QuicParamsAndWireGuardReserved() {
        // 1. Hysteria2 with brutal bandwidth, port hopping, salamander obfs, and loopback inbound auth
        val hy2 = AeroServer(
            id = "hy2_full",
            name = "HY2 Full",
            host = "hy2.example.com",
            port = 443,
            protocol = "HYSTERIA2",
            password = "hy2pass",
            sni = "hy2.example.com",
            obfsType = "salamander",
            obfsPassword = "sal-password",
            portHopping = "20000-25000",
            upMbps = 80,
            downMbps = 250,
            alpn = "h3",
            network = "udp"
        )
        val hy2Json = XrayConfigBuilder.buildXrayConfigJson(
            server = hy2,
            enableTunInbound = true,
            localInboundAuthUser = "aero",
            localInboundAuthPass = "tok-xyz"
        )
        val hy2Root = PureJsonParser(hy2Json).parseRootObject()!!
        val inbounds = hy2Root["inbounds"] as List<Map<String, Any?>>
        val socksIn = inbounds.first { it["tag"] == "socks-in" }
        val socksSettings = socksIn["settings"] as Map<String, Any?>
        assertEquals("password", socksSettings["auth"])
        val socksAccounts = socksSettings["accounts"] as List<Map<String, Any?>>
        assertEquals("aero", socksAccounts.first()["user"])
        assertEquals("tok-xyz", socksAccounts.first()["pass"])

        val httpIn = inbounds.first { it["tag"] == "http-in" }
        val httpSettings = httpIn["settings"] as Map<String, Any?>
        val httpAccounts = httpSettings["accounts"] as List<Map<String, Any?>>
        assertEquals("aero", httpAccounts.first()["user"])
        assertEquals("tok-xyz", httpAccounts.first()["pass"])

        val hy2Out = (hy2Root["outbounds"] as List<Map<String, Any?>>).first { it["tag"] == "proxy" }
        val stream = hy2Out["streamSettings"] as Map<String, Any?>
        val finalmask = stream["finalmask"] as Map<String, Any?>
        val quicParams = finalmask["quicParams"] as Map<String, Any?>
        assertEquals("brutal", quicParams["congestion"])
        assertEquals("80 mbps", quicParams["brutalUp"])
        assertEquals("250 mbps", quicParams["brutalDown"])
        val udpHop = quicParams["udpHop"] as Map<String, Any?>
        assertEquals("20000-25000", udpHop["ports"])
        val udpMasks = finalmask["udp"] as List<Map<String, Any?>>
        assertEquals("salamander", udpMasks.first()["type"])

        // 2. WireGuard with noKernelTun and reserved bytes
        val wg = AeroServer(
            id = "wg_res",
            name = "WG Reserved",
            host = "wg.example.com",
            port = 51820,
            protocol = "WIREGUARD",
            wgPrivateKey = "PRIV+KEY/123=",
            wgPublicKey = "PUB+KEY/456=",
            wgAddress = "10.66.66.2/32",
            flow = "1,2,3",
            tls = false,
            network = "udp"
        )
        val wgJson = XrayConfigBuilder.buildXrayConfigJson(server = wg, enableTunInbound = true)
        val wgRoot = PureJsonParser(wgJson).parseRootObject()!!
        val wgOut = (wgRoot["outbounds"] as List<Map<String, Any?>>).first { it["tag"] == "proxy" }
        val wgSettings = wgOut["settings"] as Map<String, Any?>
        assertEquals("PRIV+KEY/123=", wgSettings["secretKey"])
        assertEquals(true, wgSettings["noKernelTun"])
        assertEquals(listOf(1, 2, 3), (wgSettings["reserved"] as List<Number>).map { it.toInt() })

        // 3. Upstream SOCKS5 credentials passed through to outbound "proxy"
        val sshBridgeJson = XrayConfigBuilder.buildXrayConfigJson(
            server = hy2,
            localUpstreamSocksPort = 18080,
            localUpstreamSocksUser = "aero",
            localUpstreamSocksPass = "ssh-tok"
        )
        val sshBridgeRoot = PureJsonParser(sshBridgeJson).parseRootObject()!!
        val socksOut = (sshBridgeRoot["outbounds"] as List<Map<String, Any?>>).first { it["tag"] == "proxy" }
        val servers = (socksOut["settings"] as Map<String, Any?>)["servers"] as List<Map<String, Any?>>
        val users = servers.first()["users"] as List<Map<String, Any?>>
        assertEquals("aero", users.first()["user"])
        assertEquals("ssh-tok", users.first()["pass"])
    }

    @Test
    fun protocolConfig_preservesVmessFingerprintWireGuardTlsAndHysteria2Udp() {
        val vmessJson = """{"v":"2","ps":"VMess FP","add":"vm.example.com","port":"443","id":"11111111-2222-3333-4444-555555555555","aid":"0","net":"ws","path":"/ws","tls":"tls","sni":"vm.example.com","fp":"firefox"}"""
        val vmessUri = "vmess://" + Base64.getEncoder().encodeToString(vmessJson.toByteArray(StandardCharsets.UTF_8))
        val parsedVmess = AeroServerParser.parseFromTextOrUri(vmessUri)!!
        val typedVmess = parsedVmess.toTypedServer()
        assertTrue(typedVmess.config is ProtocolConfig.VmessConfig)
        assertEquals("firefox", (typedVmess.config as ProtocolConfig.VmessConfig).transport.fingerprint)
        assertEquals(parsedVmess, typedVmess.toAeroServer())

        val parsedWg = AeroServerParser.parseFromTextOrUri(
            "wg://PRIV+KEY/123=@wg.example.com:51820?publickey=PUB+KEY/456=&address=10.0.0.2/32&reserved=4,5,6#WG%20Node"
        )!!
        assertFalse(parsedWg.tls)
        assertEquals("udp", parsedWg.network)
        val roundWg = parsedWg.toTypedServer().toAeroServer()
        assertEquals(parsedWg, roundWg)

        val parsedHy2 = AeroServerParser.parseFromTextOrUri(
            "hy2://secret@hy2.example.com:443?sni=hy2.example.com&mport=30000-31000&upmbps=50&downmbps=150#HY2%20Node"
        )!!
        assertEquals("udp", parsedHy2.network)
        val roundHy2 = parsedHy2.toTypedServer().toAeroServer()
        assertEquals(parsedHy2, roundHy2)
    }

    @Test
    fun serverParser_handlesWireGuardBase64PlusSlashShadowsocksAtAndUnencodedUris() {
        // 1. WireGuard URI with unencoded '+' and '/' inside Base64 private & public keys
        val wg = AeroServerParser.parseFromTextOrUri(
            "wireguard://AB+CD/EF1234==@198.51.100.10:51820?publickey=XY+ZW/9876==&address=10.66.66.2/32&reserved=10,20,30#My+WG%20Node"
        )
        assertNotNull(wg)
        assertEquals("WIREGUARD", wg!!.protocol)
        assertEquals("AB+CD/EF1234==", wg.wgPrivateKey)
        assertEquals("XY+ZW/9876==", wg.wgPublicKey)
        assertEquals("198.51.100.10", wg.host)
        assertEquals(51820, wg.port)
        assertEquals("10,20,30", wg.flow)
        assertEquals("My+WG Node", wg.name)

        // 2. Shadowsocks URI with '@' inside the password
        val ss = AeroServerParser.parseFromTextOrUri(
            "ss://aes-256-gcm:p@ss@word@ss.example.com:8388#SS%20Test"
        )
        assertNotNull(ss)
        assertEquals("SHADOWSOCKS", ss!!.protocol)
        assertEquals("aes-256-gcm", ss.security)
        assertEquals("p@ss@word", ss.password)
        assertEquals("ss.example.com", ss.host)
        assertEquals(8388, ss.port)

        // 3. VLESS URI with unencoded '|' in fragment and '+' in Reality public key
        val vless = AeroServerParser.parseFromTextOrUri(
            "vless://11111111-2222-3333-4444-555555555555@edge.example.com:443?security=reality&pbk=Ab+CdEf123456&sid=abcd&type=tcp#US|Fast Node"
        )
        assertNotNull(vless)
        assertEquals("VLESS", vless!!.protocol)
        assertEquals("Ab+CdEf123456", vless.realityPublicKey)
        assertEquals("US|Fast Node", vless.name)

        // 4. SSH URI with '@' inside password and unencoded '|' in fragment
        val ssh = AeroServerParser.parseFromTextOrUri(
            "ssh://alice:p@ss123@ssh.example.com:2222#Lab|SSH"
        )
        assertNotNull(ssh)
        assertEquals("SSH", ssh!!.protocol)
        assertEquals("alice", ssh.username)
        assertEquals("p@ss123", ssh.password)
        assertEquals("ssh.example.com", ssh.host)
        assertEquals(2222, ssh.port)
    }

    @Test
    fun firewallBulkMapping_tapBridgeRateLimit_pcapLimitFlag_trafficHttpAndHarRedaction() {
        val tempPcap = File.createTempFile("aero_phase5_", ".pcap")
        try {
            // 1. Firewall bulk UID mapping
            AeroFirewallEngine.clearPackageUidMap()
            AeroFirewallEngine.configure(
                firewallEnabled = true,
                adBlocklistEnabled = false,
                newRules = listOf(
                    FirewallRule(
                        id = "r_app",
                        type = FirewallRuleType.APP,
                        value = "com.example.blocked",
                        enabled = true
                    )
                )
            )
            AeroFirewallEngine.setPackageUidMappings(
                mapOf(
                    "com.example.allowed" to 10100,
                    "com.example.blocked" to 10101
                )
            )
            assertFalse(AeroFirewallEngine.evaluate(uid = 10101, packageName = "", dstIp = "1.1.1.1", hostName = "").allowed)
            assertTrue(AeroFirewallEngine.evaluate(uid = 10100, packageName = "", dstIp = "1.1.1.1", hostName = "").allowed)

            // 2. TapBridge block log rate limiting
            val lastSeen = ConcurrentHashMap<String, Long>()
            assertTrue(AeroPacketTapBridge.shouldEmitBlockLog(lastSeen, "10101|ads.test", 10_000L))
            assertFalse(AeroPacketTapBridge.shouldEmitBlockLog(lastSeen, "10101|ads.test", 11_000L))
            assertTrue(AeroPacketTapBridge.shouldEmitBlockLog(lastSeen, "10101|ads.test", 13_500L))

            // 3. PCAP writer sets limitReached and stops accepting further packets once cap is hit
            assertTrue(AeroPcapWriter.start(tempPcap, maxBytes = 64L * 1024L))
            val pkt = ByteArray(1024) { 0x45 }
            repeat(80) { idx ->
                AeroPcapWriter.writePacket(pkt, pkt.size, 1_700_000_000_000L + idx)
            }
            val deadline = System.currentTimeMillis() + 2_000L
            while (!AeroPcapWriter.limitReached && System.currentTimeMillis() < deadline) {
                Thread.sleep(20L)
            }
            assertTrue("PCAP writer should mark limitReached once maxBytes is exceeded", AeroPcapWriter.limitReached)
            val writtenAtCap = AeroPcapWriter.packetsWritten.get()
            AeroPcapWriter.writePacket(pkt, pkt.size, 1_700_000_009_999L)
            Thread.sleep(50L)
            assertEquals(writtenAtCap, AeroPcapWriter.packetsWritten.get())
            AeroPcapWriter.stop()

            // 4. TrafficRepository O(1) HTTP response correlation + snapshotDirty
            AeroTrafficRepository.clearAll()
            val outPkt = ParsedIpPacket(
                ipVersion = 4,
                protocol = AeroPacketParser.PROTO_TCP,
                srcIp = "10.0.0.2",
                dstIp = "93.184.216.34",
                srcPort = 54321,
                dstPort = 80,
                tcpFlags = 0x18,
                payloadOffset = 40,
                payloadLength = 60,
                totalLength = 100
            )
            AeroTrafficRepository.recordOutboundPacket(
                parsed = outPkt,
                uid = 10100,
                appName = "Demo",
                packageName = "com.example.allowed",
                dns = null,
                tls = null,
                http = HttpParsedInfo(
                    isRequest = true,
                    method = "GET",
                    path = "/api/v1/status",
                    host = "example.com",
                    headers = mapOf("Host" to "example.com", "Authorization" to "Bearer top-secret")
                ),
                decision = FirewallDecision(allowed = true),
                timestampMs = 1_700_000_000_000L
            )
            val inPkt = ParsedIpPacket(
                ipVersion = 4,
                protocol = AeroPacketParser.PROTO_TCP,
                srcIp = "93.184.216.34",
                dstIp = "10.0.0.2",
                srcPort = 80,
                dstPort = 54321,
                tcpFlags = 0x18,
                payloadOffset = 40,
                payloadLength = 120,
                totalLength = 160
            )
            AeroTrafficRepository.recordInboundPacket(
                parsed = inPkt,
                dns = null,
                http = HttpParsedInfo(
                    isRequest = false,
                    statusCode = 200,
                    statusReason = "OK",
                    contentType = "application/json",
                    headers = mapOf("Set-Cookie" to "sid=super-secret-cookie", "Content-Type" to "application/json")
                ),
                timestampMs = 1_700_000_000_250L
            )
            AeroTrafficRepository.refreshSnapshots()
            val entries = AeroTrafficRepository.httpEntries.value
            assertEquals(1, entries.size)
            assertEquals(200, entries.first().statusCode)
            assertEquals("OK", entries.first().statusReason)

            // 5. HAR exporter redacts sensitive headers by default and allows opt-out
            val redactedHar = AeroHarWriter.toHarJson(entries)
            assertFalse(redactedHar.contains("Bearer top-secret"))
            assertFalse(redactedHar.contains("super-secret-cookie"))
            assertTrue(redactedHar.contains("[REDACTED]"))
            assertTrue(redactedHar.contains("\"version\": \"1.0\""))

            val unredactedHar = AeroHarWriter.toHarJson(entries, redactSensitiveHeaders = false)
            assertTrue(unredactedHar.contains("Bearer top-secret"))
            assertTrue(unredactedHar.contains("super-secret-cookie"))
        } finally {
            AeroPcapWriter.stop()
            runCatching { tempPcap.delete() }
            AeroFirewallEngine.configure(false, false, emptyList())
            AeroFirewallEngine.clearPackageUidMap()
            AeroTrafficRepository.clearAll()
        }
    }
}
