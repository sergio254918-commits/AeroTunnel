package com.aerotunnel.app

import com.aerotunnel.app.data.AeroProfile
import com.aerotunnel.app.data.AeroServer
import com.aerotunnel.app.data.AeroServerParser
import com.aerotunnel.app.data.FirewallRule
import com.aerotunnel.app.data.FirewallRuleType
import com.aerotunnel.app.data.PureJsonParser
import com.aerotunnel.app.inspector.AeroFirewallEngine
import com.aerotunnel.app.inspector.AeroHarWriter
import com.aerotunnel.app.inspector.AeroPacketParser
import com.aerotunnel.app.inspector.AeroPcapWriter
import com.aerotunnel.app.inspector.CapturedHttpEntry
import com.aerotunnel.app.network.NetworkTools
import com.aerotunnel.app.vpn.AeroVpnService
import com.aerotunnel.app.vpn.InMemorySshHostKeyStore
import com.aerotunnel.app.vpn.TofuHostKeyRepository
import com.aerotunnel.app.vpn.XrayConfigBuilder
import com.jcraft.jsch.HostKeyRepository
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.util.Base64

class AeroTunnelProSuiteTest {

    @After
    fun cleanupFirewall() {
        AeroFirewallEngine.configure(false, false, emptyList())
        AeroFirewallEngine.clearPackageUidMap()
    }

    @Test
    fun packetParser_extractsTlsClientHelloSniAndAlpn() {
        val sniHost = "api.ejemplo.net".toByteArray(StandardCharsets.UTF_8)
        val sniExtBody = ByteArrayOutputStream().apply {
            val entryLen = 3 + sniHost.size
            write((entryLen ushr 8) and 0xFF)
            write(entryLen and 0xFF)
            write(0x00) // host_name
            write((sniHost.size ushr 8) and 0xFF)
            write(sniHost.size and 0xFF)
            write(sniHost)
        }.toByteArray()

        val alpnProto = "h2".toByteArray(StandardCharsets.US_ASCII)
        val alpnExtBody = ByteArrayOutputStream().apply {
            val listLen = 1 + alpnProto.size
            write((listLen ushr 8) and 0xFF)
            write(listLen and 0xFF)
            write(alpnProto.size)
            write(alpnProto)
        }.toByteArray()

        val extensions = ByteArrayOutputStream().apply {
            // SNI extension (0x0000)
            write(0x00); write(0x00)
            write((sniExtBody.size ushr 8) and 0xFF); write(sniExtBody.size and 0xFF)
            write(sniExtBody)
            // ALPN extension (0x0010)
            write(0x00); write(0x10)
            write((alpnExtBody.size ushr 8) and 0xFF); write(alpnExtBody.size and 0xFF)
            write(alpnExtBody)
        }.toByteArray()

        val clientHelloBody = ByteArrayOutputStream().apply {
            write(0x03); write(0x03) // TLS 1.2
            write(ByteArray(32) { 0x11 }) // Random
            write(0x00) // Session ID len
            write(0x00); write(0x02); write(0x13); write(0x01) // 1 cipher suite
            write(0x01); write(0x00) // 1 compression method
            write((extensions.size ushr 8) and 0xFF); write(extensions.size and 0xFF)
            write(extensions)
        }.toByteArray()

        val handshake = ByteArrayOutputStream().apply {
            write(0x01) // ClientHello
            write((clientHelloBody.size ushr 16) and 0xFF)
            write((clientHelloBody.size ushr 8) and 0xFF)
            write(clientHelloBody.size and 0xFF)
            write(clientHelloBody)
        }.toByteArray()

        val tlsRecord = ByteArrayOutputStream().apply {
            write(0x16); write(0x03); write(0x01)
            write((handshake.size ushr 8) and 0xFF); write(handshake.size and 0xFF)
            write(handshake)
        }.toByteArray()

        val ipPacket = wrapIpv4Tcp(
            srcIp = byteArrayOf(10, 8, 0, 2),
            dstIp = byteArrayOf(104, 16, 1, 1),
            srcPort = 45123,
            dstPort = 443,
            payload = tlsRecord
        )

        val parsed = AeroPacketParser.parseIpPacket(ipPacket, ipPacket.size)
        assertNotNull(parsed)
        assertEquals(6, parsed!!.protocol)
        assertEquals(443, parsed.dstPort)

        val tls = AeroPacketParser.parseTlsClientHello(ipPacket, parsed.payloadOffset, parsed.payloadLength)
        assertNotNull(tls)
        assertEquals("api.ejemplo.net", tls!!.sni)
        assertEquals("h2", tls.alpn)
        assertEquals("TLS", AeroPacketParser.classifyL7(parsed.protocol, parsed.dstPort, null, tls, null))
    }

    @Test
    fun packetParser_parsesDnsQueryResponseAndNxdomainReply() {
        val dnsQuery = ByteArrayOutputStream().apply {
            write(0x12); write(0x34) // ID
            write(0x01); write(0x00) // Standard query RD=1
            write(0x00); write(0x01) // QDCOUNT=1
            write(0x00); write(0x00) // ANCOUNT=0
            write(0x00); write(0x00); write(0x00); write(0x00)
            // QNAME: cdn.cloudflare.com
            for (lbl in listOf("cdn", "cloudflare", "com")) {
                write(lbl.length)
                write(lbl.toByteArray(StandardCharsets.US_ASCII))
            }
            write(0x00)
            write(0x00); write(0x01) // QTYPE A
            write(0x00); write(0x01) // QCLASS IN
        }.toByteArray()

        val ipReq = AeroVpnService.buildUdpIpv4ReplyPacket(
            srcIp = byteArrayOf(10, 8, 0, 2),
            dstIp = byteArrayOf(1, 1, 1, 1),
            srcPort = 51111,
            dstPort = 53,
            payload = dnsQuery
        )

        val parsedReq = AeroPacketParser.parseIpPacket(ipReq, ipReq.size)!!
        val qInfo = AeroPacketParser.parseDnsPacket(ipReq, parsedReq.payloadOffset, parsedReq.payloadLength)
        assertNotNull(qInfo)
        assertFalse(qInfo!!.isResponse)
        assertEquals("cdn.cloudflare.com", qInfo.queryDomain)

        val nxPacket = AeroPacketParser.buildDnsNxdomainReply(ipReq, ipReq.size)
        assertNotNull(nxPacket)
        assertEquals(0, AeroPacketParser.computeChecksum(nxPacket!!, 0, 20))
        val parsedNx = AeroPacketParser.parseIpPacket(nxPacket, nxPacket.size)!!
        assertEquals("1.1.1.1", parsedNx.srcIp)
        assertEquals("10.8.0.2", parsedNx.dstIp)
        assertEquals(53, parsedNx.srcPort)
        assertEquals(51111, parsedNx.dstPort)
        assertEquals(3, nxPacket[parsedNx.payloadOffset + 3].toInt() and 0x0F)

        // Respuesta DNS con pointer 0xC00C y IP A 104.16.132.229
        val dnsResp = ByteArrayOutputStream().apply {
            write(dnsQuery.copyOfRange(0, 2))
            write(0x81); write(0x80) // Response
            write(0x00); write(0x01) // QDCOUNT=1
            write(0x00); write(0x01) // ANCOUNT=1
            write(0x00); write(0x00); write(0x00); write(0x00)
            write(dnsQuery.copyOfRange(12, dnsQuery.size))
            write(0xC0); write(0x0C) // Pointer to offset 12
            write(0x00); write(0x01) // TYPE A
            write(0x00); write(0x01) // CLASS IN
            write(0x00); write(0x00); write(0x00); write(0x3C) // TTL
            write(0x00); write(0x04) // RDLENGTH=4
            write(104); write(16); write(132); write(229)
        }.toByteArray()

        val respParsed = AeroPacketParser.parseDnsPacket(dnsResp, 0, dnsResp.size)
        assertNotNull(respParsed)
        assertTrue(respParsed!!.isResponse)
        assertEquals("cdn.cloudflare.com", respParsed.queryDomain)
        assertEquals(listOf("104.16.132.229"), respParsed.resolvedIps)
    }

    @Test
    fun packetParser_parsesHttpRequestAndResponse() {
        val rawReq = "GET /api/v1/nodes HTTP/1.1\r\nHost: edge.aerotunnel.net\r\nUser-Agent: AeroClient/3.0\r\n\r\n"
            .toByteArray(StandardCharsets.ISO_8859_1)
        val ipReq = wrapIpv4Tcp(
            srcIp = byteArrayOf(10, 8, 0, 2),
            dstIp = byteArrayOf(1, 1, 1, 1),
            srcPort = 40000,
            dstPort = 80,
            payload = rawReq
        )
        val parsed = AeroPacketParser.parseIpPacket(ipReq, ipReq.size)!!
        val httpReq = AeroPacketParser.parseHttpPayload(ipReq, parsed.payloadOffset, parsed.payloadLength)
        assertNotNull(httpReq)
        assertTrue(httpReq!!.isRequest)
        assertEquals("GET", httpReq.method)
        assertEquals("/api/v1/nodes", httpReq.path)
        assertEquals("edge.aerotunnel.net", httpReq.host)

        val rawResp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"ok\":true}"
            .toByteArray(StandardCharsets.ISO_8859_1)
        val httpResp = AeroPacketParser.parseHttpPayload(rawResp, 0, rawResp.size)
        assertNotNull(httpResp)
        assertFalse(httpResp!!.isRequest)
        assertEquals(200, httpResp.statusCode)
        assertEquals("OK", httpResp.statusReason)
    }

    @Test
    fun firewallEngine_matchesDomainWildcardCidrAppAndAdBlock() {
        AeroFirewallEngine.setPackageUidMapping("com.blocked.app", 10123)
        AeroFirewallEngine.configure(
            firewallEnabled = true,
            adBlocklistEnabled = true,
            newRules = listOf(
                FirewallRule("1", FirewallRuleType.DOMAIN, "*.tracker.org", enabled = true),
                FirewallRule("2", FirewallRuleType.IP_CIDR, "192.168.50.0/24", enabled = true),
                FirewallRule("3", FirewallRuleType.APP, "com.blocked.app", enabled = true)
            )
        )

        assertFalse(AeroFirewallEngine.evaluate(10001, "com.ok.app", "1.1.1.1", "sub.tracker.org").allowed)
        assertFalse(AeroFirewallEngine.evaluate(10001, "com.ok.app", "1.1.1.1", "tracker.org").allowed)
        assertFalse(AeroFirewallEngine.evaluate(10001, "com.ok.app", "192.168.50.42", "").allowed)
        assertTrue(AeroFirewallEngine.evaluate(10001, "com.ok.app", "192.168.51.42", "ok.example.com").allowed)
        assertFalse(AeroFirewallEngine.evaluate(10123, "", "8.8.8.8", "google.com").allowed)
        assertFalse(AeroFirewallEngine.evaluate(10001, "com.ok.app", "142.250.1.1", "pagead2.googlesyndication.com").allowed)

        assertTrue(AeroFirewallEngine.getBlockedDomains().contains("domain:tracker.org"))
        assertTrue(AeroFirewallEngine.getBlockedIps().contains("192.168.50.0/24"))
    }

    @Test
    fun pcapWriterAndHarWriter_produceValidFormats() {
        val hdr = AeroPcapWriter.buildGlobalHeaderBytes()
        assertEquals(24, hdr.size)
        assertEquals(0xD4.toByte(), hdr[0])
        assertEquals(0xC3.toByte(), hdr[1])
        assertEquals(0xB2.toByte(), hdr[2])
        assertEquals(0xA1.toByte(), hdr[3])
        assertEquals(101.toByte(), hdr[20]) // LINKTYPE_RAW

        val tmpFile = File.createTempFile("aero_test_", ".pcap")
        try {
            assertTrue(AeroPcapWriter.start(tmpFile))
            val samplePkt = byteArrayOf(0x45, 0x00, 0x00, 0x1C, 0, 0, 0, 0, 64, 17, 0, 0, 10, 8, 0, 2, 1, 1, 1, 1)
            AeroPcapWriter.writePacket(samplePkt, samplePkt.size, 1_700_000_000_500L)
            AeroPcapWriter.stop()

            assertEquals(1L, AeroPcapWriter.packetsWritten.get())
            assertEquals(24L + 16L + samplePkt.size, tmpFile.length())
        } finally {
            tmpFile.delete()
        }

        val harJson = AeroHarWriter.toHarJson(
            listOf(
                CapturedHttpEntry(
                    id = "1",
                    timestampMs = 1_700_000_000_000L,
                    appName = "Browser",
                    packageName = "org.browser",
                    method = "GET",
                    host = "example.org",
                    path = "/api",
                    url = "https://example.org/api",
                    dstIp = "93.184.216.34",
                    dstPort = 443,
                    statusCode = 200,
                    statusReason = "OK",
                    userAgent = "AeroTest",
                    contentType = "application/json",
                    requestHeaders = mapOf("Host" to "example.org"),
                    responseHeaders = mapOf("Server" to "nginx"),
                    bytesSize = 512L
                )
            )
        )
        assertTrue(harJson.contains("\"version\": \"1.2\""))
        assertTrue(harJson.contains("https://example.org/api"))
        assertTrue(harJson.contains("\"status\": 200"))
    }

    @Test
    fun xrayConfigBuilder_supportsTunHysteriaSocksFreedomFragmentBlackholeDohAndXrayJson() {
        val hy2 = AeroServer(
            id = "hy2_1",
            name = "HY2",
            host = "hy2.example.net",
            port = 443,
            protocol = "HYSTERIA2",
            password = "hy2-secret-pass",
            sni = "www.bing.com",
            obfsType = "salamander",
            obfsPassword = "sala-pass"
        )
        val hyJson = XrayConfigBuilder.buildXrayConfigJson(
            server = hy2,
            enableTunInbound = true,
            tunMtu = 1420,
            dnsPrimary = "9.9.9.9",
            dnsMode = "DOH",
            enableTlsFragment = true,
            firewallBlockedDomains = listOf("domain:ads.doubleclick.net"),
            firewallBlockedIps = listOf("192.168.100.0/24")
        )
        assertTrue(hyJson.contains("\"protocol\": \"tun\""))
        assertTrue(hyJson.contains("\"mtu\": 1420"))
        assertTrue(hyJson.contains("\"protocol\": \"hysteria\""))
        assertTrue(hyJson.contains("\"network\": \"hysteria\""))
        assertTrue(hyJson.contains("\"finalmask\""))
        assertTrue(hyJson.contains("\"salamander\""))
        assertTrue(hyJson.contains("\"password\": \"sala-pass\""))
        assertTrue(hyJson.contains("https://dns.quad9.net/dns-query"))
        assertTrue(hyJson.contains("\"tag\": \"fragment-out\""))
        assertTrue(hyJson.contains("\"outboundTag\": \"blackhole\""))
        assertTrue(hyJson.contains("\"stats\": {}"))

        val socksBridgeJson = XrayConfigBuilder.buildXrayConfigJson(
            server = AeroServer(id = "ssh", name = "SSH", host = "1.2.3.4", port = 22, protocol = "SSH"),
            enableTunInbound = true,
            localUpstreamSocksPort = 10888
        )
        assertTrue(socksBridgeJson.contains("\"protocol\": \"socks\""))
        assertTrue(socksBridgeJson.contains("\"port\": 10888"))

        val localMonitorJson = XrayConfigBuilder.buildXrayConfigJson(
            server = hy2,
            enableTunInbound = true,
            localInspectorMode = true
        )
        assertTrue(localMonitorJson.contains("\"tag\": \"proxy\""))
        assertTrue(localMonitorJson.contains("\"protocol\": \"freedom\""))

        val rawXray = """{"remarks":"Custom","inbounds":[],"outbounds":[{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"vless.test.com","port":443,"users":[{"id":"11111111-2222-3333-4444-555555555555"}]}]}}]}"""
        val parsedRaw = AeroServerParser.parseFromTextOrUri(rawXray)
        assertNotNull(parsedRaw)
        assertEquals("XRAY_JSON", parsedRaw!!.protocol)
        val merged = XrayConfigBuilder.buildXrayConfigJson(
            server = parsedRaw,
            enableTunInbound = true,
            firewallBlockedDomains = listOf("domain:ads.test")
        )
        assertTrue(merged.contains("\"tag\":\"tun-in\""))
        assertTrue(merged.contains("\"tag\":\"blackhole\""))
        assertTrue(merged.contains("domain:ads.test"))
    }

    @Test
    fun profileV5_embeddedServerExpiryAndGranularLocksWork() {
        val srv = AeroServer(
            id = "srv_emb",
            name = "VIP SSH",
            host = "vip.ssh.net",
            port = 443,
            protocol = "SSH_STUNNEL",
            username = "sergio",
            password = "secret",
            remoteProxyHost = "proxy.vip.net",
            remoteProxyPort = 8080,
            sshCompression = true
        )
        val profile = AeroProfile(
            serverIndex = 0,
            tunnelMethod = "SSL",
            ecosystem = "SSH",
            payload = "GET / HTTP/1.1[crlf]Host: [sni][crlf][crlf]",
            connectionMode = "SSH_SSL_PAYLOAD",
            remoteProxyHost = "proxy.vip.net",
            remoteProxyPort = 8080,
            enableRemoteProxy = true,
            enableSslSni = true,
            splitTunnelMode = "BYPASS_SELECTED",
            splitTunnelPackages = listOf("com.whatsapp", "com.android.chrome"),
            lockPayload = true,
            lockServer = true,
            expiryDate = "2027-12-31",
            embeddedServer = srv
        )

        assertFalse(profile.isExpired("2026-11-23"))
        assertTrue(profile.isExpired("2028-01-01"))

        val exported = profile.toArgJson(encryptIfLocked = true, exportPassword = "TestPass123!")
        assertTrue(exported.startsWith("AERO_LOCKED_V6:"))
        assertFalse(exported.contains("vip.ssh.net"))

        val imported = AeroProfile.fromArgJson(exported, importPassword = "TestPass123!")
        assertNotNull(imported)
        assertEquals(profile, imported)
        assertEquals("vip.ssh.net", imported!!.embeddedServer?.host)
    }

    @Test
    fun serverParser_supportsSubscriptionsBatchXhttpAndSshParams() {
        val multiText = """
            vless://11111111-2222-3333-4444-555555555555@xhttp.example.com:443?type=xhttp&security=reality&pbk=PBK1&sid=01ab&spx=%2Fedge&alpn=h2&host=cdn.example.com#VLESS-XHTTP
            ssh://user1:pass1@ssh.example.com:22?proxy=10.0.0.1:8080&sni=bug.net&comp=1&udpgw=7305#SSH-PROXY
        """.trimIndent()
        val subBase64 = Base64.getEncoder().encodeToString(multiText.toByteArray(StandardCharsets.UTF_8))

        val parsed = AeroServerParser.parseMultiple(subBase64)
        assertEquals(2, parsed.size)
        assertEquals("VLESS", parsed[0].protocol)
        assertEquals("xhttp", parsed[0].network)
        assertEquals("/edge", parsed[0].realitySpiderX)
        assertEquals("cdn.example.com", parsed[0].httpHostHeader)

        assertEquals("SSH", parsed[1].protocol)
        assertEquals("10.0.0.1", parsed[1].remoteProxyHost)
        assertEquals(8080, parsed[1].remoteProxyPort)
        assertEquals("bug.net", parsed[1].sni)
        assertTrue(parsed[1].sshCompression)
        assertEquals(7305, parsed[1].udpgwPort)
    }

    @Test
    fun networkTools_expandPayload_handlesAuthLfcrAndRandom() {
        val raw = "CONNECT [host_port] HTTP/1.1[crlf][auth]X-Token: [random][lfcr][crlf]"
        val chunks = NetworkTools.expandPayload(
            rawPayload = raw,
            serverHost = "1.2.3.4",
            serverPort = 443,
            sniHost = "cdn.test",
            proxyUser = "alice",
            proxyPass = "wonderland"
        )
        assertEquals(1, chunks.size)
        val out = chunks.first()
        val expectedB64 = Base64.getEncoder().encodeToString("alice:wonderland".toByteArray(StandardCharsets.UTF_8))
        assertTrue(out.contains("Proxy-Authorization: Basic $expectedB64\r\n"))
        assertTrue(out.contains("\n\r"))
        assertFalse(out.contains("[random]"))
        assertFalse(out.contains("[auth]"))
    }

    @Test
    fun wifiProxyServer_requiresAuthAndBlocksForbiddenTargets() {
        assertTrue(NetworkTools.AeroWifiProxyServer.isForbiddenProxyTarget("127.0.0.1"))
        assertTrue(NetworkTools.AeroWifiProxyServer.isForbiddenProxyTarget("::1"))
        assertTrue(NetworkTools.AeroWifiProxyServer.isForbiddenProxyTarget("localhost"))
        assertTrue(NetworkTools.AeroWifiProxyServer.isForbiddenProxyTarget("192.168.1.1"))
        assertTrue(NetworkTools.AeroWifiProxyServer.isForbiddenProxyTarget("10.0.0.1"))
        assertTrue(NetworkTools.AeroWifiProxyServer.isForbiddenProxyTarget("169.254.169.254"))
        assertTrue(NetworkTools.AeroWifiProxyServer.isForbiddenProxyTarget("100.64.0.1"))
        assertTrue(NetworkTools.AeroWifiProxyServer.isForbiddenProxyTarget("fc00::1"))
        assertFalse(NetworkTools.AeroWifiProxyServer.isForbiddenProxyTarget("1.1.1.1"))
        assertFalse(NetworkTools.AeroWifiProxyServer.isForbiddenProxyTarget("93.184.216.34"))

        try {
            val startRes = NetworkTools.AeroWifiProxyServer.start(
                port = 0,
                requireAuth = true,
                authUser = "aero",
                authPass = "testpass123"
            )
            assertTrue(startRes.success)
            val port = NetworkTools.AeroWifiProxyServer.activePort.value
            assertTrue(port > 0)

            Socket().use { client ->
                client.connect(InetSocketAddress("127.0.0.1", port), 2000)
                client.soTimeout = 2000
                client.getOutputStream().write(
                    "CONNECT 1.1.1.1:443 HTTP/1.1\r\nHost: 1.1.1.1:443\r\n\r\n"
                        .toByteArray(StandardCharsets.ISO_8859_1)
                )
                client.getOutputStream().flush()
                val statusLine = client.getInputStream().bufferedReader().readLine().orEmpty()
                assertTrue("Expected 407, got: $statusLine", statusLine.startsWith("HTTP/1.1 407"))
            }

            val creds = Base64.getEncoder().encodeToString("aero:testpass123".toByteArray(StandardCharsets.UTF_8))
            Socket().use { client ->
                client.connect(InetSocketAddress("127.0.0.1", port), 2000)
                client.soTimeout = 2000
                client.getOutputStream().write(
                    ("CONNECT 127.0.0.1:1234 HTTP/1.1\r\nHost: 127.0.0.1:1234\r\n" +
                        "Proxy-Authorization: Basic $creds\r\n\r\n")
                        .toByteArray(StandardCharsets.ISO_8859_1)
                )
                client.getOutputStream().flush()
                val statusLine = client.getInputStream().bufferedReader().readLine().orEmpty()
                assertTrue("Expected 403, got: $statusLine", statusLine.startsWith("HTTP/1.1 403"))
            }
        } finally {
            NetworkTools.AeroWifiProxyServer.stop()
        }
    }

    @Suppress("UNCHECKED_CAST")
    @Test
    fun xrayConfigBuilder_blocksNetworkInjectionLoopbackAndVisionMux() {
        val maliciousVless = AeroServer(
            id = "vless_inj",
            name = "Inj",
            host = "vless.example.com",
            port = 443,
            protocol = "VLESS",
            uuid = "11111111-2222-3333-4444-555555555555",
            network = "ws\",\"evil\":1,\"x\":\"",
            flow = "xtls-rprx-vision",
            muxEnabled = true,
            tls = true
        )
        val built = XrayConfigBuilder.buildXrayConfigJson(
            server = maliciousVless,
            enableTunInbound = true,
            bypassLan = true
        )
        val parsedRoot = PureJsonParser(built).parseRootObject()
        assertNotNull(parsedRoot)
        assertTrue(built.contains("\"network\": \"tcp\""))
        assertFalse(built.contains("\"mux\""))

        val routing = parsedRoot!!["routing"] as Map<String, Any?>
        val rules = routing["rules"] as List<Map<String, Any?>>
        val directRule = rules.first { it["outboundTag"] == "direct" }
        val directIps = directRule["ip"] as List<String>
        assertFalse(directIps.contains("127.0.0.0/8"))
        val loopbackBlackhole = rules.first {
            it["outboundTag"] == "blackhole" && ((it["ip"] as? List<*>)?.contains("127.0.0.0/8") == true)
        }
        assertTrue((loopbackBlackhole["ip"] as List<*>).contains("::1/128"))

        val unsafeCustom = """
            {
              "inbounds": [
                {"tag":"my-socks","protocol":"socks","listen":"0.0.0.0","port":1080},
                {"tag":"bad","protocol":"dokodemo-door","listen":"0.0.0.0","port":9999},
                {"tag":"old-tun","protocol":"tun","settings":{"name":"tun1"}}
              ],
              "outbounds": [{"tag":"proxy","protocol":"freedom","settings":{}}]
            }
        """.trimIndent()
        val parsedCustom = AeroServerParser.parseFromTextOrUri(unsafeCustom)!!
        val sanitized = XrayConfigBuilder.buildXrayConfigJson(parsedCustom, enableTunInbound = true)
        val sanRoot = PureJsonParser(sanitized).parseRootObject()!!
        val sanInbounds = sanRoot["inbounds"] as List<Map<String, Any?>>
        assertFalse(sanInbounds.any { it["protocol"] == "dokodemo-door" })
        assertFalse(sanInbounds.any { it["tag"] == "my-socks" })
        assertEquals(1, sanInbounds.count { it["protocol"] == "tun" })
        assertEquals(setOf("tun-in", "socks-in", "http-in"), sanInbounds.mapNotNull { it["tag"] as? String }.toSet())

        val wgIpv6 = AeroServer(
            id = "wg6",
            name = "WG6",
            host = "2001:db8::1",
            port = 51820,
            protocol = "WIREGUARD",
            wgPrivateKey = "PRIV=",
            wgPublicKey = "PUB="
        )
        val wgJson = XrayConfigBuilder.buildXrayConfigJson(wgIpv6)
        assertTrue(wgJson.contains("\"[2001:db8::1]:51820\""))
    }

    @Test
    fun serverParser_parsesUnencodedFragmentsAndIpv6Endpoints() {
        val vlessEmoji = "vless://11111111-2222-3333-4444-555555555555@example.com:443?type=ws&security=tls#🇺🇸 US | Fast Node"
        val parsedVless = AeroServerParser.parseFromTextOrUri(vlessEmoji)
        assertNotNull(parsedVless)
        assertEquals("🇺🇸 US | Fast Node", parsedVless!!.name)

        val ssCreds = Base64.getEncoder().encodeToString("aes-256-gcm:secret".toByteArray(StandardCharsets.UTF_8))
        val parsedSs = AeroServerParser.parseFromTextOrUri("ss://$ssCreds@[2001:db8::1]:8388#IPv6-SS")
        assertNotNull(parsedSs)
        assertEquals("2001:db8::1", parsedSs!!.host)
        assertEquals(8388, parsedSs.port)

        val wgIni = """
            [Interface]
            PrivateKey = PRIVKEY=
            Address = 10.66.66.2/32
            [Peer]
            PublicKey = PUBKEY=
            Endpoint = [2001:db8::1]:51820
        """.trimIndent()
        val parsedWg = AeroServerParser.parseFromTextOrUri(wgIni)
        assertNotNull(parsedWg)
        assertEquals("2001:db8::1", parsedWg!!.host)
        assertEquals(51820, parsedWg.port)
    }

    @Test
    fun pureJsonParser_rejectsDeepNestingSafely() {
        val deepObj = "{".repeat(100) + "}".repeat(100)
        assertNull(AeroProfile.fromArgJson(deepObj))
        assertNull(runCatching { PureJsonParser(deepObj).parseRootObject() }.getOrNull())

        val deepArr = """{"app":"AERO_TUNNEL_PRO","a":""" + "[".repeat(100) + "1" + "]".repeat(100) + "}"
        assertNull(AeroProfile.fromArgJson(deepArr))
    }

    @Test
    fun sshTofuHostKeyRepository_pinsFirstKeyAndRejectsMismatch() {
        val store = InMemorySshHostKeyStore()
        val logs = mutableListOf<String>()
        val repo = TofuHostKeyRepository("ssh.test:22", store, { logs += it })

        val keyA = byteArrayOf(1, 2, 3, 4, 5, 6)
        val keyB = byteArrayOf(9, 8, 7, 6, 5, 4)

        assertEquals(HostKeyRepository.OK, repo.check("ssh.test", keyA))
        assertNotNull(store.getFingerprint("ssh.test:22"))
        assertEquals(HostKeyRepository.OK, repo.check("ssh.test", keyA))
        assertEquals(HostKeyRepository.CHANGED, repo.check("ssh.test", keyB))
        assertTrue(logs.any { it.contains("TOFU") })
        assertTrue(logs.any { it.contains("MITM") })
    }

    private fun wrapIpv4Tcp(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        payload: ByteArray
    ): ByteArray {
        val totalLen = 20 + 20 + payload.size
        val pkt = ByteArray(totalLen)
        pkt[0] = 0x45.toByte()
        pkt[2] = ((totalLen ushr 8) and 0xFF).toByte()
        pkt[3] = (totalLen and 0xFF).toByte()
        pkt[8] = 64
        pkt[9] = 6
        System.arraycopy(srcIp, 0, pkt, 12, 4)
        System.arraycopy(dstIp, 0, pkt, 16, 4)
        val sum = AeroPacketParser.computeChecksum(pkt, 0, 20)
        pkt[10] = ((sum ushr 8) and 0xFF).toByte()
        pkt[11] = (sum and 0xFF).toByte()

        pkt[20] = ((srcPort ushr 8) and 0xFF).toByte()
        pkt[21] = (srcPort and 0xFF).toByte()
        pkt[22] = ((dstPort ushr 8) and 0xFF).toByte()
        pkt[23] = (dstPort and 0xFF).toByte()
        pkt[32] = 0x50.toByte() // data offset 5 (20 bytes)
        pkt[33] = 0x18.toByte() // PSH+ACK
        System.arraycopy(payload, 0, pkt, 40, payload.size)
        return pkt
    }
}
