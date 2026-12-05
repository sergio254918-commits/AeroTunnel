package com.aerotunnel.app

import com.aerotunnel.app.data.FirewallRule
import com.aerotunnel.app.data.FirewallRuleType
import com.aerotunnel.app.inspector.AeroFirewallEngine
import com.aerotunnel.app.inspector.AeroPacketParser
import com.aerotunnel.app.inspector.AeroPcapWriter
import com.aerotunnel.app.inspector.AeroTrafficRepository
import com.aerotunnel.app.inspector.FirewallDecision
import com.aerotunnel.app.network.AeroRelayPool
import com.aerotunnel.app.vpn.AeroVpnService
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.net.InetAddress
import java.nio.charset.StandardCharsets
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

class AeroTunnelPhase2Test {

    @Test
    fun relayPool_runsConcurrentTasksOnDedicatedDaemonThreads() = runBlocking {
        val count = 16
        val barrier = CountDownLatch(count)
        val threadInfos = (1..count).map {
            async(AeroRelayPool.dispatcher) {
                barrier.countDown()
                assertTrue("Latch timed out", barrier.await(5, TimeUnit.SECONDS))
                val t = Thread.currentThread()
                t.name to t.isDaemon
            }
        }.awaitAll()

        assertEquals(count, threadInfos.size)
        assertTrue(threadInfos.all { (name, isDaemon) -> name.startsWith("aero-relay-") && isDaemon })
    }

    @Test
    fun trafficRepository_concurrentOutboundAndInbound_preservesCountersAndBoundsCaches() {
        AeroTrafficRepository.clearAll()
        try {
            val outboundPkt = AeroPacketParser.parseIpPacket(
                wrapIpv4Tcp(
                    srcIp = byteArrayOf(10, 8, 0, 2),
                    dstIp = byteArrayOf(93.toByte(), 184.toByte(), 216.toByte(), 34),
                    srcPort = 45000,
                    dstPort = 443,
                    payload = ByteArray(60) { 0x17 }
                ),
                100
            )!!
            val inboundPkt = AeroPacketParser.parseIpPacket(
                wrapIpv4Tcp(
                    srcIp = byteArrayOf(93.toByte(), 184.toByte(), 216.toByte(), 34),
                    dstIp = byteArrayOf(10, 8, 0, 2),
                    srcPort = 443,
                    dstPort = 45000,
                    payload = ByteArray(80) { 0x17 }
                ),
                120
            )!!

            // Registrar 1 paquete inicial para asegurar existencia antes de la ráfaga paralela
            AeroTrafficRepository.recordOutboundPacket(
                parsed = outboundPkt,
                dns = null,
                tls = null,
                http = null,
                timestampMs = 1000L,
                uid = 10123,
                appName = "TestApp",
                packageName = "com.test.app",
                decision = FirewallDecision(true)
            )

            val iterations = 200
            val startGate = CountDownLatch(1)
            val tOut = Thread {
                startGate.await()
                repeat(iterations) { idx ->
                    AeroTrafficRepository.recordOutboundPacket(
                        parsed = outboundPkt,
                        dns = null,
                        tls = null,
                        http = null,
                        timestampMs = 1001L + idx,
                        uid = 10123,
                        appName = "TestApp",
                        packageName = "com.test.app",
                        decision = FirewallDecision(true)
                    )
                }
            }
            val tIn = Thread {
                startGate.await()
                repeat(iterations) { idx ->
                    AeroTrafficRepository.recordInboundPacket(
                        parsed = inboundPkt,
                        dns = null,
                        http = null,
                        timestampMs = 1001L + idx
                    )
                }
            }
            tOut.start()
            tIn.start()
            startGate.countDown()
            tOut.join(5000)
            tIn.join(5000)

            AeroTrafficRepository.refreshSnapshots()
            val conn = AeroTrafficRepository.connections.value.firstOrNull()
            assertNotNull(conn)
            assertEquals(1 + iterations, conn!!.sentPkts)
            assertEquals(iterations, conn.rcvdPkts)
            assertEquals((1L + iterations) * 100L, conn.sentBytes)
            assertEquals(iterations * 120L, conn.rcvdBytes)

            // TTL e invalidación de flowUidCache
            val flowKey = "${AeroPacketParser.PROTO_TCP}|10.8.0.2:45000|93.184.216.34:443"
            AeroTrafficRepository.putFlowUidForTest(flowKey, 10555, nowMs = 10_000L)
            assertEquals(10555, AeroTrafficRepository.getCachedFlowUid(flowKey, nowMs = 24_000L))
            assertNull(AeroTrafficRepository.getCachedFlowUid(flowKey, nowMs = 25_001L))

            AeroTrafficRepository.putFlowUidForTest(flowKey, 10555, nowMs = 30_000L)
            AeroTrafficRepository.invalidateFlowUid(AeroPacketParser.PROTO_TCP, "10.8.0.2", 45000, "93.184.216.34", 443)
            assertNull(AeroTrafficRepository.getCachedFlowUid(flowKey, nowMs = 30_100L))

            // Fallback /proc/net/tcp y /proc/net/tcp6 para API < 29
            val procTcpSample = """
                  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
                   0: 0200080A:AFC8 22D8B85D:01BB 01 00000000:00000000 00:00000000 00000000 10432        0 12345
            """.trimIndent()
            assertEquals(
                10432,
                AeroTrafficRepository.parseProcNetUid(
                    procContent = procTcpSample,
                    localIp = "10.8.0.2",
                    localPort = 45000,
                    remoteIp = "93.184.216.34",
                    remotePort = 443,
                    isIpv6 = false
                )
            )

            val procTcp6Sample = """
                  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
                   0: 100000FD000008000000000002000000:AFC8 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000 10777        0 99999
            """.trimIndent()
            assertEquals(
                10777,
                AeroTrafficRepository.parseProcNetUid(
                    procContent = procTcp6Sample,
                    localIp = "fd00:10:8::2",
                    localPort = 45000,
                    remoteIp = "2001:db8::1",
                    remotePort = 443,
                    isIpv6 = true
                )
            )
        } finally {
            AeroTrafficRepository.clearAll()
        }
    }

    @Test
    fun packetParser_fastHttpIpv6AhAndIpv6NxdomainWork() {
        val tlsClientHello = byteArrayOf(0x16, 0x03, 0x01, 0x00, 0x20, 0x01, 0x00, 0x00, 0x10, 0x03, 0x03)
        assertFalse(AeroPacketParser.looksLikeHttpStart(tlsClientHello, 0, tlsClientHello.size))
        assertNull(AeroPacketParser.parseHttpPayload(tlsClientHello, 0, tlsClientHello.size))

        val httpReq = "GET /status HTTP/1.1\r\nHost: api.example.com\r\n\r\n".toByteArray(StandardCharsets.ISO_8859_1)
        assertTrue(AeroPacketParser.looksLikeHttpStart(httpReq, 0, httpReq.size))
        val parsedHttp = AeroPacketParser.parseHttpPayload(httpReq, 0, httpReq.size)
        assertNotNull(parsedHttp)
        assertEquals("api.example.com", parsedHttp!!.host)

        // IPv6 + Authentication Header (nextHeader = 51, hdrExtLen = 1 => (1+2)*4 = 12 bytes) + TCP(20 bytes)
        val ahLen = 12
        val ipv6PayloadLen = ahLen + 20
        val ipv6AhPkt = ByteArray(40 + ipv6PayloadLen)
        ipv6AhPkt[0] = 0x60.toByte()
        ipv6AhPkt[4] = ((ipv6PayloadLen ushr 8) and 0xFF).toByte()
        ipv6AhPkt[5] = (ipv6PayloadLen and 0xFF).toByte()
        ipv6AhPkt[6] = 51.toByte() // AH
        ipv6AhPkt[7] = 64.toByte()
        System.arraycopy(InetAddress.getByName("fd00:10:8::2").address, 0, ipv6AhPkt, 8, 16)
        System.arraycopy(InetAddress.getByName("2001:db8::1").address, 0, ipv6AhPkt, 24, 16)
        // AH header at offset 40
        ipv6AhPkt[40] = AeroPacketParser.PROTO_TCP.toByte()
        ipv6AhPkt[41] = 1.toByte() // (1 + 2) * 4 = 12 bytes
        // TCP header at offset 52
        val tcpOff = 40 + ahLen
        ipv6AhPkt[tcpOff] = (54321 ushr 8).toByte()
        ipv6AhPkt[tcpOff + 1] = (54321 and 0xFF).toByte()
        ipv6AhPkt[tcpOff + 2] = (443 ushr 8).toByte()
        ipv6AhPkt[tcpOff + 3] = (443 and 0xFF).toByte()
        ipv6AhPkt[tcpOff + 12] = 0x50.toByte()

        val parsedAh = AeroPacketParser.parseIpPacket(ipv6AhPkt, ipv6AhPkt.size)
        assertNotNull(parsedAh)
        assertEquals(6, parsedAh!!.ipVersion)
        assertEquals(AeroPacketParser.PROTO_TCP, parsedAh.protocol)
        assertEquals(54321, parsedAh.srcPort)
        assertEquals(443, parsedAh.dstPort)

        // DNS question (tracker.org)
        val dnsQuery = byteArrayOf(
            0x12, 0x34, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // RD = 0
            7, 't'.code.toByte(), 'r'.code.toByte(), 'a'.code.toByte(), 'c'.code.toByte(), 'k'.code.toByte(), 'e'.code.toByte(), 'r'.code.toByte(),
            3, 'o'.code.toByte(), 'r'.code.toByte(), 'g'.code.toByte(),
            0, 0x00, 0x1C, 0x00, 0x01 // AAAA IN
        )

        // IPv4 preserva RD=0
        val v4Req = wrapIpv4Udp(
            srcIp = byteArrayOf(10, 8, 0, 2),
            dstIp = byteArrayOf(1, 1, 1, 1),
            srcPort = 51111,
            dstPort = 53,
            payload = dnsQuery
        )
        val v4Nx = AeroPacketParser.buildDnsNxdomainReply(v4Req, v4Req.size)
        assertNotNull(v4Nx)
        assertEquals(0x80.toByte(), v4Nx!![28 + 2]) // QR=1, RD=0
        assertEquals(0x83.toByte(), v4Nx[28 + 3])    // RA=1, RCODE=3

        // IPv6 NXDOMAIN + UDP checksum válido
        val udpLen = 8 + dnsQuery.size
        val v6DnsReq = ByteArray(40 + udpLen)
        v6DnsReq[0] = 0x60.toByte()
        v6DnsReq[4] = (udpLen ushr 8).toByte()
        v6DnsReq[5] = (udpLen and 0xFF).toByte()
        v6DnsReq[6] = AeroPacketParser.PROTO_UDP.toByte()
        v6DnsReq[7] = 64.toByte()
        val srcV6 = InetAddress.getByName("fd00:10:8::2").address
        val dstV6 = InetAddress.getByName("2606:4700:4700::1111").address
        System.arraycopy(srcV6, 0, v6DnsReq, 8, 16)
        System.arraycopy(dstV6, 0, v6DnsReq, 24, 16)
        v6DnsReq[40] = (51111 ushr 8).toByte()
        v6DnsReq[41] = (51111 and 0xFF).toByte()
        v6DnsReq[42] = 0
        v6DnsReq[43] = 53
        v6DnsReq[44] = (udpLen ushr 8).toByte()
        v6DnsReq[45] = (udpLen and 0xFF).toByte()
        System.arraycopy(dnsQuery, 0, v6DnsReq, 48, dnsQuery.size)

        val v6Nx = AeroPacketParser.buildDnsNxdomainReply(v6DnsReq, v6DnsReq.size)
        assertNotNull(v6Nx)
        val parsedV6Nx = AeroPacketParser.parseIpPacket(v6Nx!!, v6Nx.size)
        assertNotNull(parsedV6Nx)
        assertEquals(6, parsedV6Nx!!.ipVersion)
        assertEquals(53, parsedV6Nx.srcPort)
        assertEquals(51111, parsedV6Nx.dstPort)
        val writtenChecksum = ((v6Nx[46].toInt() and 0xFF) shl 8) or (v6Nx[47].toInt() and 0xFF)
        assertTrue(writtenChecksum != 0)
        assertEquals(0, AeroPacketParser.computeIpv6UdpChecksum(v6Nx, 40, v6Nx.size - 40))
    }

    @Test
    fun firewallEngine_precompiledDomainSuffixAndIpv6CidrMatchCorrectly() {
        try {
            AeroFirewallEngine.configure(
                firewallEnabled = true,
                adBlocklistEnabled = true,
                newRules = listOf(
                    FirewallRule("d1", FirewallRuleType.DOMAIN, "*.tracker.net", enabled = true),
                    FirewallRule("d2", FirewallRuleType.DOMAIN, "ads.example.com", enabled = true),
                    FirewallRule("i1", FirewallRuleType.IP_CIDR, "2001:db8:abcd::/48", enabled = true),
                    FirewallRule("i2", FirewallRuleType.IP_CIDR, "fe80::/10", enabled = true),
                    FirewallRule("i3", FirewallRuleType.IP_CIDR, "::1", enabled = true)
                )
            )

            assertFalse(AeroFirewallEngine.evaluate(1000, "com.app", "1.1.1.1", "SUB.TRACKER.NET.").allowed)
            assertFalse(AeroFirewallEngine.evaluate(1000, "com.app", "1.1.1.1", "tracker.net").allowed)
            assertTrue(AeroFirewallEngine.evaluate(1000, "com.app", "1.1.1.1", "notads.example.com").allowed)

            assertFalse(AeroFirewallEngine.evaluate(1000, "com.app", "2001:db8:abcd:0001::42", "").allowed)
            assertTrue(AeroFirewallEngine.evaluate(1000, "com.app", "2001:db8:abce::1", "").allowed)
            assertFalse(AeroFirewallEngine.evaluate(1000, "com.app", "fe80::1ff:fe23:4567:890a", "").allowed)
            assertFalse(AeroFirewallEngine.evaluate(1000, "com.app", "::1", "").allowed)
            assertTrue(AeroFirewallEngine.matchesIpOrCidr("[2001:db8:abcd::5]", "2001:db8:abcd::/48"))
        } finally {
            AeroFirewallEngine.configure(false, false, emptyList())
        }
    }

    @Test
    fun pcapWriter_asyncWriterDrainsConcurrentWritesCleanlyOnStop() {
        val tmpFile = File.createTempFile("aero_async_pcap_", ".pcap")
        try {
            assertTrue(AeroPcapWriter.start(tmpFile))
            val samplePkt = ByteArray(40) { idx -> (idx + 1).toByte() }
            val startGate = CountDownLatch(1)
            val threads = (1..2).map { tid ->
                Thread {
                    startGate.await()
                    repeat(25) { seq ->
                        AeroPcapWriter.writePacket(samplePkt, samplePkt.size, 1_700_000_000_000L + tid * 100L + seq)
                    }
                }.apply { start() }
            }
            startGate.countDown()
            threads.forEach { it.join(5000) }

            AeroPcapWriter.stop()

            assertEquals(50L, AeroPcapWriter.packetsWritten.get())
            assertEquals(0L, AeroPcapWriter.droppedPackets.get())
            assertEquals(24L + 50L * (16L + samplePkt.size), tmpFile.length())
            assertEquals(tmpFile.length(), AeroPcapWriter.bytesWritten.get())
        } finally {
            AeroPcapWriter.stop()
            tmpFile.delete()
        }
    }

    @Test
    fun vpnService_reconnectBackoff_isExponentialAndCapped() {
        assertEquals(5, AeroVpnService.MAX_AUTO_RECONNECT_ATTEMPTS)
        assertEquals(2_000L, AeroVpnService.computeReconnectBackoffMs(1))
        assertEquals(4_000L, AeroVpnService.computeReconnectBackoffMs(2))
        assertEquals(8_000L, AeroVpnService.computeReconnectBackoffMs(3))
        assertEquals(16_000L, AeroVpnService.computeReconnectBackoffMs(4))
        assertEquals(30_000L, AeroVpnService.computeReconnectBackoffMs(5))
        assertEquals(30_000L, AeroVpnService.computeReconnectBackoffMs(6))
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
        pkt[32] = 0x50.toByte()
        pkt[33] = 0x18.toByte()
        System.arraycopy(payload, 0, pkt, 40, payload.size)
        return pkt
    }

    private fun wrapIpv4Udp(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        payload: ByteArray
    ): ByteArray {
        val udpLen = 8 + payload.size
        val totalLen = 20 + udpLen
        val pkt = ByteArray(totalLen)
        pkt[0] = 0x45.toByte()
        pkt[2] = ((totalLen ushr 8) and 0xFF).toByte()
        pkt[3] = (totalLen and 0xFF).toByte()
        pkt[8] = 64
        pkt[9] = 17
        System.arraycopy(srcIp, 0, pkt, 12, 4)
        System.arraycopy(dstIp, 0, pkt, 16, 4)
        val sum = AeroPacketParser.computeChecksum(pkt, 0, 20)
        pkt[10] = ((sum ushr 8) and 0xFF).toByte()
        pkt[11] = (sum and 0xFF).toByte()

        pkt[20] = ((srcPort ushr 8) and 0xFF).toByte()
        pkt[21] = (srcPort and 0xFF).toByte()
        pkt[22] = ((dstPort ushr 8) and 0xFF).toByte()
        pkt[23] = (dstPort and 0xFF).toByte()
        pkt[24] = ((udpLen ushr 8) and 0xFF).toByte()
        pkt[25] = (udpLen and 0xFF).toByte()
        System.arraycopy(payload, 0, pkt, 28, payload.size)
        return pkt
    }
}
