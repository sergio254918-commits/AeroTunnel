package com.aerotunnel.app

import com.aerotunnel.app.data.AeroProfile
import com.aerotunnel.app.data.AeroSecretStore
import com.aerotunnel.app.data.AeroServer
import com.aerotunnel.app.data.AeroVpnLaunchStore
import com.aerotunnel.app.data.PureJsonParser
import com.aerotunnel.app.data.SecretKeyProvider
import com.aerotunnel.app.data.SecretStorageException
import com.aerotunnel.app.inspector.AeroHarWriter
import com.aerotunnel.app.inspector.CapturedHttpEntry
import com.aerotunnel.app.network.AeroWifiProxyServer
import com.aerotunnel.app.network.NetworkTools
import com.aerotunnel.app.vpn.InMemorySshHostKeyStore
import com.aerotunnel.app.vpn.TofuHostKeyRepository
import com.aerotunnel.app.vpn.XrayConfigBuilder
import com.jcraft.jsch.HostKeyRepository
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.security.KeyStoreException
import java.util.Base64
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

class SecurityHardeningV3Test {

    @Suppress("UNCHECKED_CAST")
    @Test
    fun customXrayJson_forcesAllowInsecureFalseDropsForeignInboundsAndSetsIpIfNonMatch() {
        val rawCustom = """
            {
              "inbounds": [
                { "tag": "rogue-socks", "protocol": "socks", "listen": "127.0.0.1", "port": 11080 },
                { "tag": "rogue-http", "protocol": "http", "listen": "127.0.0.1", "port": 11081 }
              ],
              "outbounds": [
                {
                  "tag": "proxy",
                  "protocol": "trojan",
                  "settings": { "servers": [{ "address": "tr.example.com", "port": 443, "password": "pw" }] },
                  "streamSettings": {
                    "network": "tcp",
                    "security": "tls",
                    "tlsSettings": {
                      "serverName": "tr.example.com",
                      "allowInsecure": true,
                      "disableSystemRoot": true
                    }
                  }
                }
              ],
              "routing": {
                "domainStrategy": "AsIs",
                "rules": [
                  { "type": "field", "inboundTag": ["http-in"], "outboundTag": "direct" },
                  { "type": "field", "outboundTag": "proxy" },
                  { "type": "field", "domain": ["geosite:cn"], "outboundTag": "direct" }
                ]
              }
            }
        """.trimIndent()

        val srv = AeroServer(
            id = "xray_custom_v3",
            name = "Custom Xray",
            host = "tr.example.com",
            port = 443,
            protocol = "XRAY_JSON",
            customXrayJson = rawCustom
        )
        val built = XrayConfigBuilder.buildXrayConfigJson(server = srv, enableTunInbound = true)
        assertFalse(built.contains("disableSystemRoot"))
        assertFalse(built.contains("rogue-socks"))
        assertFalse(built.contains("rogue-http"))

        val root = PureJsonParser(built).parseRootObject()!!
        val inbounds = root["inbounds"] as List<Map<String, Any?>>
        assertEquals(setOf("tun-in", "socks-in", "http-in"), inbounds.mapNotNull { it["tag"] as? String }.toSet())

        val outbounds = root["outbounds"] as List<Map<String, Any?>>
        val proxyTls = ((outbounds.first { it["tag"] == "proxy" }["streamSettings"] as Map<String, Any?>)["tlsSettings"] as Map<String, Any?>)
        assertEquals(false, proxyTls["allowInsecure"])

        val routing = root["routing"] as Map<String, Any?>
        assertEquals("IPIfNonMatch", routing["domainStrategy"])
        val rules = routing["rules"] as List<Map<String, Any?>>
        assertTrue(rules.any {
            it["outboundTag"] == "blackhole" &&
                ((it["inboundTag"] as? List<*>)?.contains("http-in") == true) &&
                ((it["domain"] as? List<*>)?.contains("full:metadata.google.internal") == true)
        })
        assertFalse(rules.any {
            it["outboundTag"] == "direct" && ((it["inboundTag"] as? List<*>)?.contains("http-in") == true)
        })
        assertTrue(rules.any {
            it["outboundTag"] == "direct" && ((it["domain"] as? List<*>)?.contains("geosite:cn") == true)
        })
    }

    @Suppress("UNCHECKED_CAST")
    @Test
    fun standardXrayConfig_forcesAllowInsecureFalseBlocksLocalDomainsAndRemovesCatchAllProxyRule() {
        val insecureFlagged = AeroServer(
            id = "vless_insecure_flag",
            name = "VLESS Insecure Flag",
            host = "vless.example.com",
            port = 443,
            protocol = "VLESS",
            uuid = "11111111-2222-3333-4444-555555555555",
            network = "ws",
            tls = true,
            allowInsecure = true
        )
        val built = XrayConfigBuilder.buildXrayConfigJson(server = insecureFlagged, enableTunInbound = true)
        val root = PureJsonParser(built).parseRootObject()!!

        val outbounds = root["outbounds"] as List<Map<String, Any?>>
        val proxyTls = ((outbounds.first { it["tag"] == "proxy" }["streamSettings"] as Map<String, Any?>)["tlsSettings"] as Map<String, Any?>)
        assertEquals(false, proxyTls["allowInsecure"])

        val routing = root["routing"] as Map<String, Any?>
        assertEquals("IPIfNonMatch", routing["domainStrategy"])
        val rules = routing["rules"] as List<Map<String, Any?>>
        assertFalse(rules.any { it["outboundTag"] == "proxy" })
        assertTrue(rules.any {
            it["outboundTag"] == "blackhole" &&
                ((it["inboundTag"] as? List<*>)?.contains("http-in") == true) &&
                ((it["ip"] as? List<*>)?.contains("0.0.0.0/8") == true) &&
                ((it["ip"] as? List<*>)?.contains("198.18.0.0/15") == true)
        })
    }

    @Test
    fun wifiProxyServer_blocksObfuscatedIpsEmbeddedIpv6AndFailsClosedByDefault() {
        // Obfuscated numeric IPv4 forms
        assertTrue(AeroWifiProxyServer.isForbiddenProxyTarget("2130706433"))
        assertTrue(AeroWifiProxyServer.isForbiddenProxyTarget("0x7f000001"))
        assertTrue(AeroWifiProxyServer.isForbiddenProxyTarget("0177.0.0.1"))
        assertTrue(AeroWifiProxyServer.isForbiddenProxyTarget("127.1"))

        // Embedded / special IPv6 addresses
        assertTrue(AeroWifiProxyServer.isForbiddenProxyTarget("[::ffff:127.0.0.1]"))
        assertTrue(AeroWifiProxyServer.isForbiddenProxyTarget("[::127.0.0.1]"))
        assertTrue(AeroWifiProxyServer.isForbiddenProxyTarget("[64:ff9b::169.254.169.254]"))
        assertTrue(AeroWifiProxyServer.isForbiddenProxyTarget("[2002:7f00:1::1]"))

        // Internal suffixes and cloud metadata
        assertTrue(AeroWifiProxyServer.isForbiddenProxyTarget("metadata.google.internal"))
        assertTrue(AeroWifiProxyServer.isForbiddenProxyTarget("printer.local."))
        assertTrue(AeroWifiProxyServer.isForbiddenProxyTarget("db.internal"))

        // Unresolvable hostnames fail-closed by default, optionally deferred only when explicitly allowed
        val unresolvable = "nonexistent.invalid.aerotunnel.test"
        assertTrue(AeroWifiProxyServer.isForbiddenProxyTarget(unresolvable))
        assertFalse(AeroWifiProxyServer.isForbiddenProxyTarget(unresolvable, allowUnresolvedDomain = true))
    }

    @Test
    fun wifiProxyServer_rejectsSmugglingHeadersAndDoesNotLeakPasswordToLogs() {
        assertTrue(
            AeroWifiProxyServer.hasConflictingFramingHeaders(
                listOf("Host: example.com", "Content-Length: 5", "Transfer-Encoding: chunked")
            )
        )
        assertTrue(
            AeroWifiProxyServer.hasConflictingFramingHeaders(
                listOf("Host: example.com", "Content-Length: 5", "Content-Length: 10")
            )
        )
        assertFalse(
            AeroWifiProxyServer.hasConflictingFramingHeaders(
                listOf("Host: example.com", "Content-Length: 5")
            )
        )

        val emittedLogs = mutableListOf<String>()
        try {
            val res = AeroWifiProxyServer.start(
                port = 0,
                requireAuth = true,
                authUser = "aero",
                authPass = "SuperSecretHotshare99",
                onLog = { emittedLogs += it }
            )
            assertTrue(res.success)
            assertFalse(emittedLogs.any { it.contains("SuperSecretHotshare99") })
            assertFalse(res.lines.any { it.contains("SuperSecretHotshare99") })

            val port = AeroWifiProxyServer.activePort.value
            val creds = Base64.getEncoder().encodeToString("aero:SuperSecretHotshare99".toByteArray(StandardCharsets.UTF_8))
            Socket().use { client ->
                client.connect(InetSocketAddress("127.0.0.1", port), 2000)
                client.soTimeout = 2000
                client.getOutputStream().write(
                    ("POST http://1.1.1.1/ HTTP/1.1\r\n" +
                        "Host: 1.1.1.1\r\n" +
                        "Proxy-Authorization: Basic $creds\r\n" +
                        "Content-Length: 4\r\n" +
                        "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n").toByteArray(StandardCharsets.ISO_8859_1)
                )
                client.getOutputStream().flush()
                val status = client.getInputStream().bufferedReader().readLine().orEmpty()
                assertTrue("Expected 400, got: $status", status.startsWith("HTTP/1.1 400"))
            }
        } finally {
            AeroWifiProxyServer.stop()
        }
    }

    @Test
    fun secretStore_roundTripsAesGcmTracksTamperAndFailsClosedWithoutPlaintext() {
        val gen = KeyGenerator.getInstance("AES").apply { init(256) }
        val testKey: SecretKey = gen.generateKey()
        val workingProvider = object : SecretKeyProvider {
            override fun getOrCreateKey(): SecretKey = testKey
            override fun resetKey() {}
        }
        val failingProvider = object : SecretKeyProvider {
            override fun getOrCreateKey(): SecretKey = throw KeyStoreException("Simulated Keystore failure")
            override fun resetKey() {}
        }

        try {
            AeroSecretStore.keyProviderOverride = workingProvider
            val secret = "ssh-private-secret-token"
            val enc = AeroSecretStore.encrypt(secret)
            assertTrue(AeroSecretStore.isEncrypted(enc))
            assertNotEquals(secret, enc)
            assertEquals(secret, AeroSecretStore.decrypt(enc))

            val beforeFails = AeroSecretStore.decryptionFailureCount.get()
            val tampered = enc.dropLast(4) + "AAAA"
            assertEquals("", AeroSecretStore.decrypt(tampered))
            assertTrue(AeroSecretStore.decryptionFailureCount.get() > beforeFails)

            AeroSecretStore.keyProviderOverride = failingProvider
            assertThrows(SecretStorageException::class.java) {
                AeroSecretStore.encrypt("must-not-persist-plaintext")
            }
        } finally {
            AeroSecretStore.keyProviderOverride = null
        }
    }

    @Test
    fun harWriter_redactsExpandedHeadersAndUrlQuerySecrets() {
        val url = "https://api.example.com/auth?access_token=tok123&page=2&api_key=k999#section"
        val redactedUrl = AeroHarWriter.redactUrlQuerySecrets(url)
        assertEquals("https://api.example.com/auth?access_token=[REDACTED]&page=2&api_key=[REDACTED]#section", redactedUrl)

        val har = AeroHarWriter.toHarJson(
            entries = listOf(
                CapturedHttpEntry(
                    id = "1",
                    timestampMs = 1_700_000_000_000L,
                    appName = "Test",
                    packageName = "com.test",
                    method = "GET",
                    host = "api.example.com",
                    path = "/auth",
                    url = url,
                    dstIp = "93.184.216.34",
                    dstPort = 443,
                    statusCode = 200,
                    statusReason = "OK",
                    userAgent = "Aero",
                    contentType = "application/json",
                    requestHeaders = mapOf("x-csrf-token" to "csrf-secret", "Accept" to "application/json"),
                    responseHeaders = mapOf("x-session-token" to "sess-secret"),
                    bytesSize = 100L
                )
            ),
            redactSensitiveHeaders = true
        )
        assertFalse(har.contains("tok123"))
        assertFalse(har.contains("k999"))
        assertFalse(har.contains("csrf-secret"))
        assertFalse(har.contains("sess-secret"))
        assertTrue(har.contains("page=2"))
        assertTrue(har.contains("[REDACTED]"))
    }

    @Test
    fun sshTofu_tracksDistinctRfc4253KeyTypesAndPreservesLegacyCompatibility() {
        fun encodeRfc4253Key(alg: String, body: ByteArray): ByteArray {
            val algBytes = alg.toByteArray(StandardCharsets.US_ASCII)
            return ByteArrayOutputStream().apply {
                write((algBytes.size ushr 24) and 0xFF)
                write((algBytes.size ushr 16) and 0xFF)
                write((algBytes.size ushr 8) and 0xFF)
                write(algBytes.size and 0xFF)
                write(algBytes)
                write(body)
            }.toByteArray()
        }

        val store = InMemorySshHostKeyStore()
        val logs = mutableListOf<String>()
        val repo = TofuHostKeyRepository("multi.ssh.net:22", store, { logs += it })

        val edKey1 = encodeRfc4253Key("ssh-ed25519", byteArrayOf(1, 2, 3, 4))
        val edKey2 = encodeRfc4253Key("ssh-ed25519", byteArrayOf(9, 9, 9, 9))
        val rsaKey1 = encodeRfc4253Key("rsa-sha2-256", byteArrayOf(5, 6, 7, 8))

        assertEquals(HostKeyRepository.OK, repo.check("multi.ssh.net", edKey1))
        assertEquals(HostKeyRepository.OK, repo.check("multi.ssh.net", rsaKey1))
        assertNotNull(store.getFingerprint("multi.ssh.net:22|ssh-ed25519"))
        assertNotNull(store.getFingerprint("multi.ssh.net:22|rsa-sha2-256"))
        assertEquals(HostKeyRepository.CHANGED, repo.check("multi.ssh.net", edKey2))
    }

    @Test
    fun launchConfig_preservesExpiryDateAndDetectsExpiredProfile() {
        val srv = AeroServer(
            id = "srv_exp",
            name = "Exp Node",
            host = "exp.example.com",
            port = 443,
            protocol = "VLESS",
            uuid = "11111111-2222-3333-4444-555555555555"
        )
        val profile = AeroProfile(
            serverIndex = 0,
            ecosystem = "V2RAY & XRAY",
            connectionMode = "V2RAY_XRAY",
            expiryDate = "2020-01-01"
        )
        val launchCfg = AeroVpnLaunchStore.buildLaunchConfig(profile, srv)
        assertEquals("2020-01-01", launchCfg.expiryDate)
        val roundTripped = AeroVpnLaunchStore.decode(AeroVpnLaunchStore.encode(launchCfg))
        assertNotNull(roundTripped)
        assertEquals("2020-01-01", roundTripped!!.expiryDate)
        assertTrue(AeroProfile(expiryDate = roundTripped.expiryDate).isExpired("2026-12-07"))
    }

    @Test
    fun networkTools_checkHttpHost_sendsConnectBeforeTlsThroughProxy() = runBlocking {
        val receivedFirstLine = AtomicReference("")
        val proxyReady = CountDownLatch(1)
        val server = ServerSocket(0, 1, InetSocketAddress("127.0.0.1", 0).address)
        val acceptThread = Thread {
            proxyReady.countDown()
            runCatching {
                server.accept().use { sock ->
                    sock.soTimeout = 2000
                    val line = sock.getInputStream().bufferedReader(StandardCharsets.ISO_8859_1).readLine().orEmpty()
                    receivedFirstLine.set(line)
                    sock.getOutputStream().write(
                        "HTTP/1.1 200 Connection Established\r\nProxy-Agent: TestProxy\r\n\r\n"
                            .toByteArray(StandardCharsets.ISO_8859_1)
                    )
                    sock.getOutputStream().flush()
                }
            }
        }.apply {
            isDaemon = true
            start()
        }

        try {
            assertTrue(proxyReady.await(2, TimeUnit.SECONDS))
            val res = NetworkTools.checkHttpHost(
                targetHost = "example.com",
                port = 443,
                method = "CONNECT",
                proxyHost = "127.0.0.1",
                proxyPort = server.localPort,
                useTls = true
            )
            assertTrue(res.success)
            assertEquals("CONNECT example.com:443 HTTP/1.1", receivedFirstLine.get())
        } finally {
            runCatching { server.close() }
            acceptThread.join(1000)
        }
    }

    @Test
    fun serverNormalized_forcesAllowInsecureFalse() {
        val raw = AeroServer(
            id = "",
            name = " ",
            host = " node.example.com ",
            port = 99999,
            protocol = "VLESS",
            allowInsecure = true
        )
        val normalized = raw.normalized("fallback_1")
        assertFalse(normalized.allowInsecure)
        assertEquals("node.example.com", normalized.host)
        assertEquals(65535, normalized.port)
        assertEquals("fallback_1", normalized.id)
    }
}