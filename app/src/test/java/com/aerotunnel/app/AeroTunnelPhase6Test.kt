package com.aerotunnel.app

import com.aerotunnel.app.data.AeroProfile
import com.aerotunnel.app.data.AeroServer
import com.aerotunnel.app.data.FirewallRule
import com.aerotunnel.app.data.FirewallRuleType
import com.aerotunnel.app.data.PureJsonParser
import com.aerotunnel.app.data.decodeCustomServersJson
import com.aerotunnel.app.data.decodeFirewallRulesJson
import com.aerotunnel.app.network.AeroWifiProxyServer
import com.aerotunnel.app.network.NetworkTools
import com.aerotunnel.app.network.PayloadExpander
import com.aerotunnel.app.vpn.LocalHttpTunnelProxy
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.charset.StandardCharsets
import java.util.Base64

class AeroTunnelPhase6Test {

    @Test
    fun argProfileSerialization_roundTripsLockedUnlockedAndLegacyPartialJson() {
        val embedded = AeroServer(
            id = "srv_phase6",
            name = "Node \"Alpha\"\nLine2",
            host = "alpha.example.com",
            port = 443,
            protocol = "VLESS",
            uuid = "11111111-2222-3333-4444-555555555555",
            realityPublicKey = "AB+CD/1234==",
            network = "xhttp",
            path = "/edge",
            tls = true,
            sni = "alpha.example.com"
        )
        val unlocked = AeroProfile(
            serverIndex = 1,
            tunnelMethod = "SSL",
            ecosystem = "V2RAY & XRAY",
            payload = "GET / HTTP/1.1[crlf]Host: [sni][crlf][crlf]",
            dnsPrimary = "9.9.9.9",
            dnsSecondary = "149.112.112.112",
            splitTunnelMode = "EXCLUDE",
            splitTunnelPackages = listOf("com.bank.app", "com.local.lan"),
            embeddedServer = embedded
        )

        val plainArg = unlocked.toArgJson(encryptIfLocked = true)
        assertTrue(plainArg.contains("\"app\": \"AERO_TUNNEL_PRO\""))
        assertTrue(plainArg.contains("\"version\": 6"))
        val parsedUnlocked = AeroProfile.fromArgJson(plainArg)
        assertNotNull(parsedUnlocked)
        assertEquals(unlocked, parsedUnlocked)

        // Locked V6 profile encrypts with PBKDF2 + AES-256-GCM and round-trips cleanly
        val locked = unlocked.copy(isLocked = true, lockPayload = true, expiryDate = "2099-12-31")
        val encryptedArg = locked.toArgJson(encryptIfLocked = true, exportPassword = "TestPass123!")
        assertTrue(encryptedArg.startsWith("AERO_LOCKED_V6:"))
        assertFalse(encryptedArg.contains("alpha.example.com"))
        val parsedLocked = AeroProfile.fromArgJson(encryptedArg, importPassword = "TestPass123!")
        assertEquals(locked, parsedLocked)

        // Partial legacy JSON with unknown keys and out-of-range values normalizes cleanly
        val partialLegacy = """
            {
              "app": "AERO_TUNNEL_PRO",
              "tunnelMethod": "HTTP",
              "mtu": 9999,
              "proxyPort": 0,
              "unknownFutureField": { "nested": true },
              "embeddedServer": {
                "id": "lt_vilnius_01",
                "name": "Demo Should Be Stripped",
                "host": "1.1.1.1"
              }
            }
        """.trimIndent()
        val parsedLegacy = AeroProfile.fromArgJson(partialLegacy)
        assertNotNull(parsedLegacy)
        assertEquals("HTTP", parsedLegacy!!.tunnelMethod)
        assertEquals(1500, parsedLegacy.mtu)
        assertEquals(1, parsedLegacy.proxyPort)
        assertNull(parsedLegacy.embeddedServer)
    }

    @Test
    fun customServersAndFirewallRulesJson_handlesUnknownFieldsInvalidEnumsAndClamping() {
        val rawServers = """
            [
              {
                "id": "custom_ok",
                "name": "  My WG  ",
                "host": "wg.example.com",
                "port": 99999,
                "protocol": "WIREGUARD",
                "wgPrivateKey": "PRIV+KEY/123=",
                "wgPublicKey": "PUB+KEY/456=",
                "tls": false,
                "network": "udp",
                "unknownExtra": 123
              },
              {
                "id": "us_miami_02",
                "name": "Legacy Demo",
                "host": "104.16.132.229"
              },
              {
                "id": "empty_entry",
                "name": " ",
                "host": ""
              }
            ]
        """.trimIndent()

        val servers = decodeCustomServersJson(rawServers)
        assertEquals(1, servers.size)
        assertEquals("custom_ok", servers.first().id)
        assertEquals("My WG", servers.first().name)
        assertEquals(65535, servers.first().port)
        assertEquals("PRIV+KEY/123=", servers.first().wgPrivateKey)
        assertFalse(servers.first().tls)

        val rulesJson = Json.encodeToString(
            ListSerializer(FirewallRule.serializer()),
            listOf(
                FirewallRule("fw1", FirewallRuleType.DOMAIN, "ads.example.com", true, "Ad host"),
                FirewallRule("fw2", FirewallRuleType.IP_CIDR, "198.51.100.0/24", false, "Test CIDR")
            )
        )
        val decodedRules = decodeFirewallRulesJson(rulesJson)
        assertEquals(2, decodedRules.size)
        assertEquals(FirewallRuleType.DOMAIN, decodedRules[0].type)
        assertEquals("ads.example.com", decodedRules[0].value)
        assertEquals(FirewallRuleType.IP_CIDR, decodedRules[1].type)
        assertFalse(decodedRules[1].enabled)

        // Unknown enum coerces to DOMAIN safely instead of crashing
        val legacyRuleRaw = """[{"id":"","type":"UNKNOWN_TYPE","value":" tracker.test "},{"id":"empty","type":"APP","value":"  "}]"""
        val coerced = decodeFirewallRulesJson(legacyRuleRaw)
        assertEquals(1, coerced.size)
        assertEquals("fw_0", coerced[0].id)
        assertEquals(FirewallRuleType.DOMAIN, coerced[0].type)
        assertEquals("tracker.test", coerced[0].value)
    }

    @Suppress("UNCHECKED_CAST")
    @Test
    fun pureJsonParser_backedByKotlinxJson_preservesTypesAndEnforcesDepthLimit() {
        val sample = """
            {
              "str": "hello {{{ [ [ [",
              "intVal": 42,
              "floatVal": 3.5,
              "flag": true,
              "empty": null,
              "arr": [1, "two", {"nested": false}]
            }
        """.trimIndent()
        val parsed = PureJsonParser(sample).parseRootObject()
        assertNotNull(parsed)
        assertEquals("hello {{{ [ [ [", parsed!!["str"])
        assertEquals(42L, parsed["intVal"])
        assertEquals(3.5, parsed["floatVal"])
        assertEquals(true, parsed["flag"])
        assertNull(parsed["empty"])
        val arr = parsed["arr"] as List<Any?>
        assertEquals(3, arr.size)
        assertEquals(false, (arr[2] as Map<String, Any?>)["nested"])

        // Invalid JSON and root arrays return null
        assertNull(PureJsonParser("[1,2,3]").parseRootObject())
        assertNull(PureJsonParser("{broken").parseRootObject())

        // Braces inside quoted string must not trip depth limit
        val safeStringBraces = """{"payload": "${"{".repeat(120)}"}"""
        val okParsed = PureJsonParser(safeStringBraces).parseRootObject()
        assertNotNull(okParsed)
        assertEquals("{".repeat(120), okParsed!!["payload"])
    }

    @Test
    fun extractedNetworkModules_delegateCleanlyAndPreserveCompatibility() {
        assertSame(AeroWifiProxyServer, NetworkTools.AeroWifiProxyServer)

        val raw = "GET / HTTP/1.1[crlf]Host: [rotate=a.test;b.test][crlf][auth][delay_split]CONNECT [host_port] [protocol][crlf][crlf]"
        assertTrue(PayloadExpander.hasDelaySplit(raw))
        assertTrue(NetworkTools.hasDelaySplit(raw))

        val chunks = PayloadExpander.expandPayload(
            rawPayload = raw,
            serverHost = "vpn.example.com",
            serverPort = 443,
            proxyUser = "alice",
            proxyPass = "secret"
        )
        assertEquals(2, chunks.size)
        assertTrue(chunks[0].contains("Proxy-Authorization: Basic "))
        assertTrue(chunks[1].contains("CONNECT vpn.example.com:443 HTTP/1.1"))
    }

    @Test
    fun localHttpTunnelProxy_validatesBasicAuthAndHttpStatusLines() {
        assertTrue(LocalHttpTunnelProxy.isHttpSuccessStatus("HTTP/1.1 200 Connection Established"))
        assertTrue(LocalHttpTunnelProxy.isHttpSuccessStatus("HTTP/1.1 101 Switching Protocols"))
        assertFalse(LocalHttpTunnelProxy.isHttpSuccessStatus("HTTP/1.1 403 Forbidden"))
        assertFalse(LocalHttpTunnelProxy.isHttpSuccessStatus("HTTP/1.1 502 Bad Gateway"))

        val validToken = Base64.getEncoder().encodeToString("aero:tok999".toByteArray(StandardCharsets.UTF_8))
        val wrongToken = Base64.getEncoder().encodeToString("aero:wrong".toByteArray(StandardCharsets.UTF_8))

        assertTrue(
            LocalHttpTunnelProxy.isBasicAuthorized(
                headerLines = listOf("Host: example.com", "Proxy-Authorization: Basic $validToken"),
                expectedUser = "aero",
                expectedPass = "tok999"
            )
        )
        assertFalse(
            LocalHttpTunnelProxy.isBasicAuthorized(
                headerLines = listOf("Host: example.com", "Proxy-Authorization: Basic $wrongToken"),
                expectedUser = "aero",
                expectedPass = "tok999"
            )
        )
        assertFalse(
            LocalHttpTunnelProxy.isBasicAuthorized(
                headerLines = listOf("Host: example.com"),
                expectedUser = "aero",
                expectedPass = "tok999"
            )
        )
        // Disabled auth allows requests without header
        assertTrue(
            LocalHttpTunnelProxy.isBasicAuthorized(
                headerLines = listOf("Host: example.com"),
                expectedUser = "",
                expectedPass = ""
            )
        )
    }
}
