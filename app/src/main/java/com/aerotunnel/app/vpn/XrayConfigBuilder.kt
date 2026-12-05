package com.aerotunnel.app.vpn

import com.aerotunnel.app.data.AeroProfile
import com.aerotunnel.app.data.AeroServer
import com.aerotunnel.app.data.PureJsonParser
import com.aerotunnel.app.data.TypedAeroServer
import com.aerotunnel.app.data.toAeroServer
import java.util.Locale

object XrayConfigBuilder {

    private val ALLOWED_XRAY_NETWORKS = setOf("tcp", "raw", "ws", "httpupgrade", "xhttp", "grpc", "kcp")

    fun buildXrayConfigJson(
        server: TypedAeroServer,
        socksPort: Int = 10808,
        httpPort: Int = 10809,
        dnsPrimary: String = "1.1.1.1",
        sniOverride: String = "",
        dnsSecondary: String = "1.0.0.1",
        dnsMode: String = "UDP",
        enableTunInbound: Boolean = false,
        tunMtu: Int = 1400,
        bypassLan: Boolean = true,
        enableTlsFragment: Boolean = false,
        firewallBlockedDomains: List<String> = emptyList(),
        firewallBlockedIps: List<String> = emptyList(),
        localUpstreamSocksPort: Int? = null,
        localUpstreamHttpPort: Int? = null,
        localInspectorMode: Boolean = false
    ): String = buildXrayConfigJson(
        server = server.toAeroServer(),
        socksPort = socksPort,
        httpPort = httpPort,
        dnsPrimary = dnsPrimary,
        sniOverride = sniOverride,
        dnsSecondary = dnsSecondary,
        dnsMode = dnsMode,
        enableTunInbound = enableTunInbound,
        tunMtu = tunMtu,
        bypassLan = bypassLan,
        enableTlsFragment = enableTlsFragment,
        firewallBlockedDomains = firewallBlockedDomains,
        firewallBlockedIps = firewallBlockedIps,
        localUpstreamSocksPort = localUpstreamSocksPort,
        localUpstreamHttpPort = localUpstreamHttpPort,
        localInspectorMode = localInspectorMode
    )

    fun buildXrayConfigJson(
        server: AeroServer,
        socksPort: Int = 10808,
        httpPort: Int = 10809,
        dnsPrimary: String = "1.1.1.1",
        sniOverride: String = "",
        dnsSecondary: String = "1.0.0.1",
        dnsMode: String = "UDP",
        enableTunInbound: Boolean = false,
        tunMtu: Int = 1400,
        bypassLan: Boolean = true,
        enableTlsFragment: Boolean = false,
        firewallBlockedDomains: List<String> = emptyList(),
        firewallBlockedIps: List<String> = emptyList(),
        localUpstreamSocksPort: Int? = null,
        localUpstreamHttpPort: Int? = null,
        localInspectorMode: Boolean = false
    ): String {
        val proto = server.protocol.trim().uppercase(Locale.US)

        if (proto == "XRAY_JSON" &&
            server.customXrayJson.isNotBlank() &&
            !localInspectorMode &&
            localUpstreamSocksPort == null &&
            localUpstreamHttpPort == null
        ) {
            val merged = mergeCustomXrayJson(
                rawJson = server.customXrayJson,
                socksPort = socksPort,
                httpPort = httpPort,
                enableTunInbound = enableTunInbound,
                tunMtu = tunMtu,
                firewallBlockedDomains = firewallBlockedDomains,
                firewallBlockedIps = firewallBlockedIps
            )
            if (merged != null) return merged
        }

        val effectiveSni = sniOverride.trim().ifBlank {
            server.sni.trim().ifBlank { server.host.trim() }
        }
        val effectiveHeaderHost = server.httpHostHeader.trim().ifBlank { effectiveSni }
        val rawNet = server.network.trim().lowercase(Locale.US).ifBlank {
            if (proto == "VMESS") "ws" else "tcp"
        }
        val normalizedNet = if (rawNet == "splithttp") "xhttp" else rawNet
        val net = normalizedNet.takeIf { it in ALLOWED_XRAY_NETWORKS } ?: "tcp"
        val cleanPath = server.path.trim().ifBlank {
            when {
                proto == "VMESS" && net == "grpc" -> "vmess-grpc"
                proto == "VMESS" -> "/vmess"
                net == "grpc" -> "grpc"
                else -> "/"
            }
        }

        val inboundsList = buildList {
            if (enableTunInbound) {
                add(
                    """
                    {
                      "tag": "tun-in",
                      "protocol": "tun",
                      "settings": {
                        "name": "tun0",
                        "mtu": ${tunMtu.coerceIn(1200, 1500)}
                      },
                      "sniffing": {
                        "enabled": true,
                        "destOverride": ["http", "tls", "quic"]
                      }
                    }
                    """.trimIndent()
                )
            }
            add(
                """
                {
                  "tag": "socks-in",
                  "listen": "127.0.0.1",
                  "port": $socksPort,
                  "protocol": "socks",
                  "settings": {
                    "auth": "noauth",
                    "udp": true
                  },
                  "sniffing": {
                    "enabled": true,
                    "destOverride": ["http", "tls", "quic"]
                  }
                }
                """.trimIndent()
            )
            add(
                """
                {
                  "tag": "http-in",
                  "listen": "127.0.0.1",
                  "port": $httpPort,
                  "protocol": "http",
                  "settings": {},
                  "sniffing": {
                    "enabled": true,
                    "destOverride": ["http", "tls"]
                  }
                }
                """.trimIndent()
            )
        }

        val inboundTags = buildList {
            if (enableTunInbound) add("\"tun-in\"")
            add("\"socks-in\"")
            add("\"http-in\"")
        }.joinToString(", ")

        val primaryOutboundJson = when {
            localInspectorMode -> """
                {
                  "tag": "proxy",
                  "protocol": "freedom",
                  "settings": {}
                }
            """.trimIndent()

            localUpstreamSocksPort != null && localUpstreamSocksPort > 0 -> """
                {
                  "tag": "proxy",
                  "protocol": "socks",
                  "settings": {
                    "servers": [
                      {
                        "address": "127.0.0.1",
                        "port": $localUpstreamSocksPort
                      }
                    ]
                  }
                }
            """.trimIndent()

            localUpstreamHttpPort != null && localUpstreamHttpPort > 0 -> """
                {
                  "tag": "proxy",
                  "protocol": "http",
                  "settings": {
                    "servers": [
                      {
                        "address": "127.0.0.1",
                        "port": $localUpstreamHttpPort
                      }
                    ]
                  }
                }
            """.trimIndent()

            proto == "HYSTERIA2" -> {
                val hyAlpn = server.alpn.split(",")
                    .map { it.trim() }
                    .filter { it.isNotEmpty() }
                    .ifEmpty { listOf("h3") }
                    .joinToString(", ") { "\"${esc(it)}\"" }
                val finalMaskSection = if (server.obfsPassword.isNotBlank()) {
                    val obfsType = server.obfsType.trim().ifBlank { "salamander" }
                    """,
                      "finalmask": {
                        "udp": [
                          {
                            "type": "${esc(obfsType)}",
                            "settings": {
                              "password": "${esc(server.obfsPassword)}"
                            }
                          }
                        ]
                      }"""
                } else {
                    ""
                }
                """
                {
                  "tag": "proxy",
                  "protocol": "hysteria",
                  "settings": {
                    "version": 2,
                    "address": "${esc(server.host)}",
                    "port": ${server.port}
                  },
                  "streamSettings": {
                    "network": "hysteria",
                    "security": "tls",
                    "tlsSettings": {
                      "serverName": "${esc(effectiveSni)}",
                      "allowInsecure": ${server.allowInsecure},
                      "alpn": [$hyAlpn]
                    },
                    "hysteriaSettings": {
                      "version": 2,
                      "auth": "${esc(server.password)}",
                      "udpIdleTimeout": 60
                    }$finalMaskSection
                  }
                }
                """.trimIndent()
            }

            proto !in listOf("VMESS", "VLESS", "TROJAN", "SHADOWSOCKS", "WIREGUARD", "HYSTERIA2", "XRAY_JSON") -> {
                val freedomSettings = if (enableTlsFragment) {
                    """
                    {
                      "fragment": {
                        "packets": "tlshello",
                        "length": "10-20",
                        "interval": "10-20"
                      }
                    }
                    """.trimIndent()
                } else {
                    "{}"
                }
                """
                {
                  "tag": "proxy",
                  "protocol": "freedom",
                  "settings": $freedomSettings
                }
                """.trimIndent()
            }

            else -> buildStandardXrayOutbound(
                server = server,
                proto = proto,
                net = net,
                cleanPath = cleanPath,
                effectiveSni = effectiveSni,
                effectiveHeaderHost = effectiveHeaderHost,
                enableTlsFragment = enableTlsFragment
            )
        }

        val outboundsList = buildList {
            add(primaryOutboundJson)
            add(
                """
                {
                  "tag": "direct",
                  "protocol": "freedom",
                  "settings": {}
                }
                """.trimIndent()
            )
            add(
                """
                {
                  "tag": "blackhole",
                  "protocol": "blackhole",
                  "settings": {}
                }
                """.trimIndent()
            )
            add(
                """
                {
                  "tag": "dns-out",
                  "protocol": "dns"
                }
                """.trimIndent()
            )
            if (enableTlsFragment) {
                add(
                    """
                    {
                      "tag": "fragment-out",
                      "protocol": "freedom",
                      "settings": {
                        "fragment": {
                          "packets": "tlshello",
                          "length": "10-20",
                          "interval": "10-20"
                        }
                      }
                    }
                    """.trimIndent()
                )
            }
        }

        val forceTcpDns = (localUpstreamSocksPort != null && localUpstreamSocksPort > 0) ||
            (localUpstreamHttpPort != null && localUpstreamHttpPort > 0)
        val cleanPrimaryIp = dnsPrimary.trim().takeIf {
            it.isNotBlank() && !it.startsWith("http", ignoreCase = true) && !it.contains("/")
        } ?: "1.1.1.1"
        val cleanSecondaryIp = dnsSecondary.trim().takeIf {
            it.isNotBlank() && !it.startsWith("http", ignoreCase = true) && !it.contains("/")
        } ?: "1.0.0.1"

        val dnsServers = buildList {
            if (dnsMode.equals("DOH", ignoreCase = true) || dnsPrimary.startsWith("https://", ignoreCase = true)) {
                val dohUrl = when {
                    dnsPrimary.startsWith("https://", ignoreCase = true) -> dnsPrimary
                    cleanPrimaryIp == "8.8.8.8" || cleanPrimaryIp == "8.8.4.4" -> "https://dns.google/dns-query"
                    cleanPrimaryIp == "9.9.9.9" || cleanPrimaryIp == "149.112.112.112" -> "https://dns.quad9.net/dns-query"
                    cleanPrimaryIp == "94.140.14.14" || cleanPrimaryIp == "94.140.15.15" -> "https://dns.adguard-dns.com/dns-query"
                    else -> "https://1.1.1.1/dns-query"
                }
                add("\"${esc(dohUrl)}\"")
            } else if (forceTcpDns) {
                add("\"tcp://${esc(cleanPrimaryIp)}:53\"")
                if (cleanSecondaryIp != cleanPrimaryIp) {
                    add("\"tcp://${esc(cleanSecondaryIp)}:53\"")
                }
            } else {
                add("\"${esc(cleanPrimaryIp)}\"")
                if (cleanSecondaryIp != cleanPrimaryIp) {
                    add("\"${esc(cleanSecondaryIp)}\"")
                }
            }
        }.joinToString(", ")

        val rulesList = buildList {
            if (firewallBlockedDomains.isNotEmpty()) {
                val domArr = firewallBlockedDomains.joinToString(", ") { "\"${esc(it)}\"" }
                add(
                    """
                    {
                      "type": "field",
                      "domain": [$domArr],
                      "outboundTag": "blackhole"
                    }
                    """.trimIndent()
                )
            }
            if (firewallBlockedIps.isNotEmpty()) {
                val ipArr = firewallBlockedIps.joinToString(", ") { "\"${esc(it)}\"" }
                add(
                    """
                    {
                      "type": "field",
                      "ip": [$ipArr],
                      "outboundTag": "blackhole"
                    }
                    """.trimIndent()
                )
            }
            if (enableTunInbound && !localInspectorMode) {
                add(
                    """
                    {
                      "type": "field",
                      "inboundTag": ["tun-in"],
                      "port": 53,
                      "outboundTag": "dns-out"
                    }
                    """.trimIndent()
                )
            }
            if (bypassLan && !localInspectorMode) {
                add(
                    """
                    {
                      "type": "field",
                      "ip": ["127.0.0.0/8", "::1/128"],
                      "outboundTag": "blackhole"
                    }
                    """.trimIndent()
                )
                add(
                    """
                    {
                      "type": "field",
                      "ip": [
                        "10.0.0.0/8",
                        "172.16.0.0/12",
                        "192.168.0.0/16",
                        "169.254.0.0/16",
                        "fc00::/7",
                        "fe80::/10"
                      ],
                      "outboundTag": "direct"
                    }
                    """.trimIndent()
                )
            } else {
                add(
                    """
                    {
                      "type": "field",
                      "ip": ["127.0.0.0/8", "::1/128"],
                      "outboundTag": "blackhole"
                    }
                    """.trimIndent()
                )
            }
            add(
                """
                {
                  "type": "field",
                  "inboundTag": [$inboundTags],
                  "outboundTag": "proxy"
                }
                """.trimIndent()
            )
        }

        return """
            {
              "log": {
                "loglevel": "warning"
              },
              "stats": {},
              "policy": {
                "system": {
                  "statsOutboundUplink": true,
                  "statsOutboundDownlink": true
                }
              },
              "dns": {
                "servers": [
                  $dnsServers
                ]
              },
              "inbounds": [
                ${inboundsList.joinToString(",\n                ")}
              ],
              "outbounds": [
                ${outboundsList.joinToString(",\n                ")}
              ],
              "routing": {
                "domainStrategy": "AsIs",
                "rules": [
                  ${rulesList.joinToString(",\n                  ")}
                ]
              }
            }
        """.trimIndent()
    }

    private fun buildStandardXrayOutbound(
        server: AeroServer,
        proto: String,
        net: String,
        cleanPath: String,
        effectiveSni: String,
        effectiveHeaderHost: String,
        enableTlsFragment: Boolean
    ): String {
        val vlessFlowLine = if (server.flow.isNotBlank()) {
            ",\n                          \"flow\": \"${esc(server.flow)}\""
        } else {
            ""
        }

        val outboundSettings = when (proto) {
            "VLESS" -> """
                {
                  "vnext": [
                    {
                      "address": "${esc(server.host)}",
                      "port": ${server.port},
                      "users": [
                        {
                          "id": "${esc(server.uuid)}",
                          "encryption": "none"$vlessFlowLine
                        }
                      ]
                    }
                  ]
                }
            """.trimIndent()
            "TROJAN" -> """
                {
                  "servers": [
                    {
                      "address": "${esc(server.host)}",
                      "port": ${server.port},
                      "password": "${esc(server.password.ifBlank { server.uuid })}"
                    }
                  ]
                }
            """.trimIndent()
            "SHADOWSOCKS" -> """
                {
                  "servers": [
                    {
                      "address": "${esc(server.host)}",
                      "port": ${server.port},
                      "method": "${esc(server.security.ifBlank { "aes-256-gcm" })}",
                      "password": "${esc(server.password)}"
                    }
                  ]
                }
            """.trimIndent()
            "WIREGUARD" -> {
                val wgHost = if (server.host.contains(":") && !server.host.startsWith("[")) {
                    "[${server.host}]"
                } else {
                    server.host
                }
                """
                {
                  "secretKey": "${esc(server.wgPrivateKey)}",
                  "address": ["${esc(server.wgAddress.ifBlank { "10.66.66.2/32" })}"],
                  "peers": [
                    {
                      "publicKey": "${esc(server.wgPublicKey)}",
                      "endpoint": "${esc(wgHost)}:${server.port}"
                    }
                  ],
                  "mtu": 1420
                }
                """.trimIndent()
            }
            else -> """
                {
                  "vnext": [
                    {
                      "address": "${esc(server.host)}",
                      "port": ${server.port},
                      "users": [
                        {
                          "id": "${esc(server.uuid)}",
                          "alterId": ${server.alterId},
                          "security": "${esc(server.security.ifBlank { "auto" })}"
                        }
                      ]
                    }
                  ]
                }
            """.trimIndent()
        }

        val alpnList = server.alpn.split(",")
            .map { it.trim() }
            .filter { it.isNotEmpty() }
        val alpnLine = if (alpnList.isNotEmpty() && server.alpn != "h3") {
            ",\n                  \"alpn\": [${alpnList.joinToString(", ") { "\"${esc(it)}\"" }}]"
        } else {
            ""
        }

        val tlsBlock = when {
            proto == "VLESS" && server.realityPublicKey.isNotBlank() -> {
                val spxLine = if (server.realitySpiderX.isNotBlank()) {
                    ",\n                  \"spiderX\": \"${esc(server.realitySpiderX)}\""
                } else ""
                """
                ,"security": "reality",
                "realitySettings": {
                  "show": false,
                  "fingerprint": "${esc(server.realityFingerprint.ifBlank { "chrome" })}",
                  "serverName": "${esc(effectiveSni)}",
                  "publicKey": "${esc(server.realityPublicKey)}",
                  "shortId": "${esc(server.realityShortId)}"$spxLine
                }
                """.trimIndent()
            }
            server.tls -> """
                ,"security": "tls",
                "tlsSettings": {
                  "serverName": "${esc(effectiveSni)}",
                  "allowInsecure": ${server.allowInsecure},
                  "fingerprint": "${esc(server.realityFingerprint.ifBlank { "chrome" })}"$alpnLine
                }
            """.trimIndent()
            else -> ""
        }

        val transportBlock = when (net) {
            "ws" -> """
                ,"wsSettings": {
                  "path": "${esc(cleanPath)}",
                  "headers": {
                    "Host": "${esc(effectiveHeaderHost)}"
                  }
                }
            """.trimIndent()
            "httpupgrade" -> """
                ,"httpupgradeSettings": {
                  "path": "${esc(cleanPath)}",
                  "host": "${esc(effectiveHeaderHost)}"
                }
            """.trimIndent()
            "xhttp" -> """
                ,"xhttpSettings": {
                  "path": "${esc(cleanPath)}",
                  "host": "${esc(effectiveHeaderHost)}"
                }
            """.trimIndent()
            "grpc" -> """
                ,"grpcSettings": {
                  "serviceName": "${esc(cleanPath.removePrefix("/"))}",
                  "multiMode": ${server.grpcMode.equals("multi", ignoreCase = true)}
                }
            """.trimIndent()
            "kcp" -> """
                ,"kcpSettings": {
                  "mtu": 1350,
                  "tti": 50,
                  "uplinkCapacity": 12,
                  "downlinkCapacity": 100,
                  "congestion": true
                }
            """.trimIndent()
            else -> ""
        }

        val sockoptBlock = if (enableTlsFragment) {
            """,
                  "sockopt": {
                    "dialerProxy": "fragment-out"
                  }"""
        } else {
            ""
        }

        val xrayProto = when (proto) {
            "VLESS" -> "vless"
            "TROJAN" -> "trojan"
            "SHADOWSOCKS" -> "shadowsocks"
            "WIREGUARD" -> "wireguard"
            else -> "vmess"
        }

        val streamSection = if (xrayProto == "wireguard") {
            ""
        } else {
            """,
                  "streamSettings": {
                    "network": "${esc(net)}"
                    $tlsBlock
                    $transportBlock$sockoptBlock
                  }"""
        }

        val muxSection = if (server.muxEnabled && xrayProto in listOf("vmess", "vless", "trojan") && server.flow.isBlank()) {
            """,
                  "mux": {
                    "enabled": true,
                    "concurrency": ${server.muxConcurrency.coerceIn(1, 128)}
                  }"""
        } else {
            ""
        }

        return """
            {
              "tag": "proxy",
              "protocol": "$xrayProto",
              "settings": $outboundSettings$streamSection$muxSection
            }
        """.trimIndent()
    }

    @Suppress("UNCHECKED_CAST")
    private fun mergeCustomXrayJson(
        rawJson: String,
        socksPort: Int,
        httpPort: Int,
        enableTunInbound: Boolean,
        tunMtu: Int,
        firewallBlockedDomains: List<String>,
        firewallBlockedIps: List<String>
    ): String? {
        val parsed = runCatching { PureJsonParser(rawJson).parseRootObject() }.getOrNull() ?: return null
        val root = LinkedHashMap<String, Any?>(parsed)

        if (!root.containsKey("stats")) {
            root["stats"] = emptyMap<String, Any?>()
        }
        if (!root.containsKey("policy")) {
            root["policy"] = mapOf(
                "system" to mapOf(
                    "statsOutboundUplink" to true,
                    "statsOutboundDownlink" to true
                )
            )
        }

        val rawInbounds = (root["inbounds"] as? List<Any?>) ?: emptyList()
        val existingInbounds = rawInbounds.mapNotNull { item ->
            val map = item as? Map<*, *> ?: return@mapNotNull null
            val inbProto = (map["protocol"] as? String)?.trim()?.lowercase(Locale.US).orEmpty()
            if (inbProto == "dokodemo-door") return@mapNotNull null
            if (enableTunInbound && inbProto == "tun") return@mapNotNull null
            val copy = LinkedHashMap<String, Any?>()
            map.forEach { (k, v) -> if (k != null) copy[k.toString()] = v }
            if (inbProto != "tun") {
                val listen = (copy["listen"] as? String)?.trim().orEmpty()
                if (listen != "127.0.0.1" && listen != "::1") {
                    copy["listen"] = "127.0.0.1"
                }
            }
            copy
        }.toMutableList<Any?>()
        val existingTags = existingInbounds.mapNotNull { (it as? Map<*, *>)?.get("tag") as? String }.toSet()
        if (enableTunInbound) {
            existingInbounds.add(
                0,
                mapOf(
                    "tag" to "tun-in",
                    "protocol" to "tun",
                    "settings" to mapOf("name" to "tun0", "mtu" to tunMtu.coerceIn(1200, 1500)),
                    "sniffing" to mapOf("enabled" to true, "destOverride" to listOf("http", "tls", "quic"))
                )
            )
        }
        if ("socks-in" !in existingTags) {
            existingInbounds.add(
                mapOf(
                    "tag" to "socks-in",
                    "listen" to "127.0.0.1",
                    "port" to socksPort,
                    "protocol" to "socks",
                    "settings" to mapOf("auth" to "noauth", "udp" to true)
                )
            )
        }
        if ("http-in" !in existingTags) {
            existingInbounds.add(
                mapOf(
                    "tag" to "http-in",
                    "listen" to "127.0.0.1",
                    "port" to httpPort,
                    "protocol" to "http",
                    "settings" to emptyMap<String, Any?>()
                )
            )
        }
        root["inbounds"] = existingInbounds

        val existingOutbounds = ((root["outbounds"] as? List<Any?>) ?: emptyList()).toMutableList()
        val outTags = existingOutbounds.mapNotNull { (it as? Map<*, *>)?.get("tag") as? String }.toSet()
        if ("blackhole" !in outTags) {
            existingOutbounds.add(
                mapOf("tag" to "blackhole", "protocol" to "blackhole", "settings" to emptyMap<String, Any?>())
            )
        }
        root["outbounds"] = existingOutbounds

        val routing = LinkedHashMap<String, Any?>(
            (root["routing"] as? Map<String, Any?>) ?: mapOf("domainStrategy" to "AsIs")
        )
        val rules = ((routing["rules"] as? List<Any?>) ?: emptyList()).toMutableList()
        rules.add(
            0,
            mapOf(
                "type" to "field",
                "ip" to listOf("127.0.0.0/8", "::1/128"),
                "outboundTag" to "blackhole"
            )
        )
        if (firewallBlockedIps.isNotEmpty()) {
            rules.add(0, mapOf("type" to "field", "ip" to firewallBlockedIps, "outboundTag" to "blackhole"))
        }
        if (firewallBlockedDomains.isNotEmpty()) {
            rules.add(0, mapOf("type" to "field", "domain" to firewallBlockedDomains, "outboundTag" to "blackhole"))
        }
        routing["rules"] = rules
        root["routing"] = routing

        return serializeJsonValue(root)
    }

    private fun serializeJsonValue(value: Any?): String = when (value) {
        null -> "null"
        is Boolean, is Number -> value.toString()
        is String -> "\"${esc(value)}\""
        is Map<*, *> -> value.entries.joinToString(prefix = "{", postfix = "}") { (k, v) ->
            "\"${esc(k.toString())}\":${serializeJsonValue(v)}"
        }
        is List<*> -> value.joinToString(prefix = "[", postfix = "]") { item ->
            serializeJsonValue(item)
        }
        else -> "\"${esc(value.toString())}\""
    }

    private fun esc(s: String): String = AeroProfile.escapeJsonString(s)
}
