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
        localInspectorMode: Boolean = false,
        localInboundAuthUser: String = "",
        localInboundAuthPass: String = "",
        localUpstreamSocksUser: String = "",
        localUpstreamSocksPass: String = "",
        localUpstreamHttpUser: String = "",
        localUpstreamHttpPass: String = ""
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
        localInspectorMode = localInspectorMode,
        localInboundAuthUser = localInboundAuthUser,
        localInboundAuthPass = localInboundAuthPass,
        localUpstreamSocksUser = localUpstreamSocksUser,
        localUpstreamSocksPass = localUpstreamSocksPass,
        localUpstreamHttpUser = localUpstreamHttpUser,
        localUpstreamHttpPass = localUpstreamHttpPass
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
        localInspectorMode: Boolean = false,
        localInboundAuthUser: String = "",
        localInboundAuthPass: String = "",
        localUpstreamSocksUser: String = "",
        localUpstreamSocksPass: String = "",
        localUpstreamHttpUser: String = "",
        localUpstreamHttpPass: String = ""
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
                dnsPrimary = dnsPrimary,
                dnsSecondary = dnsSecondary,
                dnsMode = dnsMode,
                enableTunInbound = enableTunInbound,
                tunMtu = tunMtu,
                bypassLan = bypassLan,
                firewallBlockedDomains = firewallBlockedDomains,
                firewallBlockedIps = firewallBlockedIps,
                localInboundAuthUser = localInboundAuthUser,
                localInboundAuthPass = localInboundAuthPass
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
            val hasLocalAuth = localInboundAuthUser.isNotBlank() && localInboundAuthPass.isNotBlank()
            val socksSettingsJson = if (hasLocalAuth) {
                """
                {
                    "auth": "password",
                    "accounts": [
                      {
                        "user": "${esc(localInboundAuthUser)}",
                        "pass": "${esc(localInboundAuthPass)}"
                      }
                    ],
                    "udp": true
                  }
                """.trimIndent()
            } else {
                """
                {
                    "auth": "noauth",
                    "udp": true
                  }
                """.trimIndent()
            }
            val httpSettingsJson = if (hasLocalAuth) {
                """
                {
                    "accounts": [
                      {
                        "user": "${esc(localInboundAuthUser)}",
                        "pass": "${esc(localInboundAuthPass)}"
                      }
                    ]
                  }
                """.trimIndent()
            } else {
                "{}"
            }
            add(
                """
                {
                  "tag": "socks-in",
                  "listen": "127.0.0.1",
                  "port": $socksPort,
                  "protocol": "socks",
                  "settings": $socksSettingsJson,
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
                  "settings": $httpSettingsJson,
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

            localUpstreamSocksPort != null && localUpstreamSocksPort > 0 -> {
                val usersBlock = if (localUpstreamSocksUser.isNotBlank() && localUpstreamSocksPass.isNotBlank()) {
                    """,
                        "users": [
                          {
                            "user": "${esc(localUpstreamSocksUser)}",
                            "pass": "${esc(localUpstreamSocksPass)}"
                          }
                        ]"""
                } else {
                    ""
                }
                """
                {
                  "tag": "proxy",
                  "protocol": "socks",
                  "settings": {
                    "servers": [
                      {
                        "address": "127.0.0.1",
                        "port": $localUpstreamSocksPort$usersBlock
                      }
                    ]
                  }
                }
            """.trimIndent()
            }

            localUpstreamHttpPort != null && localUpstreamHttpPort > 0 -> {
                val usersBlock = if (localUpstreamHttpUser.isNotBlank() && localUpstreamHttpPass.isNotBlank()) {
                    """,
                        "users": [
                          {
                            "user": "${esc(localUpstreamHttpUser)}",
                            "pass": "${esc(localUpstreamHttpPass)}"
                          }
                        ]"""
                } else {
                    ""
                }
                """
                {
                  "tag": "proxy",
                  "protocol": "http",
                  "settings": {
                    "servers": [
                      {
                        "address": "127.0.0.1",
                        "port": $localUpstreamHttpPort$usersBlock
                      }
                    ]
                  }
                }
            """.trimIndent()
            }

            proto == "HYSTERIA2" -> {
                val hyAlpn = server.alpn.split(",")
                    .map { it.trim() }
                    .filter { it.isNotEmpty() }
                    .ifEmpty { listOf("h3") }
                    .joinToString(", ") { "\"${esc(it)}\"" }
                val finalMaskEntries = buildList {
                    if (server.obfsPassword.isNotBlank()) {
                        val obfsType = server.obfsType.trim().ifBlank { "salamander" }
                        add(
                            """
                            "udp": [
                              {
                                "type": "${esc(obfsType)}",
                                "settings": {
                                  "password": "${esc(server.obfsPassword)}"
                                }
                              }
                            ]
                            """.trimIndent()
                        )
                    }
                    val quicEntries = buildList {
                        val cleanHop = server.portHopping.trim()
                        val hasBandwidth = server.upMbps > 0 && server.downMbps > 0
                        if (hasBandwidth) {
                            add("\"congestion\": \"brutal\"")
                            add("\"brutalUp\": \"${server.upMbps.coerceIn(1, 10000)} mbps\"")
                            add("\"brutalDown\": \"${server.downMbps.coerceIn(1, 10000)} mbps\"")
                        }
                        if (cleanHop.isNotEmpty()) {
                            add("\"udpHop\": { \"ports\": \"${esc(cleanHop)}\", \"interval\": \"30\" }")
                        }
                    }
                    if (quicEntries.isNotEmpty()) {
                        add("\"quicParams\": { ${quicEntries.joinToString(", ")} }")
                    }
                }
                val finalMaskSection = if (finalMaskEntries.isNotEmpty()) {
                    ",\n                      \"finalmask\": {\n                        ${finalMaskEntries.joinToString(",\n                        ")}\n                      }"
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
                      "allowInsecure": false,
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
        val dnsServers = buildDnsServerList(
            dnsPrimary = dnsPrimary,
            dnsSecondary = dnsSecondary,
            dnsMode = dnsMode,
            forceTcpDns = forceTcpDns
        ).joinToString(", ") { "\"${esc(it)}\"" }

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
            add(
                """
                {
                  "type": "field",
                  "ip": ["127.0.0.0/8", "::1/128", "0.0.0.0/8", "::/128"],
                  "outboundTag": "blackhole"
                }
                """.trimIndent()
            )
            add(
                """
                {
                  "type": "field",
                  "inboundTag": ["http-in"],
                  "domain": [${FORBIDDEN_LOCAL_DOMAINS.joinToString(", ") { "\"${esc(it)}\"" }}],
                  "outboundTag": "blackhole"
                }
                """.trimIndent()
            )
            add(
                """
                {
                  "type": "field",
                  "inboundTag": ["http-in"],
                  "ip": [
                    ${HTTP_IN_FORBIDDEN_CIDRS.joinToString(",\n                    ") { "\"${esc(it)}\"" }}
                  ],
                  "outboundTag": "blackhole"
                }
                """.trimIndent()
            )
            if (bypassLan && !localInspectorMode) {
                val tunScopeLine = if (enableTunInbound) {
                    "\"inboundTag\": [\"tun-in\"],\n                      "
                } else {
                    ""
                }
                add(
                    """
                    {
                      "type": "field",
                      ${tunScopeLine}"ip": [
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
            }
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
                "domainStrategy": "IPIfNonMatch",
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
                val reservedBytes = parseWireGuardReserved(server.flow)
                val reservedLine = if (reservedBytes != null) {
                    ",\n                  \"reserved\": [${reservedBytes.joinToString(", ")}]"
                } else {
                    ""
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
                  "mtu": 1420,
                  "noKernelTun": true$reservedLine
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
                  "allowInsecure": false,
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

    private val DANGEROUS_TOP_LEVEL_KEYS = setOf(
        "api",
        "reverse",
        "observatory",
        "burstObservatory",
        "fakedns"
    )

    private val DANGEROUS_FILE_PATH_KEYS = setOf(
        "certificateFile",
        "keyFile",
        "disableSystemRoot"
    )

    private val PRIVATE_LAN_CIDRS = listOf(
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "fc00::/7",
        "fe80::/10"
    )

    private val FORBIDDEN_LOCAL_DOMAINS = listOf(
        "localhost",
        "domain:localhost",
        "domain:local",
        "domain:internal",
        "domain:home.arpa",
        "domain:lan",
        "full:metadata.google.internal",
        "full:metadata.goog"
    )

    private val HTTP_IN_FORBIDDEN_CIDRS = listOf(
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "::/128",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8"
    )

    private fun buildDnsServerList(
        dnsPrimary: String,
        dnsSecondary: String,
        dnsMode: String,
        forceTcpDns: Boolean
    ): List<String> {
        val cleanPrimaryIp = dnsPrimary.trim().takeIf {
            it.isNotBlank() && !it.startsWith("http", ignoreCase = true) && !it.contains("/")
        } ?: "1.1.1.1"
        val cleanSecondaryIp = dnsSecondary.trim().takeIf {
            it.isNotBlank() && !it.startsWith("http", ignoreCase = true) && !it.contains("/")
        } ?: "1.0.0.1"

        return buildList {
            if (dnsMode.equals("DOH", ignoreCase = true) || dnsPrimary.startsWith("https://", ignoreCase = true)) {
                val dohUrl = when {
                    dnsPrimary.startsWith("https://", ignoreCase = true) -> dnsPrimary
                    cleanPrimaryIp == "8.8.8.8" || cleanPrimaryIp == "8.8.4.4" -> "https://dns.google/dns-query"
                    cleanPrimaryIp == "9.9.9.9" || cleanPrimaryIp == "149.112.112.112" -> "https://dns.quad9.net/dns-query"
                    cleanPrimaryIp == "94.140.14.14" || cleanPrimaryIp == "94.140.15.15" -> "https://dns.adguard-dns.com/dns-query"
                    else -> "https://1.1.1.1/dns-query"
                }
                add(dohUrl)
            } else if (forceTcpDns) {
                add("tcp://$cleanPrimaryIp:53")
                if (cleanSecondaryIp != cleanPrimaryIp) {
                    add("tcp://$cleanSecondaryIp:53")
                }
            } else {
                add(cleanPrimaryIp)
                if (cleanSecondaryIp != cleanPrimaryIp) {
                    add(cleanSecondaryIp)
                }
            }
        }
    }

    private fun sanitizeCustomJsonNode(node: Any?): Any? = when (node) {
        is Map<*, *> -> {
            val out = LinkedHashMap<String, Any?>()
            node.forEach { (k, v) ->
                val keyStr = k?.toString() ?: return@forEach
                if (keyStr in DANGEROUS_FILE_PATH_KEYS) return@forEach
                if (keyStr.equals("allowInsecure", ignoreCase = true)) {
                    out[keyStr] = false
                } else {
                    out[keyStr] = sanitizeCustomJsonNode(v)
                }
            }
            out
        }
        is List<*> -> node.map { sanitizeCustomJsonNode(it) }
        else -> node
    }

    internal fun parseWireGuardReserved(raw: String): List<Int>? {
        val clean = raw.trim().trim('[', ']')
        if (clean.isEmpty()) return null
        val parts = clean.split(",").mapNotNull { it.trim().toIntOrNull() }
        return if (parts.size == 3 && parts.all { it in 0..255 }) parts else null
    }

    @Suppress("UNCHECKED_CAST")
    private fun mergeCustomXrayJson(
        rawJson: String,
        socksPort: Int,
        httpPort: Int,
        dnsPrimary: String,
        dnsSecondary: String,
        dnsMode: String,
        enableTunInbound: Boolean,
        tunMtu: Int,
        bypassLan: Boolean,
        firewallBlockedDomains: List<String>,
        firewallBlockedIps: List<String>,
        localInboundAuthUser: String = "",
        localInboundAuthPass: String = ""
    ): String? {
        val parsed = runCatching { PureJsonParser(rawJson).parseRootObject() }.getOrNull() ?: return null
        val root = LinkedHashMap<String, Any?>(parsed)

        // Neutralizar escritura arbitraria de archivos en sandbox y listeners peligrosos
        root["log"] = mapOf("loglevel" to "warning")
        DANGEROUS_TOP_LEVEL_KEYS.forEach { root.remove(it) }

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
        if (enableTunInbound && !root.containsKey("dns")) {
            root["dns"] = mapOf(
                "servers" to buildDnsServerList(
                    dnsPrimary = dnsPrimary,
                    dnsSecondary = dnsSecondary,
                    dnsMode = dnsMode,
                    forceTcpDns = false
                )
            )
        }

        // Descartar todos los inbounds foráneos; solo se permiten inbounds canónicos de AeroTunnel
        val existingInbounds = mutableListOf<Any?>()
        if (enableTunInbound) {
            existingInbounds.add(
                mapOf(
                    "tag" to "tun-in",
                    "protocol" to "tun",
                    "settings" to mapOf("name" to "tun0", "mtu" to tunMtu.coerceIn(1200, 1500)),
                    "sniffing" to mapOf("enabled" to true, "destOverride" to listOf("http", "tls", "quic"))
                )
            )
        }
        val hasLocalAuth = localInboundAuthUser.isNotBlank() && localInboundAuthPass.isNotBlank()
        val socksSettingsMap: Map<String, Any?> = if (hasLocalAuth) {
            mapOf(
                "auth" to "password",
                "accounts" to listOf(mapOf("user" to localInboundAuthUser, "pass" to localInboundAuthPass)),
                "udp" to true
            )
        } else {
            mapOf("auth" to "noauth", "udp" to true)
        }
        val httpSettingsMap: Map<String, Any?> = if (hasLocalAuth) {
            mapOf(
                "accounts" to listOf(mapOf("user" to localInboundAuthUser, "pass" to localInboundAuthPass))
            )
        } else {
            emptyMap()
        }
        existingInbounds.add(
            mapOf(
                "tag" to "socks-in",
                "listen" to "127.0.0.1",
                "port" to socksPort,
                "protocol" to "socks",
                "settings" to socksSettingsMap,
                "sniffing" to mapOf("enabled" to true, "destOverride" to listOf("http", "tls", "quic"))
            )
        )
        existingInbounds.add(
            mapOf(
                "tag" to "http-in",
                "listen" to "127.0.0.1",
                "port" to httpPort,
                "protocol" to "http",
                "settings" to httpSettingsMap,
                "sniffing" to mapOf("enabled" to true, "destOverride" to listOf("http", "tls"))
            )
        )
        root["inbounds"] = existingInbounds

        val existingOutbounds = ((root["outbounds"] as? List<Any?>) ?: emptyList())
            .map { sanitizeCustomJsonNode(it) }
            .toMutableList()
        val outTags = existingOutbounds.mapNotNull { (it as? Map<*, *>)?.get("tag") as? String }.toSet()
        if (bypassLan && "direct" !in outTags) {
            existingOutbounds.add(
                mapOf("tag" to "direct", "protocol" to "freedom", "settings" to emptyMap<String, Any?>())
            )
        }
        if ("blackhole" !in outTags) {
            existingOutbounds.add(
                mapOf("tag" to "blackhole", "protocol" to "blackhole", "settings" to emptyMap<String, Any?>())
            )
        }
        if (enableTunInbound && "dns-out" !in outTags) {
            existingOutbounds.add(
                mapOf("tag" to "dns-out", "protocol" to "dns")
            )
        }
        root["outbounds"] = existingOutbounds

        val routing = LinkedHashMap<String, Any?>(
            (root["routing"] as? Map<String, Any?>) ?: emptyMap()
        )
        routing["domainStrategy"] = "IPIfNonMatch"
        val rawRules = (routing["rules"] as? List<Any?>) ?: emptyList()
        val filterKeys = setOf("domain", "ip", "port", "sourcePort", "protocol", "network", "attrs", "source")
        val existingRules = rawRules.filter { rule ->
            val ruleMap = rule as? Map<*, *> ?: return@filter false
            val inbTags = (ruleMap["inboundTag"] as? List<*>)?.mapNotNull { it?.toString() }.orEmpty()
            if ("http-in" in inbTags) return@filter false
            filterKeys.any { key ->
                val v = ruleMap[key]
                when (v) {
                    is Collection<*> -> v.isNotEmpty()
                    is Map<*, *> -> v.isNotEmpty()
                    is String -> v.isNotBlank()
                    null -> false
                    else -> true
                }
            }
        }
        val hardenedRules = mutableListOf<Any?>()
        if (firewallBlockedDomains.isNotEmpty()) {
            hardenedRules.add(mapOf("type" to "field", "domain" to firewallBlockedDomains, "outboundTag" to "blackhole"))
        }
        if (firewallBlockedIps.isNotEmpty()) {
            hardenedRules.add(mapOf("type" to "field", "ip" to firewallBlockedIps, "outboundTag" to "blackhole"))
        }
        if (enableTunInbound) {
            hardenedRules.add(
                mapOf(
                    "type" to "field",
                    "inboundTag" to listOf("tun-in"),
                    "port" to 53,
                    "outboundTag" to "dns-out"
                )
            )
        }
        hardenedRules.add(
            mapOf(
                "type" to "field",
                "ip" to listOf("127.0.0.0/8", "::1/128", "0.0.0.0/8", "::/128"),
                "outboundTag" to "blackhole"
            )
        )
        hardenedRules.add(
            mapOf(
                "type" to "field",
                "inboundTag" to listOf("http-in"),
                "domain" to FORBIDDEN_LOCAL_DOMAINS,
                "outboundTag" to "blackhole"
            )
        )
        hardenedRules.add(
            mapOf(
                "type" to "field",
                "inboundTag" to listOf("http-in"),
                "ip" to HTTP_IN_FORBIDDEN_CIDRS,
                "outboundTag" to "blackhole"
            )
        )
        if (bypassLan) {
            val lanRule = LinkedHashMap<String, Any?>()
            lanRule["type"] = "field"
            if (enableTunInbound) {
                lanRule["inboundTag"] = listOf("tun-in")
            }
            lanRule["ip"] = PRIVATE_LAN_CIDRS
            lanRule["outboundTag"] = "direct"
            hardenedRules.add(lanRule)
        }
        hardenedRules.addAll(existingRules)
        routing["rules"] = hardenedRules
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
