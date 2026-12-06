package com.aerotunnel.app.data

import java.io.ByteArrayOutputStream
import java.net.URI
import java.util.Base64
import java.util.Locale
import java.util.concurrent.atomic.AtomicLong

object AeroServerParser {

    private val idCounter = AtomicLong(0L)
    private fun nextId(prefix: String): String =
        "${prefix}_${System.currentTimeMillis()}_${idCounter.incrementAndGet()}"

    private val uuidRegex = Regex(
        "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
    )

    private val ALLOWED_XRAY_NETWORKS = setOf("tcp", "raw", "ws", "httpupgrade", "xhttp", "grpc", "kcp")

    private val uriSchemePrefixes = listOf(
        "vmess://", "vless://", "trojan://", "hy2://", "hysteria2://",
        "hysteria://", "ss://", "wireguard://", "wg://", "ssh://"
    )

    fun parseMultiple(raw: String): List<AeroServer> {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return emptyList()

        val sourceText = if (!trimmed.contains("://") &&
            !trimmed.startsWith("{") &&
            !trimmed.contains("[Interface]", ignoreCase = true) &&
            !trimmed.contains("Hostname:", ignoreCase = true) &&
            !trimmed.contains("Host:", ignoreCase = true)
        ) {
            val decoded = decodeBase64Flexible(trimmed.replace("\n", "").replace("\r", ""))
            if (decoded != null && uriSchemePrefixes.any { decoded.contains(it, ignoreCase = true) }) {
                decoded
            } else {
                trimmed
            }
        } else {
            trimmed
        }

        val uriLines = sourceText.lineSequence()
            .map { it.trim() }
            .filter { line -> uriSchemePrefixes.any { line.startsWith(it, ignoreCase = true) } }
            .toList()

        if (uriLines.isNotEmpty()) {
            return uriLines.mapNotNull { parseFromTextOrUri(it) }
        }

        return listOfNotNull(parseFromTextOrUri(sourceText))
    }

    fun parseFromTextOrUri(raw: String): AeroServer? {
        val text = raw.trim()
        if (text.isEmpty()) return null

        if (text.startsWith("{") && text.contains("\"outbounds\"")) {
            return parseRawXrayJson(text)
        }

        val firstLine = text.lineSequence().map { it.trim() }.firstOrNull { it.isNotEmpty() } ?: return null
        return when {
            firstLine.startsWith("vmess://", ignoreCase = true) -> parseVmessUri(firstLine)
            firstLine.startsWith("vless://", ignoreCase = true) -> parseVlessOrTrojanUri(firstLine, "VLESS")
            firstLine.startsWith("trojan://", ignoreCase = true) -> parseVlessOrTrojanUri(firstLine, "TROJAN")
            firstLine.startsWith("hy2://", ignoreCase = true) ||
                firstLine.startsWith("hysteria2://", ignoreCase = true) -> parseHysteria2Uri(firstLine)
            firstLine.startsWith("hysteria://", ignoreCase = true) -> parseHysteria1OrSlowUdpUri(firstLine)
            firstLine.startsWith("ss://", ignoreCase = true) -> parseShadowsocksUri(firstLine)
            firstLine.startsWith("wireguard://", ignoreCase = true) ||
                firstLine.startsWith("wg://", ignoreCase = true) -> parseWireGuardUri(firstLine)
            firstLine.startsWith("ssh://", ignoreCase = true) -> parseSshUri(firstLine)
            text.contains("[Interface]", ignoreCase = true) &&
                text.contains("[Peer]", ignoreCase = true) -> parseWireGuardIni(text)
            text.contains("remote ", ignoreCase = true) &&
                (text.contains("<ca>", ignoreCase = true) || text.contains("dev tun", ignoreCase = true)) ->
                parseOpenVpnConfig(text)
            else -> parseOceanTextBlock(text)
        }
    }

    @Suppress("UNCHECKED_CAST")
    private fun parseRawXrayJson(text: String): AeroServer? {
        val root = runCatching { PureJsonParser(text).parseRootObject() }.getOrNull() ?: return null
        val outbounds = root["outbounds"] as? List<Any?> ?: return null
        if (outbounds.isEmpty()) return null

        var host = "127.0.0.1"
        var port = 443
        var sni = ""
        for (obAny in outbounds) {
            val ob = obAny as? Map<String, Any?> ?: continue
            val proto = (ob["protocol"] as? String).orEmpty().lowercase(Locale.US)
            if (proto in listOf("freedom", "blackhole", "dns")) continue
            val settings = ob["settings"] as? Map<String, Any?>
            val vnext = (settings?.get("vnext") as? List<Any?>)?.firstOrNull() as? Map<String, Any?>
            val servers = (settings?.get("servers") as? List<Any?>)?.firstOrNull() as? Map<String, Any?>
            val addr = (vnext?.get("address") as? String)
                ?: (servers?.get("address") as? String)
                ?: (settings?.get("address") as? String)
            val p = (vnext?.get("port") as? Number)?.toInt()
                ?: (servers?.get("port") as? Number)?.toInt()
                ?: (settings?.get("port") as? Number)?.toInt()
            if (!addr.isNullOrBlank()) host = addr.trim()
            if (p != null && p in 1..65535) port = p
            val stream = ob["streamSettings"] as? Map<String, Any?>
            val tlsSettings = stream?.get("tlsSettings") as? Map<String, Any?>
            val realitySettings = stream?.get("realitySettings") as? Map<String, Any?>
            sni = (tlsSettings?.get("serverName") as? String)
                ?: (realitySettings?.get("serverName") as? String)
                ?: ""
            break
        }
        val remarks = (root["remarks"] as? String)?.trim().orEmpty()
        val displayName = remarks.ifBlank { "Xray JSON • $host" }
        return AeroServer(
            id = nextId("xrayjson"),
            name = displayName,
            host = host,
            port = port,
            recommendedMethod = "SSL",
            flagTopHex = 0xFF00F0FF,
            flagMidHex = 0xFF0578A6,
            flagBotHex = 0xFF5CE614,
            protocol = "XRAY_JSON",
            tls = true,
            sni = sni.ifBlank { host },
            customXrayJson = text
        )
    }

    private fun decodeBase64Flexible(input: String): String? {
        val b64 = input.trim().replace('-', '+').replace('_', '/')
        val padded = when (b64.length % 4) {
            2 -> "$b64=="
            3 -> "$b64="
            else -> b64
        }
        return runCatching {
            String(Base64.getDecoder().decode(padded), Charsets.UTF_8)
        }.getOrNull()
    }

    internal fun percentDecode(input: String): String {
        if (!input.contains('%')) return input
        val out = ByteArrayOutputStream(input.length)
        var i = 0
        while (i < input.length) {
            val ch = input[i]
            if (ch == '%' && i + 2 < input.length) {
                val hi = Character.digit(input[i + 1], 16)
                val lo = Character.digit(input[i + 2], 16)
                if (hi >= 0 && lo >= 0) {
                    out.write((hi shl 4) or lo)
                    i += 3
                    continue
                }
            }
            val utf8 = ch.toString().toByteArray(Charsets.UTF_8)
            out.write(utf8)
            i++
        }
        return String(out.toByteArray(), Charsets.UTF_8)
    }

    private data class ParsedUriParts(
        val userInfo: String,
        val host: String,
        val port: Int,
        val rawQuery: String
    )

    private fun parseAuthorityUriResilient(baseUri: String, defaultPort: Int): ParsedUriParts? {
        val parsed = runCatching { URI(baseUri) }.getOrNull()
        if (parsed != null && !parsed.host.isNullOrBlank()) {
            val host = parsed.host.trim().trim('[', ']')
            val port = (if (parsed.port > 0) parsed.port else defaultPort).coerceIn(1, 65535)
            return ParsedUriParts(
                userInfo = parsed.rawUserInfo?.let { percentDecode(it) }?.trim().orEmpty(),
                host = host,
                port = port,
                rawQuery = parsed.rawQuery.orEmpty()
            )
        }
        // Fallback manual tolerante para contraseñas/claves sin percent-encoding (ej. '/', '+', '|', espacios)
        val afterScheme = baseUri.substringAfter("://", "")
        if (afterScheme.isBlank()) return null
        val beforeQuery = afterScheme.substringBefore("?")
        val rawQuery = afterScheme.substringAfter("?", "")
        val atIdx = beforeQuery.lastIndexOf('@')
        val userInfoRaw = if (atIdx > 0) beforeQuery.substring(0, atIdx) else ""
        val hostPathPart = if (atIdx >= 0) beforeQuery.substring(atIdx + 1) else beforeQuery
        val authority = hostPathPart.substringBefore("/")
        val (host, port) = parseHostPortLiteral(authority, defaultPort)
        if (host.isBlank()) return null
        return ParsedUriParts(
            userInfo = percentDecode(userInfoRaw).trim(),
            host = host,
            port = port,
            rawQuery = rawQuery
        )
    }

    private fun splitUriAndFragment(rawUri: String): Pair<String, String> {
        val hashIdx = rawUri.indexOf('#')
        if (hashIdx < 0) return rawUri to ""
        val base = rawUri.substring(0, hashIdx)
        val rawFrag = rawUri.substring(hashIdx + 1)
        val decodedFrag = percentDecode(rawFrag).trim()
        return base to decodedFrag
    }

    private fun parseHostPortLiteral(spec: String, defaultPort: Int): Pair<String, Int> {
        val clean = spec.trim()
        if (clean.startsWith("[")) {
            val endIdx = clean.indexOf(']')
            if (endIdx > 0) {
                val host = clean.substring(1, endIdx).trim()
                val port = clean.substring(endIdx + 1)
                    .removePrefix(":")
                    .toIntOrNull()
                    ?.coerceIn(1, 65535) ?: defaultPort
                return host to port
            }
        }
        val firstColon = clean.indexOf(':')
        val lastColon = clean.lastIndexOf(':')
        return if (lastColon > 0 && firstColon == lastColon) {
            val host = clean.substring(0, lastColon).trim()
            val port = clean.substring(lastColon + 1).toIntOrNull()?.coerceIn(1, 65535) ?: defaultPort
            host to port
        } else {
            clean to defaultPort
        }
    }

    private fun parseVmessUri(uri: String): AeroServer? {
        val jsonStr = decodeBase64Flexible(uri.substringAfter("://")) ?: return null
        val map = runCatching { PureJsonParser(jsonStr).parseRootObject() }.getOrNull() ?: return null
        val host = (map["add"] as? String)?.trim().orEmpty()
        val uuid = (map["id"] as? String)?.trim().orEmpty()
        if (host.isEmpty() || uuid.isEmpty()) return null

        val port = when (val p = map["port"]) {
            is Number -> p.toInt()
            is String -> p.toIntOrNull() ?: 443
            else -> 443
        }.coerceIn(1, 65535)

        val alterId = when (val a = map["aid"]) {
            is Number -> a.toInt()
            is String -> a.toIntOrNull() ?: 0
            else -> 0
        }

        val rawNet = ((map["net"] as? String) ?: "ws").trim().lowercase(Locale.US).ifBlank { "ws" }
        val normalizedNet = if (rawNet == "splithttp") "xhttp" else rawNet
        val network = normalizedNet.takeIf { it in ALLOWED_XRAY_NETWORKS } ?: "ws"
        val path = ((map["path"] as? String) ?: "/").ifBlank { "/" }
        val tls = ((map["tls"] as? String) ?: "").equals("tls", ignoreCase = true)
        val rawHostHdr = (map["host"] as? String)?.trim().orEmpty()
        val rawSni = (map["sni"] as? String)?.trim().orEmpty()
        val sni = (rawSni.ifBlank { rawHostHdr }.ifBlank { host })
        val alpn = (map["alpn"] as? String)?.trim().orEmpty().ifBlank { "h2,http/1.1" }
        val fp = (map["fp"] as? String)?.trim().orEmpty().ifBlank { "chrome" }
        val name = ((map["ps"] as? String) ?: "VMess • $host").trim().ifBlank { "VMess • $host" }
        val security = ((map["scy"] as? String) ?: "auto").ifBlank { "auto" }

        return AeroServer(
            id = nextId("vmess"),
            name = name,
            host = host,
            port = port,
            recommendedMethod = if (tls) "SSL" else "HTTP",
            flagTopHex = 0xFF00F0FF,
            flagMidHex = 0xFF0578A6,
            flagBotHex = 0xFF089E45,
            protocol = "VMESS",
            uuid = uuid,
            alterId = alterId,
            security = security,
            network = network,
            path = path,
            tls = tls,
            sni = sni,
            allowInsecure = false,
            realityFingerprint = fp,
            alpn = alpn,
            httpHostHeader = rawHostHdr
        )
    }

    private fun parseVlessOrTrojanUri(rawUri: String, protocol: String): AeroServer? {
        val (baseUri, fragName) = splitUriAndFragment(rawUri)
        val parsed = parseAuthorityUriResilient(baseUri, defaultPort = 443) ?: return null
        val host = parsed.host
        val userInfo = parsed.userInfo
        if (host.isEmpty() || userInfo.isEmpty()) return null

        val port = parsed.port
        val queryParams = parseQuery(parsed.rawQuery)
        val rawNet = (queryParams["type"] ?: "tcp").trim().lowercase(Locale.US)
        val normalizedNet = if (rawNet == "splithttp") "xhttp" else rawNet
        val network = normalizedNet.takeIf { it in ALLOWED_XRAY_NETWORKS } ?: "tcp"
        val security = (queryParams["security"] ?: "tls").lowercase(Locale.US)
        val tls = security == "tls" || security == "xtls" || security == "reality"
        val httpHostHeader = queryParams["host"].orEmpty().trim()
        val sni = (queryParams["sni"] ?: queryParams["host"] ?: host).ifBlank { host }
        val path = (queryParams["path"] ?: queryParams["serviceName"] ?: "/").ifBlank { "/" }
        val grpcMode = (queryParams["mode"] ?: "gun").ifBlank { "gun" }
        val alpn = queryParams["alpn"]?.trim().orEmpty().ifBlank { "h2,http/1.1" }
        val spx = queryParams["spx"].orEmpty().trim()
        val name = fragName.ifBlank { "$protocol • $host" }

        return AeroServer(
            id = nextId(protocol.lowercase(Locale.US)),
            name = name,
            host = host,
            port = port,
            recommendedMethod = if (tls) "SSL" else "HTTP",
            flagTopHex = 0xFF00D4FF,
            flagMidHex = 0xFFFFFFFF,
            flagBotHex = 0xFF089E45,
            protocol = protocol,
            password = if (protocol == "TROJAN") userInfo else "",
            uuid = if (protocol == "VLESS") userInfo else "",
            network = network,
            path = path,
            grpcMode = grpcMode,
            tls = tls,
            sni = sni,
            allowInsecure = (queryParams["allowInsecure"] ?: "0") == "1",
            realityPublicKey = queryParams["pbk"].orEmpty(),
            realityShortId = queryParams["sid"].orEmpty(),
            realityFingerprint = (queryParams["fp"] ?: "chrome").ifBlank { "chrome" },
            flow = queryParams["flow"].orEmpty(),
            alpn = alpn,
            httpHostHeader = httpHostHeader,
            realitySpiderX = spx
        )
    }

    private fun normalizePortHoppingUri(rawUri: String): Pair<String, String> {
        val scheme = rawUri.substringBefore("://")
        val afterScheme = rawUri.substringAfter("://")
        val authority = afterScheme.substringBefore("/").substringBefore("?").substringBefore("#")
        val rest = afterScheme.substring(authority.length)
        val hostPart = authority.substringAfterLast("@")
        val userPart = if (authority.contains("@")) authority.substringBeforeLast("@") + "@" else ""
        val portCandidate = hostPart.substringAfterLast(":", "")
        if (portCandidate.contains("-") || portCandidate.contains(",")) {
            val firstPort = Regex("\\d+").find(portCandidate)?.value ?: "443"
            val cleanHost = hostPart.substringBeforeLast(":")
            val normalized = "$scheme://$userPart$cleanHost:$firstPort$rest"
            return normalized to portCandidate
        }
        return rawUri to ""
    }

    private fun parseHysteria2Uri(rawUri: String): AeroServer? {
        val (baseUri, fragName) = splitUriAndFragment(rawUri)
        val (safeUri, inlineHop) = normalizePortHoppingUri(baseUri)
        val parsed = parseAuthorityUriResilient(safeUri, defaultPort = 443) ?: return null
        val host = parsed.host
        if (host.isEmpty()) return null

        val port = parsed.port
        val auth = parsed.userInfo
        val query = parseQuery(parsed.rawQuery)
        val sni = (query["sni"] ?: query["peer"] ?: host).ifBlank { host }
        val obfs = query["obfs"].orEmpty()
        val obfsPwd = (query["obfs-password"] ?: query["obfsParam"]).orEmpty()
        val mport = (query["mport"] ?: inlineHop).orEmpty()
        val insecure = (query["insecure"] ?: "0") == "1"
        val name = fragName.ifBlank { "Hysteria2 • $host" }

        return AeroServer(
            id = nextId("hy2"),
            name = name,
            host = host,
            port = port,
            recommendedMethod = "SSL",
            flagTopHex = 0xFF5CE614,
            flagMidHex = 0xFF00F0FF,
            flagBotHex = 0xFF023E73,
            protocol = "HYSTERIA2",
            password = auth,
            network = "udp",
            tls = true,
            sni = sni,
            allowInsecure = insecure,
            obfsType = obfs,
            obfsPassword = obfsPwd,
            portHopping = mport,
            alpn = query["alpn"] ?: "h3"
        )
    }

    private fun parseHysteria1OrSlowUdpUri(rawUri: String): AeroServer? {
        val (baseUri, fragName) = splitUriAndFragment(rawUri)
        val (safeUri, inlineHop) = normalizePortHoppingUri(baseUri)
        val parsed = parseAuthorityUriResilient(safeUri, defaultPort = 443) ?: return null
        val host = parsed.host
        if (host.isEmpty()) return null

        val port = parsed.port
        val query = parseQuery(parsed.rawQuery)
        val version = query["version"].orEmpty().lowercase(Locale.US)
        val isSlowUdp = version == "slowudp"
        val proto = if (isSlowUdp) "SLOWUDP" else "HYSTERIA1"
        val sni = (query["peer"] ?: query["sni"] ?: host).ifBlank { host }
        val auth = (query["auth"] ?: parsed.userInfo).orEmpty()
        val obfsPwd = (query["obfsParam"] ?: query["obfs-password"]).orEmpty()
        val upMbps = query["upmbps"]?.toIntOrNull() ?: 50
        val downMbps = query["downmbps"]?.toIntOrNull() ?: 100
        val mport = (query["mport"] ?: inlineHop).orEmpty()
        val alpn = (query["alpn"] ?: "h3").ifBlank { "h3" }
        val transportProto = (query["protocol"] ?: "udp").lowercase(Locale.US)
        val name = fragName.ifBlank { "$proto • $host" }

        return AeroServer(
            id = nextId(proto.lowercase(Locale.US)),
            name = name,
            host = host,
            port = port,
            recommendedMethod = "SSH",
            flagTopHex = 0xFF38FFD6,
            flagMidHex = 0xFF0578A6,
            flagBotHex = 0xFF089E45,
            protocol = proto,
            password = auth,
            network = transportProto,
            tls = true,
            sni = sni,
            allowInsecure = (query["insecure"] ?: "0") == "1",
            obfsType = if (obfsPwd.isNotBlank()) "xplus" else "",
            obfsPassword = obfsPwd,
            portHopping = mport,
            upMbps = upMbps,
            downMbps = downMbps,
            alpn = alpn
        )
    }

    private fun parseShadowsocksUri(rawUri: String): AeroServer? {
        val bodyAndFragment = rawUri.substringAfter("://")
        val fragment = bodyAndFragment.substringAfter("#", "").let {
            if (it.isNotEmpty()) percentDecode(it).trim() else ""
        }
        val body = bodyAndFragment.substringBefore("#").substringBefore("?")

        var method = "aes-256-gcm"
        var password = ""
        var host = ""
        var port = 443

        if (body.contains("@")) {
            val userPart = body.substringBeforeLast("@")
            val hostPart = body.substringAfterLast("@")
            val decodedUser = if (userPart.contains(":")) {
                percentDecode(userPart)
            } else {
                decodeBase64Flexible(userPart) ?: percentDecode(userPart)
            }
            method = decodedUser.substringBefore(":", "aes-256-gcm")
            password = decodedUser.substringAfter(":", "")
            val (h, p) = parseHostPortLiteral(hostPart, 443)
            host = h
            port = p
        } else {
            val decodedAll = decodeBase64Flexible(body) ?: return null
            val creds = decodedAll.substringBeforeLast("@")
            val hostPart = decodedAll.substringAfterLast("@", "")
            method = creds.substringBefore(":", "aes-256-gcm")
            password = creds.substringAfter(":", "")
            val (h, p) = parseHostPortLiteral(hostPart, 443)
            host = h
            port = p
        }

        if (host.isBlank() || password.isBlank()) return null
        return AeroServer(
            id = nextId("ss"),
            name = fragment.ifBlank { "SS • $host" },
            host = host,
            port = port,
            recommendedMethod = "SSH",
            flagTopHex = 0xFF00D4FF,
            flagMidHex = 0xFF023E73,
            flagBotHex = 0xFF5CE614,
            protocol = "SHADOWSOCKS",
            password = password,
            security = method,
            tls = false
        )
    }

    private fun parseWireGuardUri(rawUri: String): AeroServer? {
        val (baseUri, fragName) = splitUriAndFragment(rawUri)
        val normalized = baseUri.replaceFirst("wg://", "wireguard://", ignoreCase = true)
        val afterScheme = normalized.substringAfter("://", "")
        val beforeQuery = afterScheme.substringBefore("?")
        val rawQuery = afterScheme.substringAfter("?", "")
        val atIdx = beforeQuery.lastIndexOf('@')
        if (atIdx <= 0) return null
        val privKey = percentDecode(beforeQuery.substring(0, atIdx)).trim()
        val hostAndPort = beforeQuery.substring(atIdx + 1).substringBefore("/")
        val (host, port) = parseHostPortLiteral(hostAndPort, 51820)
        if (host.isEmpty() || privKey.isEmpty()) return null

        val query = parseQuery(rawQuery)
        val pubKey = query["publickey"] ?: query["pub"] ?: ""
        val addr = query["address"] ?: "10.66.66.2/32"
        val reserved = query["reserved"].orEmpty()
        val name = fragName.ifBlank { "WireGuard • $host" }

        return AeroServer(
            id = nextId("wg"),
            name = name,
            host = host,
            port = port,
            recommendedMethod = "SSH",
            flagTopHex = 0xFF089E45,
            flagMidHex = 0xFFFFFFFF,
            flagBotHex = 0xFF023E73,
            protocol = "WIREGUARD",
            network = "udp",
            wgPrivateKey = privKey,
            wgPublicKey = pubKey,
            wgAddress = addr,
            flow = reserved,
            tls = false
        )
    }

    private fun parseWireGuardIni(text: String): AeroServer? {
        var privKey = ""
        var pubKey = ""
        var address = "10.66.66.2/32"
        var endpoint = ""

        text.lines().forEach { rawLine ->
            val line = rawLine.trim()
            if (!line.contains("=")) return@forEach
            val key = line.substringBefore("=").trim().lowercase(Locale.US)
            val value = line.substringAfter("=").trim()
            when (key) {
                "privatekey" -> privKey = value
                "publickey" -> pubKey = value
                "address" -> address = value.substringBefore(",").trim()
                "endpoint" -> endpoint = value
            }
        }
        val (host, port) = parseHostPortLiteral(endpoint, 51820)
        if (host.isEmpty() || privKey.isEmpty() || pubKey.isEmpty()) return null

        return AeroServer(
            id = nextId("wg"),
            name = "WireGuard • $host",
            host = host,
            port = port,
            recommendedMethod = "SSH",
            flagTopHex = 0xFF089E45,
            flagMidHex = 0xFFFFFFFF,
            flagBotHex = 0xFF023E73,
            protocol = "WIREGUARD",
            wgPrivateKey = privKey,
            wgPublicKey = pubKey,
            wgAddress = address,
            tls = false
        )
    }

    private fun parseOpenVpnConfig(text: String): AeroServer? {
        val remoteLine = text.lines().firstOrNull { it.trim().startsWith("remote ", ignoreCase = true) }?.trim()
            ?: return null
        val parts = remoteLine.split(Regex("\\s+"))
        val host = parts.getOrNull(1)?.trim().orEmpty()
        val port = parts.getOrNull(2)?.toIntOrNull()?.coerceIn(1, 65535) ?: 1194
        if (host.isEmpty()) return null
        val isTcp = text.contains("proto tcp", ignoreCase = true)

        return AeroServer(
            id = nextId("ovpn"),
            name = "OpenVPN • $host",
            host = host,
            port = port,
            recommendedMethod = if (isTcp) "SSL" else "SSH",
            flagTopHex = 0xFFFF9800,
            flagMidHex = 0xFFFFFFFF,
            flagBotHex = 0xFF023E73,
            protocol = "OPENVPN",
            network = if (isTcp) "tcp" else "udp",
            tls = isTcp,
            ovpnConfig = text
        )
    }

    private fun parseSshUri(rawUri: String): AeroServer? {
        val (baseUri, fragName) = splitUriAndFragment(rawUri)
        val parsed = parseAuthorityUriResilient(baseUri, defaultPort = 22) ?: return null
        val host = parsed.host
        if (host.isEmpty()) return null
        val userInfo = parsed.userInfo
        val user = userInfo.substringBefore(":")
        val pass = userInfo.substringAfter(":", "")
        val port = parsed.port
        val query = parseQuery(parsed.rawQuery)
        val sni = query["sni"]?.trim().orEmpty().ifBlank { host }
        val proxySpec = query["proxy"]?.trim().orEmpty()
        val proxyHost = proxySpec.substringBefore(":", "").trim()
        val proxyPort = proxySpec.substringAfter(":", "8080").toIntOrNull()?.coerceIn(1, 65535) ?: 8080
        val proxyUser = query["puser"].orEmpty()
        val proxyPass = query["ppass"].orEmpty()
        val comp = query["comp"] == "1" || query["comp"].equals("true", ignoreCase = true)
        val udpgw = query["udpgw"]?.toIntOrNull()?.coerceIn(1, 65535) ?: 7300
        val name = fragName.ifBlank { "SSH • $host" }

        val method = when {
            query["sni"] != null || port == 443 -> "SSL"
            proxyHost.isNotEmpty() || port in listOf(80, 8080, 8880) -> "HTTP"
            else -> "SSH"
        }

        return AeroServer(
            id = nextId("ssh"),
            name = name,
            host = host,
            port = port,
            recommendedMethod = method,
            flagTopHex = 0xFF023E73,
            flagMidHex = 0xFF00F0FF,
            flagBotHex = 0xFF011C38,
            protocol = "SSH",
            username = user,
            password = pass,
            tls = port == 443 || query["sni"] != null,
            sni = sni,
            remoteProxyHost = proxyHost,
            remoteProxyPort = proxyPort,
            remoteProxyUser = proxyUser,
            remoteProxyPass = proxyPass,
            sshCompression = comp,
            udpgwPort = udpgw
        )
    }

    private fun parseOceanTextBlock(text: String): AeroServer? {
        val lines = text.lines().map { it.trim() }.filter { it.isNotEmpty() }

        fun findValueAfter(vararg keys: String): String? {
            for (i in lines.indices) {
                val line = lines[i]
                for (key in keys) {
                    if (line.startsWith(key, ignoreCase = true)) {
                        val inline = line.substringAfter(":", "").trim()
                        if (inline.isNotEmpty() && !inline.equals("Upgrade Network", ignoreCase = true)) {
                            return inline.removePrefix("-").trim()
                        }
                        if (i + 1 < lines.size) {
                            val next = lines[i + 1].removePrefix("-").trim()
                            if (next.isNotEmpty() && !next.contains(":")) {
                                return next
                            }
                        }
                    }
                }
            }
            return null
        }

        val host = findValueAfter("Hostname", "Host", "Server", "IP Host", "IP")?.substringBefore(" ")?.trim().orEmpty()
        if (host.isEmpty()) return null

        val uuid = uuidRegex.find(text)?.value
            ?: findValueAfter("id (UUID)", "UUID").orEmpty()
        val user = findValueAfter("Username", "User", "id (string)").orEmpty()
        val pass = findValueAfter("Password", "Pass").orEmpty()
        val nsDomain = findValueAfter("Nameserver", "NS", "SlowDNS NS").orEmpty()
        val dnsPubKey = findValueAfter("Public Key", "PubKey", "Key").orEmpty()
        val cipher = findValueAfter("Method", "Cipher", "Encryption").orEmpty()

        val tlsPortsRaw = findValueAfter("Port TLS", "SSL Port", "Port SSL").orEmpty()
        val plainPortsRaw = findValueAfter("Port", "OpenSSH", "Dropbear", "UDP Port").orEmpty()
        val tlsPorts = Regex("\\d+").findAll(tlsPortsRaw).mapNotNull { it.value.toIntOrNull() }.toList()
        val plainPorts = Regex("\\d+").findAll(plainPortsRaw).mapNotNull { it.value.toIntOrNull() }.toList()

        return when {
            uuid.isNotEmpty() -> {
                val alterId = findValueAfter("AlterId", "Alter ID")?.toIntOrNull() ?: 0
                val wsPath = findValueAfter("ws path", "WS Path")
                val httpUpgradePath = findValueAfter("httpupgrade path")
                val grpcService = findValueAfter("grpc serviceName")
                val grpcMode = findValueAfter("grpc mode") ?: "gun"
                val networkLine = findValueAfter("network")?.lowercase(Locale.US).orEmpty()

                val network = when {
                    networkLine.startsWith("httpupgrade") -> "httpupgrade"
                    networkLine.startsWith("grpc") -> "grpc"
                    networkLine.startsWith("ws") -> "ws"
                    !wsPath.isNullOrBlank() -> "ws"
                    !httpUpgradePath.isNullOrBlank() -> "httpupgrade"
                    !grpcService.isNullOrBlank() -> "grpc"
                    else -> "ws"
                }
                val path = when (network) {
                    "httpupgrade" -> httpUpgradePath ?: "/vmess-httpupgrade"
                    "grpc" -> grpcService ?: "vmess-grpc"
                    else -> wsPath ?: "/vmess"
                }
                val useTls = tlsPorts.isNotEmpty() || plainPorts.any { it in listOf(443, 8443, 2053, 2083, 2087, 2096) }
                val chosenPort = when {
                    443 in tlsPorts -> 443
                    tlsPorts.isNotEmpty() -> tlsPorts.first()
                    plainPorts.isNotEmpty() -> plainPorts.first()
                    else -> 443
                }.coerceIn(1, 65535)

                val proto = if (text.contains("vless", ignoreCase = true)) "VLESS" else "VMESS"
                val displayName = user.ifBlank { "$proto • $host" }

                AeroServer(
                    id = nextId(proto.lowercase(Locale.US)),
                    name = displayName,
                    host = host,
                    port = chosenPort,
                    recommendedMethod = if (useTls) "SSL" else "HTTP",
                    flagTopHex = 0xFF00F0FF,
                    flagMidHex = 0xFF0578A6,
                    flagBotHex = 0xFF089E45,
                    protocol = proto,
                    uuid = uuid,
                    alterId = alterId,
                    security = "auto",
                    network = network,
                    path = path,
                    grpcMode = grpcMode,
                    tls = useTls,
                    sni = host,
                    allowInsecure = false
                )
            }
            cipher.isNotEmpty() && pass.isNotEmpty() -> {
                val chosenPort = (tlsPorts.firstOrNull() ?: plainPorts.firstOrNull() ?: 443).coerceIn(1, 65535)
                AeroServer(
                    id = nextId("ss"),
                    name = "SS • $host",
                    host = host,
                    port = chosenPort,
                    recommendedMethod = "SSH",
                    protocol = "SHADOWSOCKS",
                    password = pass,
                    security = cipher,
                    tls = false
                )
            }
            nsDomain.isNotEmpty() -> {
                AeroServer(
                    id = nextId("slowdns"),
                    name = "SlowDNS • $host",
                    host = host,
                    port = 53,
                    recommendedMethod = "SSH",
                    protocol = "SSH_SLOWDNS",
                    username = user,
                    password = pass,
                    nsDomain = nsDomain,
                    dnsPublicKey = dnsPubKey,
                    tls = false
                )
            }
            user.isNotEmpty() || pass.isNotEmpty() -> {
                val chosenPort = when {
                    443 in tlsPorts -> 443
                    tlsPorts.isNotEmpty() -> tlsPorts.first()
                    22 in plainPorts -> 22
                    plainPorts.isNotEmpty() -> plainPorts.first()
                    else -> 22
                }.coerceIn(1, 65535)
                val proto = when {
                    text.contains("noobzvpn", ignoreCase = true) -> "NOOBZVPN"
                    text.contains("udp custom", ignoreCase = true) -> "SSH_UDP"
                    text.contains("websocket", ignoreCase = true) || chosenPort in listOf(80, 8080, 8880) -> "SSH_WS"
                    text.contains("stunnel", ignoreCase = true) || chosenPort == 443 -> "SSH_STUNNEL"
                    else -> "SSH"
                }
                val method = when (proto) {
                    "SSH_STUNNEL" -> "SSL"
                    "SSH_WS", "NOOBZVPN" -> "HTTP"
                    else -> if (chosenPort == 443) "SSL" else "SSH"
                }
                AeroServer(
                    id = nextId(proto.lowercase(Locale.US)),
                    name = "$proto • $host",
                    host = host,
                    port = chosenPort,
                    recommendedMethod = method,
                    flagTopHex = 0xFF023E73,
                    flagMidHex = 0xFF00F0FF,
                    flagBotHex = 0xFF011C38,
                    protocol = proto,
                    username = user,
                    password = pass,
                    tls = chosenPort == 443,
                    sni = host
                )
            }
            else -> null
        }
    }

    private fun parseQuery(query: String): Map<String, String> {
        if (query.isBlank()) return emptyMap()
        return query.split("&").mapNotNull { pair ->
            val idx = pair.indexOf('=')
            if (idx <= 0) return@mapNotNull null
            val k = percentDecode(pair.substring(0, idx))
            val v = percentDecode(pair.substring(idx + 1))
            k to v
        }.toMap()
    }
}
