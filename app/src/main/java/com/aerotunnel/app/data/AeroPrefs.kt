package com.aerotunnel.app.data

import android.content.Context
import com.aerotunnel.app.vpn.SshHostKeyStore
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.MessageDigest
import java.security.SecureRandom
import java.time.LocalDate
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

enum class FirewallRuleType {
    APP,
    DOMAIN,
    IP_CIDR
}

data class FirewallRule(
    val id: String,
    val type: FirewallRuleType,
    val value: String,
    val enabled: Boolean = true,
    val note: String = ""
)

data class AeroProfile(
    val serverIndex: Int,
    val tunnelMethod: String,
    val ecosystem: String,
    val payload: String,
    val autoReconnect: Boolean = true,
    val customDns: Boolean = true,
    val udpForwarding: Boolean = true,
    val wakeLock: Boolean = false,
    val dnsPrimary: String = "1.1.1.1",
    val dnsSecondary: String = "1.0.0.1",
    val sniHost: String = "cdn.aerotunnel.net",
    val proxyPort: Int = 8080,
    val isLocked: Boolean = false,
    val authorNote: String = "",
    val connectionMode: String = "SSH_DIRECT",
    val remoteProxyHost: String = "",
    val remoteProxyPort: Int = 8080,
    val remoteProxyUser: String = "",
    val remoteProxyPass: String = "",
    val enablePayload: Boolean = true,
    val enableSslSni: Boolean = false,
    val enableRemoteProxy: Boolean = false,
    val enableTlsFragment: Boolean = false,
    val enableIpv6: Boolean = false,
    val bypassLan: Boolean = true,
    val mtu: Int = 1400,
    val dnsMode: String = "UDP",
    val splitTunnelMode: String = "ALL",
    val splitTunnelPackages: List<String> = emptyList(),
    val enablePacketInspector: Boolean = true,
    val enableFirewall: Boolean = false,
    val enableAdBlocklist: Boolean = false,
    val recordPcap: Boolean = false,
    val pcapOverIpEnabled: Boolean = false,
    val pcapOverIpPort: Int = 1234,
    val lockPayload: Boolean = false,
    val lockServer: Boolean = false,
    val lockProxy: Boolean = false,
    val lockSni: Boolean = false,
    val expiryDate: String = "",
    val embeddedServer: AeroServer? = null
) {
    fun hasAnyLock(): Boolean = isLocked || lockPayload || lockServer || lockProxy || lockSni

    fun isExpired(todayIso: String = LocalDate.now().toString()): Boolean {
        val cleanExp = expiryDate.trim()
        if (cleanExp.isEmpty()) return false
        if (!DATE_ISO_REGEX.matches(cleanExp)) return false
        val cleanToday = todayIso.trim()
        if (!DATE_ISO_REGEX.matches(cleanToday)) return false
        return cleanToday > cleanExp
    }

    fun toArgJson(encryptIfLocked: Boolean = true): String {
        val plainJson = buildString {
            append("{\n")
            append("  \"app\": \"AERO_TUNNEL_PRO\",\n")
            append("  \"version\": 5,\n")
            append("  \"serverIndex\": ").append(serverIndex).append(",\n")
            append("  \"tunnelMethod\": \"").append(escapeJsonString(tunnelMethod)).append("\",\n")
            append("  \"ecosystem\": \"").append(escapeJsonString(ecosystem)).append("\",\n")
            append("  \"payload\": \"").append(escapeJsonString(payload)).append("\",\n")
            append("  \"autoReconnect\": ").append(autoReconnect).append(",\n")
            append("  \"customDns\": ").append(customDns).append(",\n")
            append("  \"udpForwarding\": ").append(udpForwarding).append(",\n")
            append("  \"wakeLock\": ").append(wakeLock).append(",\n")
            append("  \"dnsPrimary\": \"").append(escapeJsonString(dnsPrimary)).append("\",\n")
            append("  \"dnsSecondary\": \"").append(escapeJsonString(dnsSecondary)).append("\",\n")
            append("  \"sniHost\": \"").append(escapeJsonString(sniHost)).append("\",\n")
            append("  \"proxyPort\": ").append(proxyPort).append(",\n")
            append("  \"isLocked\": ").append(isLocked).append(",\n")
            append("  \"authorNote\": \"").append(escapeJsonString(authorNote)).append("\",\n")
            append("  \"connectionMode\": \"").append(escapeJsonString(connectionMode)).append("\",\n")
            append("  \"remoteProxyHost\": \"").append(escapeJsonString(remoteProxyHost)).append("\",\n")
            append("  \"remoteProxyPort\": ").append(remoteProxyPort).append(",\n")
            append("  \"remoteProxyUser\": \"").append(escapeJsonString(remoteProxyUser)).append("\",\n")
            append("  \"remoteProxyPass\": \"").append(escapeJsonString(remoteProxyPass)).append("\",\n")
            append("  \"enablePayload\": ").append(enablePayload).append(",\n")
            append("  \"enableSslSni\": ").append(enableSslSni).append(",\n")
            append("  \"enableRemoteProxy\": ").append(enableRemoteProxy).append(",\n")
            append("  \"enableTlsFragment\": ").append(enableTlsFragment).append(",\n")
            append("  \"enableIpv6\": ").append(enableIpv6).append(",\n")
            append("  \"bypassLan\": ").append(bypassLan).append(",\n")
            append("  \"mtu\": ").append(mtu).append(",\n")
            append("  \"dnsMode\": \"").append(escapeJsonString(dnsMode)).append("\",\n")
            append("  \"splitTunnelMode\": \"").append(escapeJsonString(splitTunnelMode)).append("\",\n")
            append("  \"splitTunnelPackages\": [")
            splitTunnelPackages.forEachIndexed { idx, pkg ->
                if (idx > 0) append(", ")
                append("\"").append(escapeJsonString(pkg)).append("\"")
            }
            append("],\n")
            append("  \"enablePacketInspector\": ").append(enablePacketInspector).append(",\n")
            append("  \"enableFirewall\": ").append(enableFirewall).append(",\n")
            append("  \"enableAdBlocklist\": ").append(enableAdBlocklist).append(",\n")
            append("  \"recordPcap\": ").append(recordPcap).append(",\n")
            append("  \"pcapOverIpEnabled\": ").append(pcapOverIpEnabled).append(",\n")
            append("  \"pcapOverIpPort\": ").append(pcapOverIpPort).append(",\n")
            append("  \"lockPayload\": ").append(lockPayload).append(",\n")
            append("  \"lockServer\": ").append(lockServer).append(",\n")
            append("  \"lockProxy\": ").append(lockProxy).append(",\n")
            append("  \"lockSni\": ").append(lockSni).append(",\n")
            append("  \"expiryDate\": \"").append(escapeJsonString(expiryDate)).append("\"")
            if (embeddedServer != null) {
                append(",\n  \"embeddedServer\": ").append(serverToJsonString(embeddedServer))
            }
            append("\n}")
        }
        return if (encryptIfLocked && hasAnyLock()) {
            LOCKED_PREFIX_V5 + encryptAesGcm(plainJson.toByteArray(Charsets.UTF_8))
        } else {
            plainJson
        }
    }

    companion object {
        private const val LOCKED_PREFIX_V4 = "AERO_LOCKED_V4:"
        private const val LOCKED_PREFIX_V5 = "AERO_LOCKED_V5:"
        private val LOCK_KEY_V4 = "AeroTunnelPro-Evozi-2026-Key".toByteArray(Charsets.UTF_8)
        private const val LOCK_SEED_V5 = "AeroTunnelPro-Evozi-Custom-AES256GCM-2026-SATA"
        private const val GCM_IV_LEN = 12
        private const val GCM_TAG_BITS = 128
        private val DATE_ISO_REGEX = Regex("\\d{4}-\\d{2}-\\d{2}")
        private const val DEFAULT_PAYLOAD =
            "CONNECT [host_port] HTTP/1.1[crlf]\nHost: cdn.aerotunnel.net[crlf]"

        private fun aesKeyV5(): SecretKeySpec {
            val digest = MessageDigest.getInstance("SHA-256").digest(LOCK_SEED_V5.toByteArray(Charsets.UTF_8))
            return SecretKeySpec(digest, "AES")
        }

        private fun encryptAesGcm(plainBytes: ByteArray): String {
            val iv = ByteArray(GCM_IV_LEN)
            SecureRandom().nextBytes(iv)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, aesKeyV5(), GCMParameterSpec(GCM_TAG_BITS, iv))
            val encrypted = cipher.doFinal(plainBytes)
            val combined = ByteArray(iv.size + encrypted.size)
            System.arraycopy(iv, 0, combined, 0, iv.size)
            System.arraycopy(encrypted, 0, combined, iv.size, encrypted.size)
            return Base64.getEncoder().encodeToString(combined)
        }

        private fun decryptAesGcm(encoded: String): String {
            val combined = Base64.getDecoder().decode(encoded.trim())
            require(combined.size > GCM_IV_LEN) { "Invalid V5 ciphertext" }
            val iv = combined.copyOfRange(0, GCM_IV_LEN)
            val cipherBytes = combined.copyOfRange(GCM_IV_LEN, combined.size)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, aesKeyV5(), GCMParameterSpec(GCM_TAG_BITS, iv))
            return String(cipher.doFinal(cipherBytes), Charsets.UTF_8)
        }

        private fun xorBytesV4(data: ByteArray): ByteArray = ByteArray(data.size) { i ->
            (data[i].toInt() xor LOCK_KEY_V4[i % LOCK_KEY_V4.size].toInt()).toByte()
        }

        fun fromArgJson(raw: String): AeroProfile? = runCatching {
            val trimmed = raw.trim()
            val jsonSource = when {
                trimmed.startsWith(LOCKED_PREFIX_V5) -> {
                    decryptAesGcm(trimmed.removePrefix(LOCKED_PREFIX_V5))
                }
                trimmed.startsWith(LOCKED_PREFIX_V4) -> {
                    val payloadB64 = trimmed.removePrefix(LOCKED_PREFIX_V4).trim()
                    val decoded = Base64.getDecoder().decode(payloadB64)
                    String(xorBytesV4(decoded), Charsets.UTF_8)
                }
                else -> trimmed
            }

            val map = PureJsonParser(jsonSource).parseRootObject() ?: return@runCatching null
            val isAeroArg = (map["app"] as? String) == "AERO_TUNNEL_PRO" ||
                map.containsKey("tunnelMethod") ||
                map.containsKey("ecosystem") ||
                map.containsKey("payload") ||
                map.containsKey("connectionMode")
            if (!isAeroArg) return@runCatching null

            fun optString(m: Map<String, Any?>, key: String, fallback: String): String =
                (m[key] as? String) ?: fallback

            fun optInt(m: Map<String, Any?>, key: String, fallback: Int): Int = when (val v = m[key]) {
                is Number -> v.toInt()
                is String -> v.toIntOrNull() ?: fallback
                else -> fallback
            }

            fun optLong(m: Map<String, Any?>, key: String, fallback: Long): Long = when (val v = m[key]) {
                is Number -> v.toLong()
                is String -> v.toLongOrNull() ?: fallback
                else -> fallback
            }

            fun optBoolean(m: Map<String, Any?>, key: String, fallback: Boolean): Boolean = when (val v = m[key]) {
                is Boolean -> v
                is String -> v.equals("true", ignoreCase = true)
                else -> fallback
            }

            @Suppress("UNCHECKED_CAST")
            val pkgsRaw = (map["splitTunnelPackages"] as? List<Any?>)
                ?.mapNotNull { (it as? String)?.trim()?.takeIf { s -> s.isNotEmpty() } }
                ?: emptyList()

            @Suppress("UNCHECKED_CAST")
            val embeddedMap = map["embeddedServer"] as? Map<String, Any?>
            val parsedServer = embeddedMap?.let { srvMap ->
                val srvHost = optString(srvMap, "host", "")
                val srvName = optString(srvMap, "name", "")
                if (srvHost.isBlank() && srvName.isBlank()) {
                    null
                } else {
                    AeroServer(
                        id = optString(srvMap, "id", "arg_${System.currentTimeMillis()}"),
                        name = srvName.ifBlank { srvHost },
                        host = srvHost,
                        port = optInt(srvMap, "port", 443).coerceIn(1, 65535),
                        recommendedMethod = optString(srvMap, "recommendedMethod", "SSL"),
                        flagTopHex = optLong(srvMap, "flagTopHex", 0xFF00D4FF),
                        flagMidHex = optLong(srvMap, "flagMidHex", 0xFFFFFFFF),
                        flagBotHex = optLong(srvMap, "flagBotHex", 0xFF089E45),
                        protocol = optString(srvMap, "protocol", "DIRECT"),
                        username = optString(srvMap, "username", ""),
                        password = optString(srvMap, "password", ""),
                        uuid = optString(srvMap, "uuid", ""),
                        alterId = optInt(srvMap, "alterId", 0),
                        security = optString(srvMap, "security", "auto"),
                        network = optString(srvMap, "network", "ws"),
                        path = optString(srvMap, "path", "/vmess"),
                        grpcMode = optString(srvMap, "grpcMode", "gun"),
                        tls = optBoolean(srvMap, "tls", true),
                        sni = optString(srvMap, "sni", ""),
                        allowInsecure = optBoolean(srvMap, "allowInsecure", false),
                        wgPrivateKey = optString(srvMap, "wgPrivateKey", ""),
                        wgPublicKey = optString(srvMap, "wgPublicKey", ""),
                        wgAddress = optString(srvMap, "wgAddress", "10.66.66.2/32"),
                        nsDomain = optString(srvMap, "nsDomain", ""),
                        dnsPublicKey = optString(srvMap, "dnsPublicKey", ""),
                        ovpnConfig = optString(srvMap, "ovpnConfig", ""),
                        realityPublicKey = optString(srvMap, "realityPublicKey", ""),
                        realityShortId = optString(srvMap, "realityShortId", ""),
                        realityFingerprint = optString(srvMap, "realityFingerprint", "chrome"),
                        flow = optString(srvMap, "flow", ""),
                        obfsType = optString(srvMap, "obfsType", ""),
                        obfsPassword = optString(srvMap, "obfsPassword", ""),
                        portHopping = optString(srvMap, "portHopping", ""),
                        upMbps = optInt(srvMap, "upMbps", 100),
                        downMbps = optInt(srvMap, "downMbps", 100),
                        alpn = optString(srvMap, "alpn", "h3"),
                        remoteProxyHost = optString(srvMap, "remoteProxyHost", ""),
                        remoteProxyPort = optInt(srvMap, "remoteProxyPort", 8080).coerceIn(1, 65535),
                        remoteProxyUser = optString(srvMap, "remoteProxyUser", ""),
                        remoteProxyPass = optString(srvMap, "remoteProxyPass", ""),
                        sshPrivateKey = optString(srvMap, "sshPrivateKey", ""),
                        sshCompression = optBoolean(srvMap, "sshCompression", false),
                        udpgwPort = optInt(srvMap, "udpgwPort", 7300).coerceIn(1, 65535),
                        httpHostHeader = optString(srvMap, "httpHostHeader", ""),
                        realitySpiderX = optString(srvMap, "realitySpiderX", ""),
                        muxEnabled = optBoolean(srvMap, "muxEnabled", false),
                        muxConcurrency = optInt(srvMap, "muxConcurrency", 8).coerceIn(1, 128),
                        customXrayJson = optString(srvMap, "customXrayJson", ""),
                        slowDnsResolver = optString(srvMap, "slowDnsResolver", "1.1.1.1")
                    )
                }
            }

            AeroProfile(
                serverIndex = optInt(map, "serverIndex", 0),
                tunnelMethod = optString(map, "tunnelMethod", "SSH"),
                ecosystem = optString(map, "ecosystem", "SSH"),
                payload = optString(map, "payload", DEFAULT_PAYLOAD),
                autoReconnect = optBoolean(map, "autoReconnect", true),
                customDns = optBoolean(map, "customDns", true),
                udpForwarding = optBoolean(map, "udpForwarding", true),
                wakeLock = optBoolean(map, "wakeLock", false),
                dnsPrimary = optString(map, "dnsPrimary", "1.1.1.1").ifBlank { "1.1.1.1" },
                dnsSecondary = optString(map, "dnsSecondary", "1.0.0.1").ifBlank { "1.0.0.1" },
                sniHost = optString(map, "sniHost", "cdn.aerotunnel.net").ifBlank { "cdn.aerotunnel.net" },
                proxyPort = optInt(map, "proxyPort", 8080).coerceIn(1, 65535),
                isLocked = optBoolean(map, "isLocked", false),
                authorNote = optString(map, "authorNote", ""),
                connectionMode = optString(map, "connectionMode", "SSH_DIRECT"),
                remoteProxyHost = optString(map, "remoteProxyHost", ""),
                remoteProxyPort = optInt(map, "remoteProxyPort", 8080).coerceIn(1, 65535),
                remoteProxyUser = optString(map, "remoteProxyUser", ""),
                remoteProxyPass = optString(map, "remoteProxyPass", ""),
                enablePayload = optBoolean(map, "enablePayload", true),
                enableSslSni = optBoolean(map, "enableSslSni", false),
                enableRemoteProxy = optBoolean(map, "enableRemoteProxy", false),
                enableTlsFragment = optBoolean(map, "enableTlsFragment", false),
                enableIpv6 = optBoolean(map, "enableIpv6", false),
                bypassLan = optBoolean(map, "bypassLan", true),
                mtu = optInt(map, "mtu", 1400).coerceIn(1200, 1500),
                dnsMode = optString(map, "dnsMode", "UDP").ifBlank { "UDP" },
                splitTunnelMode = optString(map, "splitTunnelMode", "ALL").ifBlank { "ALL" },
                splitTunnelPackages = pkgsRaw,
                enablePacketInspector = optBoolean(map, "enablePacketInspector", true),
                enableFirewall = optBoolean(map, "enableFirewall", false),
                enableAdBlocklist = optBoolean(map, "enableAdBlocklist", false),
                recordPcap = optBoolean(map, "recordPcap", false),
                pcapOverIpEnabled = optBoolean(map, "pcapOverIpEnabled", false),
                pcapOverIpPort = optInt(map, "pcapOverIpPort", 1234).coerceIn(1024, 65535),
                lockPayload = optBoolean(map, "lockPayload", false),
                lockServer = optBoolean(map, "lockServer", false),
                lockProxy = optBoolean(map, "lockProxy", false),
                lockSni = optBoolean(map, "lockSni", false),
                expiryDate = optString(map, "expiryDate", ""),
                embeddedServer = parsedServer?.takeIf { it.id !in AeroServerRepository.DEMO_SERVER_IDS }
            )
        }.getOrNull()

        private fun serverToJsonString(srv: AeroServer): String = buildString {
            append("{")
            append("\"id\":\"").append(escapeJsonString(srv.id)).append("\",")
            append("\"name\":\"").append(escapeJsonString(srv.name)).append("\",")
            append("\"host\":\"").append(escapeJsonString(srv.host)).append("\",")
            append("\"port\":").append(srv.port).append(",")
            append("\"recommendedMethod\":\"").append(escapeJsonString(srv.recommendedMethod)).append("\",")
            append("\"flagTopHex\":").append(srv.flagTopHex).append(",")
            append("\"flagMidHex\":").append(srv.flagMidHex).append(",")
            append("\"flagBotHex\":").append(srv.flagBotHex).append(",")
            append("\"protocol\":\"").append(escapeJsonString(srv.protocol)).append("\",")
            append("\"username\":\"").append(escapeJsonString(srv.username)).append("\",")
            append("\"password\":\"").append(escapeJsonString(srv.password)).append("\",")
            append("\"uuid\":\"").append(escapeJsonString(srv.uuid)).append("\",")
            append("\"alterId\":").append(srv.alterId).append(",")
            append("\"security\":\"").append(escapeJsonString(srv.security)).append("\",")
            append("\"network\":\"").append(escapeJsonString(srv.network)).append("\",")
            append("\"path\":\"").append(escapeJsonString(srv.path)).append("\",")
            append("\"grpcMode\":\"").append(escapeJsonString(srv.grpcMode)).append("\",")
            append("\"tls\":").append(srv.tls).append(",")
            append("\"sni\":\"").append(escapeJsonString(srv.sni)).append("\",")
            append("\"allowInsecure\":").append(srv.allowInsecure).append(",")
            append("\"wgPrivateKey\":\"").append(escapeJsonString(srv.wgPrivateKey)).append("\",")
            append("\"wgPublicKey\":\"").append(escapeJsonString(srv.wgPublicKey)).append("\",")
            append("\"wgAddress\":\"").append(escapeJsonString(srv.wgAddress)).append("\",")
            append("\"nsDomain\":\"").append(escapeJsonString(srv.nsDomain)).append("\",")
            append("\"dnsPublicKey\":\"").append(escapeJsonString(srv.dnsPublicKey)).append("\",")
            append("\"ovpnConfig\":\"").append(escapeJsonString(srv.ovpnConfig)).append("\",")
            append("\"realityPublicKey\":\"").append(escapeJsonString(srv.realityPublicKey)).append("\",")
            append("\"realityShortId\":\"").append(escapeJsonString(srv.realityShortId)).append("\",")
            append("\"realityFingerprint\":\"").append(escapeJsonString(srv.realityFingerprint)).append("\",")
            append("\"flow\":\"").append(escapeJsonString(srv.flow)).append("\",")
            append("\"obfsType\":\"").append(escapeJsonString(srv.obfsType)).append("\",")
            append("\"obfsPassword\":\"").append(escapeJsonString(srv.obfsPassword)).append("\",")
            append("\"portHopping\":\"").append(escapeJsonString(srv.portHopping)).append("\",")
            append("\"upMbps\":").append(srv.upMbps).append(",")
            append("\"downMbps\":").append(srv.downMbps).append(",")
            append("\"alpn\":\"").append(escapeJsonString(srv.alpn)).append("\",")
            append("\"remoteProxyHost\":\"").append(escapeJsonString(srv.remoteProxyHost)).append("\",")
            append("\"remoteProxyPort\":").append(srv.remoteProxyPort).append(",")
            append("\"remoteProxyUser\":\"").append(escapeJsonString(srv.remoteProxyUser)).append("\",")
            append("\"remoteProxyPass\":\"").append(escapeJsonString(srv.remoteProxyPass)).append("\",")
            append("\"sshPrivateKey\":\"").append(escapeJsonString(srv.sshPrivateKey)).append("\",")
            append("\"sshCompression\":").append(srv.sshCompression).append(",")
            append("\"udpgwPort\":").append(srv.udpgwPort).append(",")
            append("\"httpHostHeader\":\"").append(escapeJsonString(srv.httpHostHeader)).append("\",")
            append("\"realitySpiderX\":\"").append(escapeJsonString(srv.realitySpiderX)).append("\",")
            append("\"muxEnabled\":").append(srv.muxEnabled).append(",")
            append("\"muxConcurrency\":").append(srv.muxConcurrency).append(",")
            append("\"customXrayJson\":\"").append(escapeJsonString(srv.customXrayJson)).append("\",")
            append("\"slowDnsResolver\":\"").append(escapeJsonString(srv.slowDnsResolver)).append("\"")
            append("}")
        }

        internal fun escapeJsonString(value: String): String = buildString(value.length) {
            for (ch in value) {
                when (ch) {
                    '\\' -> append("\\\\")
                    '"' -> append("\\\"")
                    '\n' -> append("\\n")
                    '\r' -> append("\\r")
                    '\t' -> append("\\t")
                    '\b' -> append("\\b")
                    '\u000C' -> append("\\f")
                    else -> {
                        if (ch.code < 0x20) {
                            append("\\u")
                            append(ch.code.toString(16).padStart(4, '0'))
                        } else {
                            append(ch)
                        }
                    }
                }
            }
        }
    }
}

internal class PureJsonParser(private val src: String) {
    private var pos = 0
    private var depth = 0

    companion object {
        private const val MAX_JSON_DEPTH = 64
    }

    fun parseRootObject(): Map<String, Any?>? {
        skipWhitespace()
        if (pos >= src.length || src[pos] != '{') return null
        val obj = parseObject() ?: return null
        skipWhitespace()
        return if (pos == src.length) obj else null
    }

    private fun parseValue(): Any? {
        skipWhitespace()
        if (pos >= src.length) error("Unexpected EOF")
        return when (val c = src[pos]) {
            '{' -> parseObject() ?: error("Invalid object")
            '[' -> parseArray()
            '"' -> parseString()
            't', 'f' -> parseBoolean()
            'n' -> parseNull()
            '-', in '0'..'9' -> parseNumber()
            else -> error("Unexpected char '$c' at $pos")
        }
    }

    private fun parseObject(): Map<String, Any?>? {
        if (src[pos] != '{') return null
        depth++
        if (depth > MAX_JSON_DEPTH) error("JSON nesting too deep")
        try {
            pos++
            val map = LinkedHashMap<String, Any?>()
            skipWhitespace()
            if (pos < src.length && src[pos] == '}') {
                pos++
                return map
            }
            while (pos < src.length) {
                skipWhitespace()
                if (pos >= src.length || src[pos] != '"') return null
                val key = parseString()
                skipWhitespace()
                if (pos >= src.length || src[pos] != ':') return null
                pos++
                val value = parseValue()
                map[key] = value
                skipWhitespace()
                if (pos >= src.length) return null
                when (src[pos]) {
                    ',' -> pos++
                    '}' -> {
                        pos++
                        return map
                    }
                    else -> return null
                }
            }
            return null
        } finally {
            depth--
        }
    }

    private fun parseArray(): List<Any?> {
        depth++
        if (depth > MAX_JSON_DEPTH) error("JSON nesting too deep")
        try {
            pos++
            val list = ArrayList<Any?>()
            skipWhitespace()
            if (pos < src.length && src[pos] == ']') {
                pos++
                return list
            }
            while (pos < src.length) {
                list.add(parseValue())
                skipWhitespace()
                if (pos >= src.length) error("Unterminated array")
                when (src[pos]) {
                    ',' -> pos++
                    ']' -> {
                        pos++
                        return list
                    }
                    else -> error("Expected ',' or ']' in array at $pos")
                }
            }
            error("Unterminated array")
        } finally {
            depth--
        }
    }

    private fun parseString(): String {
        if (src[pos] != '"') error("Expected '\"'")
        pos++
        val sb = StringBuilder()
        while (pos < src.length) {
            val ch = src[pos++]
            when (ch) {
                '"' -> return sb.toString()
                '\\' -> {
                    if (pos >= src.length) error("Unterminated escape")
                    when (val esc = src[pos++]) {
                        '"', '\\', '/' -> sb.append(esc)
                        'b' -> sb.append('\b')
                        'f' -> sb.append('\u000C')
                        'n' -> sb.append('\n')
                        'r' -> sb.append('\r')
                        't' -> sb.append('\t')
                        'u' -> {
                            if (pos + 4 > src.length) error("Invalid unicode escape")
                            val code = src.substring(pos, pos + 4).toInt(16)
                            sb.append(code.toChar())
                            pos += 4
                        }
                        else -> error("Invalid escape '\\$esc'")
                    }
                }
                else -> sb.append(ch)
            }
        }
        error("Unterminated string")
    }

    private fun parseBoolean(): Boolean {
        return if (src.startsWith("true", pos)) {
            pos += 4
            true
        } else if (src.startsWith("false", pos)) {
            pos += 5
            false
        } else {
            error("Invalid boolean at $pos")
        }
    }

    private fun parseNull(): Any? {
        if (src.startsWith("null", pos)) {
            pos += 4
            return null
        }
        error("Invalid null at $pos")
    }

    private fun parseNumber(): Number {
        val start = pos
        if (src[pos] == '-') pos++
        while (pos < src.length && src[pos].isDigit()) pos++
        var isFloat = false
        if (pos < src.length && src[pos] == '.') {
            isFloat = true
            pos++
            while (pos < src.length && src[pos].isDigit()) pos++
        }
        if (pos < src.length && (src[pos] == 'e' || src[pos] == 'E')) {
            isFloat = true
            pos++
            if (pos < src.length && (src[pos] == '+' || src[pos] == '-')) pos++
            while (pos < src.length && src[pos].isDigit()) pos++
        }
        val token = src.substring(start, pos)
        return if (isFloat) token.toDouble() else token.toLong()
    }

    private fun skipWhitespace() {
        while (pos < src.length && src[pos].isWhitespace()) pos++
    }
}

class AeroPrefs(private val context: Context) : SshHostKeyStore {
    private val prefs = context.getSharedPreferences("aerotunnel_prefs", Context.MODE_PRIVATE)

    @Synchronized
    override fun getFingerprint(hostKeyId: String): String? {
        val raw = prefs.getString("ssh_known_hosts_json", null) ?: return null
        return runCatching {
            val obj = JSONObject(raw)
            obj.optString(hostKeyId, "").takeIf { it.isNotBlank() }
        }.getOrNull()
    }

    @Synchronized
    override fun saveFingerprint(hostKeyId: String, sha256Fingerprint: String) {
        val obj = runCatching {
            val raw = prefs.getString("ssh_known_hosts_json", null)
            if (raw.isNullOrBlank()) JSONObject() else JSONObject(raw)
        }.getOrElse { JSONObject() }
        obj.put(hostKeyId, sha256Fingerprint)
        prefs.edit().putString("ssh_known_hosts_json", obj.toString()).apply()
    }

    @Synchronized
    override fun clearAll() {
        prefs.edit().remove("ssh_known_hosts_json").apply()
    }

    fun resetProfileToDefaults() {
        prefs.edit()
            .remove("is_locked")
            .remove("lock_payload")
            .remove("lock_server")
            .remove("lock_proxy")
            .remove("lock_sni")
            .remove("expiry_date")
            .remove("author_note")
            .remove("payload")
            .remove("remote_proxy_host")
            .remove("remote_proxy_port")
            .remove("remote_proxy_user")
            .remove("remote_proxy_pass")
            .remove("sni_host")
            .apply()
    }

    fun saveProfile(profile: AeroProfile) {
        val pkgArray = JSONArray().apply {
            profile.splitTunnelPackages.forEach { put(it) }
        }
        prefs.edit()
            .putInt("server_index", profile.serverIndex)
            .putString("tunnel_method", profile.tunnelMethod)
            .putString("ecosystem", profile.ecosystem)
            .putString("payload", profile.payload)
            .putBoolean("auto_reconnect", profile.autoReconnect)
            .putBoolean("custom_dns", profile.customDns)
            .putBoolean("udp_forwarding", profile.udpForwarding)
            .putBoolean("wake_lock", profile.wakeLock)
            .putString("dns_primary", profile.dnsPrimary)
            .putString("dns_secondary", profile.dnsSecondary)
            .putString("sni_host", profile.sniHost)
            .putInt("proxy_port", profile.proxyPort)
            .putBoolean("is_locked", profile.isLocked)
            .putString("author_note", profile.authorNote)
            .putString("connection_mode", profile.connectionMode)
            .putString("remote_proxy_host", profile.remoteProxyHost)
            .putInt("remote_proxy_port", profile.remoteProxyPort)
            .putString("remote_proxy_user", profile.remoteProxyUser)
            .putString("remote_proxy_pass", AeroSecretStore.encrypt(profile.remoteProxyPass))
            .putBoolean("enable_payload", profile.enablePayload)
            .putBoolean("enable_ssl_sni", profile.enableSslSni)
            .putBoolean("enable_remote_proxy", profile.enableRemoteProxy)
            .putBoolean("enable_tls_fragment", profile.enableTlsFragment)
            .putBoolean("enable_ipv6", profile.enableIpv6)
            .putBoolean("bypass_lan", profile.bypassLan)
            .putInt("mtu", profile.mtu)
            .putString("dns_mode", profile.dnsMode)
            .putString("split_tunnel_mode", profile.splitTunnelMode)
            .putString("split_tunnel_packages_json", pkgArray.toString())
            .putBoolean("enable_packet_inspector", profile.enablePacketInspector)
            .putBoolean("enable_firewall", profile.enableFirewall)
            .putBoolean("enable_ad_blocklist", profile.enableAdBlocklist)
            .putBoolean("record_pcap", profile.recordPcap)
            .putBoolean("pcap_over_ip_enabled", profile.pcapOverIpEnabled)
            .putInt("pcap_over_ip_port", profile.pcapOverIpPort)
            .putBoolean("lock_payload", profile.lockPayload)
            .putBoolean("lock_server", profile.lockServer)
            .putBoolean("lock_proxy", profile.lockProxy)
            .putBoolean("lock_sni", profile.lockSni)
            .putString("expiry_date", profile.expiryDate)
            .apply()
    }

    fun loadProfile(): AeroProfile {
        val pkgs = runCatching {
            val rawArr = prefs.getString("split_tunnel_packages_json", "[]") ?: "[]"
            val arr = JSONArray(rawArr)
            buildList {
                for (i in 0 until arr.length()) {
                    val v = arr.optString(i).trim()
                    if (v.isNotEmpty()) add(v)
                }
            }
        }.getOrDefault(emptyList())

        return AeroProfile(
            serverIndex = prefs.getInt("server_index", 0),
            tunnelMethod = prefs.getString("tunnel_method", "SSH") ?: "SSH",
            ecosystem = prefs.getString("ecosystem", "SSH") ?: "SSH",
            payload = prefs.getString(
                "payload",
                "CONNECT [host_port] HTTP/1.1[crlf]\n" +
                    "Host: cdn.aerotunnel.net[crlf]\n" +
                    "X-Online-Host: cdn.aerotunnel.net[crlf]\n" +
                    "Connection: Keep-Alive[crlf][crlf]"
            ) ?: "CONNECT [host_port] HTTP/1.1[crlf]",
            autoReconnect = prefs.getBoolean("auto_reconnect", true),
            customDns = prefs.getBoolean("custom_dns", true),
            udpForwarding = prefs.getBoolean("udp_forwarding", true),
            wakeLock = prefs.getBoolean("wake_lock", false),
            dnsPrimary = prefs.getString("dns_primary", "1.1.1.1") ?: "1.1.1.1",
            dnsSecondary = prefs.getString("dns_secondary", "1.0.0.1") ?: "1.0.0.1",
            sniHost = prefs.getString("sni_host", "cdn.aerotunnel.net") ?: "cdn.aerotunnel.net",
            proxyPort = prefs.getInt("proxy_port", 8080).coerceIn(1, 65535),
            isLocked = prefs.getBoolean("is_locked", false),
            authorNote = prefs.getString("author_note", "") ?: "",
            connectionMode = prefs.getString("connection_mode", "SSH_DIRECT") ?: "SSH_DIRECT",
            remoteProxyHost = prefs.getString("remote_proxy_host", "") ?: "",
            remoteProxyPort = prefs.getInt("remote_proxy_port", 8080).coerceIn(1, 65535),
            remoteProxyUser = prefs.getString("remote_proxy_user", "") ?: "",
            remoteProxyPass = AeroSecretStore.decrypt(prefs.getString("remote_proxy_pass", "") ?: ""),
            enablePayload = prefs.getBoolean("enable_payload", true),
            enableSslSni = prefs.getBoolean("enable_ssl_sni", false),
            enableRemoteProxy = prefs.getBoolean("enable_remote_proxy", false),
            enableTlsFragment = prefs.getBoolean("enable_tls_fragment", false),
            enableIpv6 = prefs.getBoolean("enable_ipv6", false),
            bypassLan = prefs.getBoolean("bypass_lan", true),
            mtu = prefs.getInt("mtu", 1400).coerceIn(1200, 1500),
            dnsMode = prefs.getString("dns_mode", "UDP") ?: "UDP",
            splitTunnelMode = prefs.getString("split_tunnel_mode", "ALL") ?: "ALL",
            splitTunnelPackages = pkgs,
            enablePacketInspector = prefs.getBoolean("enable_packet_inspector", true),
            enableFirewall = prefs.getBoolean("enable_firewall", false),
            enableAdBlocklist = prefs.getBoolean("enable_ad_blocklist", false),
            recordPcap = prefs.getBoolean("record_pcap", false),
            pcapOverIpEnabled = prefs.getBoolean("pcap_over_ip_enabled", false),
            pcapOverIpPort = prefs.getInt("pcap_over_ip_port", 1234).coerceIn(1024, 65535),
            lockPayload = prefs.getBoolean("lock_payload", false),
            lockServer = prefs.getBoolean("lock_server", false),
            lockProxy = prefs.getBoolean("lock_proxy", false),
            lockSni = prefs.getBoolean("lock_sni", false),
            expiryDate = prefs.getString("expiry_date", "") ?: ""
        )
    }

    fun saveCustomServers(list: List<AeroServer>) {
        val array = JSONArray()
        list.forEach { srv ->
            array.put(
                JSONObject().apply {
                    put("id", srv.id)
                    put("name", srv.name)
                    put("host", srv.host)
                    put("port", srv.port)
                    put("recommendedMethod", srv.recommendedMethod)
                    put("flagTopHex", srv.flagTopHex)
                    put("flagMidHex", srv.flagMidHex)
                    put("flagBotHex", srv.flagBotHex)
                    put("protocol", srv.protocol)
                    put("username", srv.username)
                    put("password", AeroSecretStore.encrypt(srv.password))
                    put("uuid", AeroSecretStore.encrypt(srv.uuid))
                    put("alterId", srv.alterId)
                    put("security", srv.security)
                    put("network", srv.network)
                    put("path", srv.path)
                    put("grpcMode", srv.grpcMode)
                    put("tls", srv.tls)
                    put("sni", srv.sni)
                    put("allowInsecure", srv.allowInsecure)
                    put("wgPrivateKey", AeroSecretStore.encrypt(srv.wgPrivateKey))
                    put("wgPublicKey", srv.wgPublicKey)
                    put("wgAddress", srv.wgAddress)
                    put("nsDomain", srv.nsDomain)
                    put("dnsPublicKey", srv.dnsPublicKey)
                    put("ovpnConfig", srv.ovpnConfig)
                    put("realityPublicKey", srv.realityPublicKey)
                    put("realityShortId", srv.realityShortId)
                    put("realityFingerprint", srv.realityFingerprint)
                    put("flow", srv.flow)
                    put("obfsType", srv.obfsType)
                    put("obfsPassword", AeroSecretStore.encrypt(srv.obfsPassword))
                    put("portHopping", srv.portHopping)
                    put("upMbps", srv.upMbps)
                    put("downMbps", srv.downMbps)
                    put("alpn", srv.alpn)
                    put("remoteProxyHost", srv.remoteProxyHost)
                    put("remoteProxyPort", srv.remoteProxyPort)
                    put("remoteProxyUser", srv.remoteProxyUser)
                    put("remoteProxyPass", AeroSecretStore.encrypt(srv.remoteProxyPass))
                    put("sshPrivateKey", AeroSecretStore.encrypt(srv.sshPrivateKey))
                    put("sshCompression", srv.sshCompression)
                    put("udpgwPort", srv.udpgwPort)
                    put("httpHostHeader", srv.httpHostHeader)
                    put("realitySpiderX", srv.realitySpiderX)
                    put("muxEnabled", srv.muxEnabled)
                    put("muxConcurrency", srv.muxConcurrency)
                    put("customXrayJson", AeroSecretStore.encrypt(srv.customXrayJson))
                    put("slowDnsResolver", srv.slowDnsResolver)
                }
            )
        }
        prefs.edit().putString("custom_servers_json", array.toString()).apply()
    }

    fun loadCustomServers(): List<AeroServer> {
        val raw = prefs.getString("custom_servers_json", null) ?: return emptyList()
        return runCatching {
            val array = JSONArray(raw)
            buildList {
                for (i in 0 until array.length()) {
                    val obj = array.optJSONObject(i) ?: continue
                    val id = obj.optString("id", "custom_$i")
                    if (id in AeroServerRepository.DEMO_SERVER_IDS) continue
                    val name = obj.optString("name").trim()
                    val host = obj.optString("host").trim()
                    if (name.isEmpty() && host.isEmpty()) continue
                    add(
                        AeroServer(
                            id = id,
                            name = name.ifBlank { host },
                            host = host,
                            port = obj.optInt("port", 443).coerceIn(1, 65535),
                            recommendedMethod = obj.optString("recommendedMethod", "SSL"),
                            flagTopHex = obj.optLong("flagTopHex", 0xFF00D4FF),
                            flagMidHex = obj.optLong("flagMidHex", 0xFF0578A6),
                            flagBotHex = obj.optLong("flagBotHex", 0xFF011C38),
                            protocol = obj.optString("protocol", "DIRECT"),
                            username = obj.optString("username", ""),
                            password = AeroSecretStore.decrypt(obj.optString("password", "")),
                            uuid = AeroSecretStore.decrypt(obj.optString("uuid", "")),
                            alterId = obj.optInt("alterId", 0),
                            security = obj.optString("security", "auto"),
                            network = obj.optString("network", "ws"),
                            path = obj.optString("path", "/vmess"),
                            grpcMode = obj.optString("grpcMode", "gun"),
                            tls = obj.optBoolean("tls", true),
                            sni = obj.optString("sni", ""),
                            allowInsecure = obj.optBoolean("allowInsecure", false),
                            wgPrivateKey = AeroSecretStore.decrypt(obj.optString("wgPrivateKey", "")),
                            wgPublicKey = obj.optString("wgPublicKey", ""),
                            wgAddress = obj.optString("wgAddress", "10.66.66.2/32"),
                            nsDomain = obj.optString("nsDomain", ""),
                            dnsPublicKey = obj.optString("dnsPublicKey", ""),
                            ovpnConfig = obj.optString("ovpnConfig", ""),
                            realityPublicKey = obj.optString("realityPublicKey", ""),
                            realityShortId = obj.optString("realityShortId", ""),
                            realityFingerprint = obj.optString("realityFingerprint", "chrome"),
                            flow = obj.optString("flow", ""),
                            obfsType = obj.optString("obfsType", ""),
                            obfsPassword = AeroSecretStore.decrypt(obj.optString("obfsPassword", "")),
                            portHopping = obj.optString("portHopping", ""),
                            upMbps = obj.optInt("upMbps", 100),
                            downMbps = obj.optInt("downMbps", 100),
                            alpn = obj.optString("alpn", "h3"),
                            remoteProxyHost = obj.optString("remoteProxyHost", ""),
                            remoteProxyPort = obj.optInt("remoteProxyPort", 8080).coerceIn(1, 65535),
                            remoteProxyUser = obj.optString("remoteProxyUser", ""),
                            remoteProxyPass = AeroSecretStore.decrypt(obj.optString("remoteProxyPass", "")),
                            sshPrivateKey = AeroSecretStore.decrypt(obj.optString("sshPrivateKey", "")),
                            sshCompression = obj.optBoolean("sshCompression", false),
                            udpgwPort = obj.optInt("udpgwPort", 7300).coerceIn(1, 65535),
                            httpHostHeader = obj.optString("httpHostHeader", ""),
                            realitySpiderX = obj.optString("realitySpiderX", ""),
                            muxEnabled = obj.optBoolean("muxEnabled", false),
                            muxConcurrency = obj.optInt("muxConcurrency", 8).coerceIn(1, 128),
                            customXrayJson = AeroSecretStore.decrypt(obj.optString("customXrayJson", "")),
                            slowDnsResolver = obj.optString("slowDnsResolver", "1.1.1.1")
                        )
                    )
                }
            }
        }.getOrDefault(emptyList())
    }

    fun saveFirewallRules(rules: List<FirewallRule>) {
        val array = JSONArray()
        rules.forEach { rule ->
            array.put(
                JSONObject().apply {
                    put("id", rule.id)
                    put("type", rule.type.name)
                    put("value", rule.value)
                    put("enabled", rule.enabled)
                    put("note", rule.note)
                }
            )
        }
        prefs.edit().putString("firewall_rules_json", array.toString()).apply()
    }

    fun loadFirewallRules(): List<FirewallRule> {
        val raw = prefs.getString("firewall_rules_json", null) ?: return emptyList()
        return runCatching {
            val array = JSONArray(raw)
            buildList {
                for (i in 0 until array.length()) {
                    val obj = array.optJSONObject(i) ?: continue
                    val value = obj.optString("value").trim()
                    if (value.isEmpty()) continue
                    val type = runCatching {
                        FirewallRuleType.valueOf(obj.optString("type", "DOMAIN"))
                    }.getOrDefault(FirewallRuleType.DOMAIN)
                    add(
                        FirewallRule(
                            id = obj.optString("id", "fw_$i"),
                            type = type,
                            value = value,
                            enabled = obj.optBoolean("enabled", true),
                            note = obj.optString("note", "")
                        )
                    )
                }
            }
        }.getOrDefault(emptyList())
    }

    fun exportArgFile(profile: AeroProfile): File {
        val dir = context.getExternalFilesDir(null) ?: context.filesDir
        val file = File(dir, "aerotunnel_profile.arg")
        file.writeText(profile.toArgJson())
        return file
    }

    fun readExportedArgFile(): AeroProfile? {
        val dir = context.getExternalFilesDir(null) ?: context.filesDir
        val file = File(dir, "aerotunnel_profile.arg")
        if (!file.exists()) return null
        return AeroProfile.fromArgJson(file.readText())
    }
}
