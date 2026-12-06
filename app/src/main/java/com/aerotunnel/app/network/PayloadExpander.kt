package com.aerotunnel.app.network

import java.util.Base64
import java.util.UUID
import java.util.concurrent.atomic.AtomicInteger

/**
 * Expansor de plantillas de payload HTTP/SSH/SSL (`[crlf]`, `[split]`, `[delay_split]`,
 * `[rotate=...]`, `[auth]`, `[host_port]`, `[sni]`, etc.).
 */
object PayloadExpander {

    private val splitTagRegex = Regex("\\[(?:instant_|delay_)?split]", RegexOption.IGNORE_CASE)
    private val rotateTagRegex = Regex("\\[rotate=([^\\]]+)]", RegexOption.IGNORE_CASE)
    private val rotateCounter = AtomicInteger(0)

    fun hasDelaySplit(rawPayload: String): Boolean =
        rawPayload.contains("[delay_split]", ignoreCase = true)

    fun expandPayload(
        rawPayload: String,
        serverHost: String,
        serverPort: Int,
        sniHost: String = "cdn.aerotunnel.net",
        proxyUser: String = "",
        proxyPass: String = ""
    ): List<String> {
        val cleanHost = serverHost.trim().ifBlank { "1.1.1.1" }
        val callIdx = rotateCounter.getAndIncrement() and Int.MAX_VALUE

        val sniCandidates = sniHost.split(";")
            .map { it.trim() }
            .filter { it.isNotEmpty() }
        val cleanSni = if (sniCandidates.isNotEmpty()) {
            sniCandidates[callIdx % sniCandidates.size]
        } else {
            cleanHost
        }

        val authHeader = if (proxyUser.isNotBlank() || proxyPass.isNotBlank()) {
            val encoded = Base64.getEncoder()
                .encodeToString("$proxyUser:$proxyPass".toByteArray(Charsets.UTF_8))
            "Proxy-Authorization: Basic $encoded\r\n"
        } else {
            ""
        }
        val randomToken = UUID.randomUUID().toString().replace("-", "").take(8)

        val source = rawPayload.trim().ifBlank {
            "CONNECT [host_port] [protocol][crlf]Host: [sni][crlf]Connection: Keep-Alive[crlf][crlf]"
        }

        val rotated = rotateTagRegex.replace(source) { match ->
            val options = match.groupValues[1].split(";")
                .map { it.trim() }
                .filter { it.isNotEmpty() }
            if (options.isEmpty()) cleanSni else options[callIdx % options.size]
        }

        val normalized = rotated
            .replace("[crlf]\r\n", "[crlf]", ignoreCase = true)
            .replace("[crlf]\n", "[crlf]", ignoreCase = true)
            .replace("[lf]\r\n", "[lf]", ignoreCase = true)
            .replace("[lf]\n", "[lf]", ignoreCase = true)
            .replace("\r\n", "\n")

        val segments = normalized.split(splitTagRegex)
            .map { segment ->
                segment
                    .replace("[real_raw]", "CONNECT $cleanHost:$serverPort HTTP/1.1\r\n\r\n", ignoreCase = true)
                    .replace("[netData]", "CONNECT $cleanHost:$serverPort HTTP/1.1", ignoreCase = true)
                    .replace("[raw]", "CONNECT $cleanHost:$serverPort HTTP/1.1", ignoreCase = true)
                    .replace("[ssh]", "$cleanHost:$serverPort", ignoreCase = true)
                    .replace("[ip_port]", "$cleanHost:$serverPort", ignoreCase = true)
                    .replace("[method]", "CONNECT", ignoreCase = true)
                    .replace("[host_port]", "$cleanHost:$serverPort", ignoreCase = true)
                    .replace("[host]", cleanHost, ignoreCase = true)
                    .replace("[port]", serverPort.toString(), ignoreCase = true)
                    .replace("[sni]", cleanSni, ignoreCase = true)
                    .replace("[protocol]", "HTTP/1.1", ignoreCase = true)
                    .replace("[auth]", authHeader, ignoreCase = true)
                    .replace("[random]", randomToken, ignoreCase = true)
                    .replace(
                        "[ua]",
                        "Mozilla/5.0 (Linux; Android 14; AeroTunnelPro/3.0)",
                        ignoreCase = true
                    )
                    .replace("[lfcr]", "\n\r", ignoreCase = true)
                    .replace("[crlf]", "\r\n", ignoreCase = true)
                    .replace("[lf]", "\n", ignoreCase = true)
                    .replace("[cr]", "\r", ignoreCase = true)
                    .let { replaced ->
                        if (replaced.contains("\n") && !replaced.contains("\r\n")) {
                            replaced.replace("\n", "\r\n")
                        } else {
                            replaced
                        }
                    }
            }
            .filter { it.isNotEmpty() }

        return if (segments.isEmpty()) {
            listOf("CONNECT $cleanHost:$serverPort HTTP/1.1\r\nHost: $cleanSni\r\n\r\n")
        } else {
            segments
        }
    }
}
