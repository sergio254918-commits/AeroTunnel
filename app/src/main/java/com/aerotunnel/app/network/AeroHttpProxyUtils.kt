package com.aerotunnel.app.network

import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.URI

internal object AeroHttpProxyUtils {

    data class HeaderReadResult(
        val bytes: ByteArray,
        val headerEndIndex: Int,
        val bodyStartOffset: Int
    )

    fun readHttpHeaderBytes(input: InputStream, maxBytes: Int = 32 * 1024): HeaderReadResult? {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(2048)
        while (out.size() < maxBytes) {
            val read = try {
                input.read(buf)
            } catch (_: Exception) {
                return null
            }
            if (read <= 0) return null
            out.write(buf, 0, read)
            val current = out.toByteArray()
            val crlfIdx = indexOfCrlfCrlf(current)
            if (crlfIdx >= 0) {
                return HeaderReadResult(current, crlfIdx, crlfIdx + 4)
            }
        }
        return null
    }

    fun indexOfCrlfCrlf(data: ByteArray): Int {
        for (i in 0..data.size - 4) {
            if (data[i] == '\r'.code.toByte() &&
                data[i + 1] == '\n'.code.toByte() &&
                data[i + 2] == '\r'.code.toByte() &&
                data[i + 3] == '\n'.code.toByte()
            ) {
                return i
            }
        }
        return -1
    }

    fun parseHostPort(authority: String, defaultPort: Int): Pair<String, Int> {
        val clean = authority.trim()
        return if (clean.startsWith("[")) {
            val endBracket = clean.indexOf(']')
            val host = if (endBracket > 0) clean.substring(1, endBracket) else clean
            val port = clean.substringAfter("]:", "").toIntOrNull() ?: defaultPort
            host to port.coerceIn(1, 65535)
        } else {
            val firstColon = clean.indexOf(':')
            val lastColon = clean.lastIndexOf(':')
            if (lastColon > 0 && firstColon == lastColon) {
                val host = clean.substring(0, lastColon)
                val port = clean.substring(lastColon + 1).toIntOrNull() ?: defaultPort
                host to port.coerceIn(1, 65535)
            } else {
                clean to defaultPort.coerceIn(1, 65535)
            }
        }
    }

    fun parseHttpTarget(target: String, hostHeader: String?): Triple<String, Int, String> {
        return if (target.startsWith("http://", ignoreCase = true) ||
            target.startsWith("https://", ignoreCase = true)
        ) {
            val uri = runCatching { URI(target) }.getOrNull()
            val host = uri?.host?.trim('[', ']') ?: hostHeader?.let { parseHostPort(it, 80).first } ?: ""
            val defaultPort = if (target.startsWith("https://", ignoreCase = true)) 443 else 80
            val port = if (uri != null && uri.port > 0) uri.port else defaultPort
            val rawPath = buildString {
                append(uri?.rawPath?.ifEmpty { "/" } ?: "/")
                if (!uri?.rawQuery.isNullOrEmpty()) {
                    append("?").append(uri?.rawQuery)
                }
            }
            Triple(host, port, rawPath)
        } else {
            val (host, port) = parseHostPort(hostHeader ?: "", 80)
            Triple(host, port, target.ifBlank { "/" })
        }
    }

    fun copyStream(input: InputStream, output: OutputStream) {
        val buffer = ByteArray(16 * 1024)
        try {
            while (true) {
                val read = input.read(buffer)
                if (read <= 0) break
                output.write(buffer, 0, read)
                output.flush()
            }
        } catch (_: Exception) {
            // Socket cerrado al finalizar la sesión
        }
    }
}
