package com.aerotunnel.app.inspector

import java.net.InetAddress
import java.nio.charset.StandardCharsets
import java.util.Locale

data class ParsedIpPacket(
    val ipVersion: Int,
    val protocol: Int,
    val srcIp: String,
    val dstIp: String,
    val srcPort: Int,
    val dstPort: Int,
    val tcpFlags: Int,
    val payloadOffset: Int,
    val payloadLength: Int,
    val totalLength: Int
)

data class DnsParsedInfo(
    val isResponse: Boolean,
    val queryDomain: String,
    val queryType: Int,
    val resolvedIps: List<String>
)

data class TlsClientHelloInfo(
    val sni: String,
    val alpn: String,
    val tlsVersion: String
)

data class HttpParsedInfo(
    val isRequest: Boolean,
    val method: String = "",
    val path: String = "",
    val host: String = "",
    val statusCode: Int = 0,
    val statusReason: String = "",
    val userAgent: String = "",
    val contentType: String = "",
    val headers: Map<String, String> = emptyMap(),
    val rawPreview: String = ""
)

object AeroPacketParser {

    const val PROTO_ICMP = 1
    const val PROTO_TCP = 6
    const val PROTO_UDP = 17
    const val PROTO_ICMPV6 = 58

    private val LINE_SPLIT_REGEX = Regex("\r?\n")

    private val httpRequestMethods = listOf(
        "GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "CONNECT ", "OPTIONS ", "PATCH "
    )

    internal fun looksLikeHttpStart(buffer: ByteArray, offset: Int, length: Int): Boolean {
        if (length < 4 || offset < 0 || offset + length > buffer.size) return false
        val b0 = buffer[offset].toInt() and 0xFF
        val b1 = buffer[offset + 1].toInt() and 0xFF
        val b2 = buffer[offset + 2].toInt() and 0xFF
        val b3 = buffer[offset + 3].toInt() and 0xFF
        return when (b0) {
            'G'.code -> b1 == 'E'.code && b2 == 'T'.code && b3 == ' '.code
            'P'.code -> (b1 == 'O'.code && b2 == 'S'.code && b3 == 'T'.code) ||
                (b1 == 'U'.code && b2 == 'T'.code && b3 == ' '.code) ||
                (b1 == 'A'.code && b2 == 'T'.code && b3 == 'C'.code)
            'H'.code -> (b1 == 'E'.code && b2 == 'A'.code && b3 == 'D'.code) ||
                (b1 == 'T'.code && b2 == 'T'.code && b3 == 'P'.code)
            'h'.code -> b1 == 't'.code && b2 == 't'.code && b3 == 'p'.code
            'D'.code -> b1 == 'E'.code && b2 == 'L'.code && b3 == 'E'.code
            'C'.code -> b1 == 'O'.code && b2 == 'N'.code && b3 == 'N'.code
            'O'.code -> b1 == 'P'.code && b2 == 'T'.code && b3 == 'I'.code
            else -> false
        }
    }

    fun parseIpPacket(buffer: ByteArray, length: Int): ParsedIpPacket? {
        if (length < 20 || buffer.size < length) return null
        val version = (buffer[0].toInt() ushr 4) and 0x0F
        return when (version) {
            4 -> parseIpv4Packet(buffer, length)
            6 -> parseIpv6Packet(buffer, length)
            else -> null
        }
    }

    private fun parseIpv4Packet(buffer: ByteArray, length: Int): ParsedIpPacket? {
        val ihl = (buffer[0].toInt() and 0x0F) * 4
        if (ihl < 20 || length < ihl) return null
        val ipTotalLen = u16(buffer, 2)
        val effectiveTotalLen = if (ipTotalLen in ihl..length) ipTotalLen else length
        val protocol = buffer[9].toInt() and 0xFF
        val srcIp = formatIpv4(buffer, 12)
        val dstIp = formatIpv4(buffer, 16)
        return parseTransportHeader(
            buffer = buffer,
            ipVersion = 4,
            protocol = protocol,
            srcIp = srcIp,
            dstIp = dstIp,
            l4Offset = ihl,
            totalLength = effectiveTotalLen
        )
    }

    private fun parseIpv6Packet(buffer: ByteArray, length: Int): ParsedIpPacket? {
        if (length < 40) return null
        val payloadLenField = u16(buffer, 4)
        val effectiveTotalLen = minOf(length, 40 + payloadLenField)
        var nextHeader = buffer[6].toInt() and 0xFF
        var offset = 40

        // Saltar cabeceras de extensión IPv6 comunes si aparecen (máximo 4 saltos por seguridad)
        var hops = 0
        while (hops < 4 && offset + 8 <= effectiveTotalLen &&
            nextHeader in listOf(0, 43, 44, 51, 60)
        ) {
            val extNext = buffer[offset].toInt() and 0xFF
            val extLen = when (nextHeader) {
                44 -> 8 // Fragment Header fijo de 8 bytes (RFC 8200)
                51 -> ((buffer[offset + 1].toInt() and 0xFF) + 2) * 4 // AH (RFC 4302)
                else -> ((buffer[offset + 1].toInt() and 0xFF) + 1) * 8
            }
            if (extLen <= 0 || offset + extLen > effectiveTotalLen) break
            offset += extLen
            nextHeader = extNext
            hops++
        }

        val srcIp = runCatching {
            InetAddress.getByAddress(buffer.copyOfRange(8, 24)).hostAddress ?: "::"
        }.getOrDefault("::")
        val dstIp = runCatching {
            InetAddress.getByAddress(buffer.copyOfRange(24, 40)).hostAddress ?: "::"
        }.getOrDefault("::")

        return parseTransportHeader(
            buffer = buffer,
            ipVersion = 6,
            protocol = nextHeader,
            srcIp = srcIp,
            dstIp = dstIp,
            l4Offset = offset,
            totalLength = effectiveTotalLen
        )
    }

    private fun parseTransportHeader(
        buffer: ByteArray,
        ipVersion: Int,
        protocol: Int,
        srcIp: String,
        dstIp: String,
        l4Offset: Int,
        totalLength: Int
    ): ParsedIpPacket? {
        return when (protocol) {
            PROTO_TCP -> {
                if (totalLength < l4Offset + 20) return null
                val srcPort = u16(buffer, l4Offset)
                val dstPort = u16(buffer, l4Offset + 2)
                val dataOffsetBytes = ((buffer[l4Offset + 12].toInt() ushr 4) and 0x0F) * 4
                val headerLen = if (dataOffsetBytes >= 20) dataOffsetBytes else 20
                val payloadOffset = minOf(totalLength, l4Offset + headerLen)
                val tcpFlags = buffer[l4Offset + 13].toInt() and 0xFF
                ParsedIpPacket(
                    ipVersion = ipVersion,
                    protocol = protocol,
                    srcIp = srcIp,
                    dstIp = dstIp,
                    srcPort = srcPort,
                    dstPort = dstPort,
                    tcpFlags = tcpFlags,
                    payloadOffset = payloadOffset,
                    payloadLength = (totalLength - payloadOffset).coerceAtLeast(0),
                    totalLength = totalLength
                )
            }
            PROTO_UDP -> {
                if (totalLength < l4Offset + 8) return null
                val srcPort = u16(buffer, l4Offset)
                val dstPort = u16(buffer, l4Offset + 2)
                val payloadOffset = minOf(totalLength, l4Offset + 8)
                ParsedIpPacket(
                    ipVersion = ipVersion,
                    protocol = protocol,
                    srcIp = srcIp,
                    dstIp = dstIp,
                    srcPort = srcPort,
                    dstPort = dstPort,
                    tcpFlags = 0,
                    payloadOffset = payloadOffset,
                    payloadLength = (totalLength - payloadOffset).coerceAtLeast(0),
                    totalLength = totalLength
                )
            }
            PROTO_ICMP, PROTO_ICMPV6 -> {
                ParsedIpPacket(
                    ipVersion = ipVersion,
                    protocol = protocol,
                    srcIp = srcIp,
                    dstIp = dstIp,
                    srcPort = 0,
                    dstPort = 0,
                    tcpFlags = 0,
                    payloadOffset = l4Offset,
                    payloadLength = (totalLength - l4Offset).coerceAtLeast(0),
                    totalLength = totalLength
                )
            }
            else -> {
                ParsedIpPacket(
                    ipVersion = ipVersion,
                    protocol = protocol,
                    srcIp = srcIp,
                    dstIp = dstIp,
                    srcPort = 0,
                    dstPort = 0,
                    tcpFlags = 0,
                    payloadOffset = l4Offset,
                    payloadLength = (totalLength - l4Offset).coerceAtLeast(0),
                    totalLength = totalLength
                )
            }
        }
    }

    fun parseDnsPacket(buffer: ByteArray, offset: Int, length: Int): DnsParsedInfo? {
        if (length < 12 || offset < 0 || offset + length > buffer.size) return null
        val end = offset + length
        val flags = u16(buffer, offset + 2)
        val isResponse = (flags and 0x8000) != 0
        val qdCount = u16(buffer, offset + 4)
        val anCount = u16(buffer, offset + 6)
        if (qdCount <= 0 || qdCount > 32) return null

        var cursor = offset + 12
        var firstDomain = ""
        var firstQType = 0

        for (q in 0 until qdCount) {
            val (name, nextPos) = readDnsName(buffer, offset, end, cursor) ?: return null
            if (nextPos + 4 > end) return null
            val qType = u16(buffer, nextPos)
            cursor = nextPos + 4
            if (q == 0) {
                firstDomain = name
                firstQType = qType
            }
        }

        val resolvedIps = mutableListOf<String>()
        if (isResponse && anCount in 1..64) {
            for (a in 0 until anCount) {
                val (_, afterName) = readDnsName(buffer, offset, end, cursor) ?: break
                if (afterName + 10 > end) break
                val rType = u16(buffer, afterName)
                val rdLength = u16(buffer, afterName + 8)
                val rdStart = afterName + 10
                if (rdStart + rdLength > end) break

                if (rType == 1 && rdLength == 4) {
                    resolvedIps += formatIpv4(buffer, rdStart)
                } else if (rType == 28 && rdLength == 16) {
                    runCatching {
                        InetAddress.getByAddress(buffer.copyOfRange(rdStart, rdStart + 16)).hostAddress
                    }.getOrNull()?.let { resolvedIps += it }
                }
                cursor = rdStart + rdLength
            }
        }

        if (firstDomain.isBlank()) return null
        return DnsParsedInfo(
            isResponse = isResponse,
            queryDomain = firstDomain.lowercase(Locale.US),
            queryType = firstQType,
            resolvedIps = resolvedIps
        )
    }

    private fun readDnsName(
        buffer: ByteArray,
        dnsStart: Int,
        dnsEnd: Int,
        startPos: Int
    ): Pair<String, Int>? {
        val labels = mutableListOf<String>()
        var pos = startPos
        var jumped = false
        var nextPosAfterName = startPos
        var hops = 0

        while (pos < dnsEnd && hops < 24) {
            val len = buffer[pos].toInt() and 0xFF
            if (len == 0) {
                if (!jumped) {
                    nextPosAfterName = pos + 1
                }
                break
            }
            if ((len and 0xC0) == 0xC0) {
                if (pos + 1 >= dnsEnd) return null
                val ptr = ((len and 0x3F) shl 8) or (buffer[pos + 1].toInt() and 0xFF)
                val target = dnsStart + ptr
                if (target < dnsStart || target >= dnsEnd) return null
                if (!jumped) {
                    nextPosAfterName = pos + 2
                }
                jumped = true
                pos = target
                hops++
            } else {
                if (len > 63 || pos + 1 + len > dnsEnd) return null
                val label = String(buffer, pos + 1, len, StandardCharsets.US_ASCII)
                labels += label
                pos += 1 + len
                if (!jumped) {
                    nextPosAfterName = pos
                }
            }
        }
        return labels.joinToString(".") to nextPosAfterName
    }

    fun parseTlsClientHello(buffer: ByteArray, offset: Int, length: Int): TlsClientHelloInfo? {
        if (length < 45 || offset < 0 || offset + length > buffer.size) return null
        val end = offset + length

        // TLS Record Header: 0x16 (Handshake) + TLS 1.x version
        if ((buffer[offset].toInt() and 0xFF) != 0x16) return null
        if ((buffer[offset + 1].toInt() and 0xFF) != 0x03) return null
        val hsStart = offset + 5
        if (hsStart + 39 >= end) return null

        // Handshake Type: 0x01 (ClientHello)
        if ((buffer[hsStart].toInt() and 0xFF) != 0x01) return null
        val clientVerMajor = buffer[hsStart + 4].toInt() and 0xFF
        val clientVerMinor = buffer[hsStart + 5].toInt() and 0xFF
        val tlsVer = when ((clientVerMajor shl 8) or clientVerMinor) {
            0x0301 -> "TLS 1.0"
            0x0302 -> "TLS 1.1"
            0x0303 -> "TLS 1.2/1.3"
            else -> "TLS"
        }

        // Saltar random (32 bytes)
        var pos = hsStart + 4 + 2 + 32
        if (pos >= end) return null

        // Session ID
        val sessionIdLen = buffer[pos].toInt() and 0xFF
        pos += 1 + sessionIdLen
        if (pos + 2 > end) return null

        // Cipher Suites
        val cipherSuitesLen = u16(buffer, pos)
        pos += 2 + cipherSuitesLen
        if (pos + 1 > end) return null

        // Compression Methods
        val compLen = buffer[pos].toInt() and 0xFF
        pos += 1 + compLen
        if (pos + 2 > end) return null

        // Extensions
        val extTotalLen = u16(buffer, pos)
        pos += 2
        val extEnd = minOf(end, pos + extTotalLen)

        var sni = ""
        var alpn = ""
        while (pos + 4 <= extEnd) {
            val extType = u16(buffer, pos)
            val extLen = u16(buffer, pos + 2)
            val dataStart = pos + 4
            if (dataStart + extLen > extEnd) break

            if (extType == 0x0000 && extLen >= 5) {
                val listLen = u16(buffer, dataStart)
                val sniLimit = minOf(dataStart + 2 + listLen, dataStart + extLen)
                var sPos = dataStart + 2
                while (sPos + 3 <= sniLimit) {
                    val nameType = buffer[sPos].toInt() and 0xFF
                    val nameLen = u16(buffer, sPos + 1)
                    if (sPos + 3 + nameLen > sniLimit) break
                    if (nameType == 0 && nameLen > 0) {
                        sni = String(buffer, sPos + 3, nameLen, StandardCharsets.UTF_8)
                        break
                    }
                    sPos += 3 + nameLen
                }
            } else if (extType == 0x0010 && extLen >= 4) {
                val listLen = u16(buffer, dataStart)
                val alpnLimit = minOf(dataStart + 2 + listLen, dataStart + extLen)
                var aPos = dataStart + 2
                val protos = mutableListOf<String>()
                while (aPos < alpnLimit) {
                    val strLen = buffer[aPos].toInt() and 0xFF
                    aPos++
                    if (strLen <= 0 || aPos + strLen > alpnLimit) break
                    protos += String(buffer, aPos, strLen, StandardCharsets.US_ASCII)
                    aPos += strLen
                }
                if (protos.isNotEmpty()) {
                    alpn = protos.joinToString(",")
                }
            }
            pos = dataStart + extLen
        }

        return if (sni.isNotEmpty() || alpn.isNotEmpty()) {
            TlsClientHelloInfo(sni = sni, alpn = alpn, tlsVersion = tlsVer)
        } else {
            null
        }
    }

    fun parseHttpPayload(buffer: ByteArray, offset: Int, length: Int): HttpParsedInfo? {
        if (length < 10 || !looksLikeHttpStart(buffer, offset, length)) return null
        val previewLen = minOf(length, 2048)
        val raw = String(buffer, offset, previewLen, StandardCharsets.ISO_8859_1)
        val firstLine = raw.lineSequence().firstOrNull()?.trim().orEmpty()
        if (firstLine.isEmpty()) return null

        val isRequest = httpRequestMethods.any { firstLine.startsWith(it, ignoreCase = false) }
        val isResponse = firstLine.startsWith("HTTP/1.", ignoreCase = true)
        if (!isRequest && !isResponse) return null

        val headerSection = raw.substringBefore("\r\n\r\n").substringBefore("\n\n")
        val lines = headerSection.split(LINE_SPLIT_REGEX)
        val headers = LinkedHashMap<String, String>()
        for (line in lines.drop(1)) {
            val idx = line.indexOf(':')
            if (idx > 0) {
                val k = line.substring(0, idx).trim()
                val v = line.substring(idx + 1).trim()
                headers[k] = v
            }
        }

        val host = headers.entries.firstOrNull { it.key.equals("Host", ignoreCase = true) }?.value.orEmpty()
        val ua = headers.entries.firstOrNull { it.key.equals("User-Agent", ignoreCase = true) }?.value.orEmpty()
        val ct = headers.entries.firstOrNull { it.key.equals("Content-Type", ignoreCase = true) }?.value.orEmpty()

        return if (isRequest) {
            val parts = firstLine.split(" ")
            val method = parts.getOrElse(0) { "" }
            val path = parts.getOrElse(1) { "/" }
            HttpParsedInfo(
                isRequest = true,
                method = method,
                path = path,
                host = host,
                userAgent = ua,
                contentType = ct,
                headers = headers,
                rawPreview = raw.take(600)
            )
        } else {
            val parts = firstLine.split(" ", limit = 3)
            val code = parts.getOrNull(1)?.toIntOrNull() ?: 0
            val reason = parts.getOrNull(2).orEmpty()
            HttpParsedInfo(
                isRequest = false,
                statusCode = code,
                statusReason = reason,
                contentType = ct,
                headers = headers,
                rawPreview = raw.take(600)
            )
        }
    }

    fun classifyL7(
        protocol: Int,
        dstPort: Int,
        dns: DnsParsedInfo?,
        tls: TlsClientHelloInfo?,
        http: HttpParsedInfo?
    ): String {
        if (dns != null) return "DNS"
        if (tls != null) return "TLS"
        if (http != null) return "HTTP"
        return when (protocol) {
            PROTO_ICMP, PROTO_ICMPV6 -> "ICMP"
            PROTO_UDP -> when (dstPort) {
                53 -> "DNS"
                443, 8443 -> "QUIC"
                else -> "UDP"
            }
            PROTO_TCP -> when (dstPort) {
                22 -> "SSH"
                80, 8080, 8880 -> "HTTP"
                443, 8443 -> "TLS"
                else -> "TCP"
            }
            else -> "IP/$protocol"
        }
    }

    fun buildDnsNxdomainReply(requestIpPacket: ByteArray, length: Int): ByteArray? {
        val parsed = parseIpPacket(requestIpPacket, length) ?: return null
        if (parsed.protocol != PROTO_UDP || parsed.dstPort != 53) return null
        if (parsed.ipVersion != 4 && parsed.ipVersion != 6) return null
        if (parsed.payloadLength < 12) return null

        val dnsReq = requestIpPacket.copyOfRange(parsed.payloadOffset, parsed.payloadOffset + parsed.payloadLength)
        // Mantener Transaction ID + Flags(QR=1,RD=copy,RA=1,RCODE=3 NXDOMAIN) + Question section
        val qdCount = u16(dnsReq, 4)
        var questionEnd = 12
        if (qdCount > 0) {
            val (_, afterQName) = readDnsName(dnsReq, 0, dnsReq.size, 12) ?: return null
            if (afterQName + 4 <= dnsReq.size) {
                questionEnd = afterQName + 4
            }
        }
        val dnsResp = dnsReq.copyOf(questionEnd)
        val reqRd = dnsReq[2].toInt() and 0x01
        dnsResp[2] = (0x80 or reqRd).toByte() // QR=1, Opcode=0, RD=reqRd
        dnsResp[3] = 0x83.toByte()          // RA=1, RCODE=3 (NXDOMAIN)
        dnsResp[4] = 0
        dnsResp[5] = if (questionEnd > 12) 1 else 0 // QDCOUNT = 1 (solo se copia la primera pregunta)
        dnsResp[6] = 0
        dnsResp[7] = 0 // ANCOUNT = 0
        dnsResp[8] = 0
        dnsResp[9] = 0 // NSCOUNT = 0
        dnsResp[10] = 0
        dnsResp[11] = 0 // ARCOUNT = 0

        val udpLen = 8 + dnsResp.size
        if (parsed.ipVersion == 6) {
            if (length < 40) return null
            val totalLen = 40 + udpLen
            val pkt = ByteArray(totalLen)
            pkt[0] = 0x60.toByte()
            pkt[4] = (udpLen ushr 8).toByte()
            pkt[5] = (udpLen and 0xFF).toByte()
            pkt[6] = PROTO_UDP.toByte()
            pkt[7] = 64.toByte()
            System.arraycopy(requestIpPacket, 24, pkt, 8, 16)
            System.arraycopy(requestIpPacket, 8, pkt, 24, 16)

            pkt[40] = (parsed.dstPort ushr 8).toByte()
            pkt[41] = (parsed.dstPort and 0xFF).toByte()
            pkt[42] = (parsed.srcPort ushr 8).toByte()
            pkt[43] = (parsed.srcPort and 0xFF).toByte()
            pkt[44] = (udpLen ushr 8).toByte()
            pkt[45] = (udpLen and 0xFF).toByte()
            pkt[46] = 0
            pkt[47] = 0
            System.arraycopy(dnsResp, 0, pkt, 48, dnsResp.size)

            val udpSum = computeIpv6UdpChecksum(pkt, 40, udpLen)
            val finalSum = if (udpSum == 0) 0xFFFF else udpSum
            pkt[46] = (finalSum ushr 8).toByte()
            pkt[47] = (finalSum and 0xFF).toByte()
            return pkt
        }

        val srcIpBytes = requestIpPacket.copyOfRange(16, 20)
        val dstIpBytes = requestIpPacket.copyOfRange(12, 16)
        val totalLen = 20 + udpLen
        val pkt = ByteArray(totalLen)

        pkt[0] = 0x45.toByte()
        pkt[1] = 0x00
        pkt[2] = (totalLen ushr 8).toByte()
        pkt[3] = (totalLen and 0xFF).toByte()
        pkt[6] = 0x40.toByte()
        pkt[8] = 64.toByte()
        pkt[9] = PROTO_UDP.toByte()
        System.arraycopy(srcIpBytes, 0, pkt, 12, 4)
        System.arraycopy(dstIpBytes, 0, pkt, 16, 4)

        val ipSum = computeChecksum(pkt, 0, 20)
        pkt[10] = (ipSum ushr 8).toByte()
        pkt[11] = (ipSum and 0xFF).toByte()

        pkt[20] = (parsed.dstPort ushr 8).toByte()
        pkt[21] = (parsed.dstPort and 0xFF).toByte()
        pkt[22] = (parsed.srcPort ushr 8).toByte()
        pkt[23] = (parsed.srcPort and 0xFF).toByte()
        pkt[24] = (udpLen ushr 8).toByte()
        pkt[25] = (udpLen and 0xFF).toByte()
        pkt[26] = 0
        pkt[27] = 0

        System.arraycopy(dnsResp, 0, pkt, 28, dnsResp.size)
        return pkt
    }

    internal fun computeIpv6UdpChecksum(pkt: ByteArray, udpOffset: Int, udpLen: Int): Int {
        var sum = 0L
        // Pseudo-header: src(16) + dst(16)
        var i = 8
        while (i < 40) {
            sum += ((pkt[i].toInt() and 0xFF) shl 8) or (pkt[i + 1].toInt() and 0xFF)
            i += 2
        }
        // Upper-layer length (32-bit) + Next Header (17)
        sum += (udpLen ushr 16) and 0xFFFF
        sum += udpLen and 0xFFFF
        sum += PROTO_UDP

        var j = udpOffset
        val end = udpOffset + udpLen
        while (j + 1 < end) {
            sum += ((pkt[j].toInt() and 0xFF) shl 8) or (pkt[j + 1].toInt() and 0xFF)
            j += 2
        }
        if (j < end) {
            sum += (pkt[j].toInt() and 0xFF) shl 8
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFFL) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFFL).toInt()
    }

    internal fun computeChecksum(data: ByteArray, offset: Int, length: Int): Int {
        var sum = 0L
        var i = offset
        val end = offset + length
        while (i + 1 < end) {
            val word = ((data[i].toInt() and 0xFF) shl 8) or (data[i + 1].toInt() and 0xFF)
            sum += word
            i += 2
        }
        if (i < end) {
            sum += (data[i].toInt() and 0xFF) shl 8
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFFL) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFFL).toInt()
    }

    private fun u16(buf: ByteArray, off: Int): Int =
        ((buf[off].toInt() and 0xFF) shl 8) or (buf[off + 1].toInt() and 0xFF)

    private fun formatIpv4(buf: ByteArray, off: Int): String =
        "${buf[off].toInt() and 0xFF}.${buf[off + 1].toInt() and 0xFF}.${buf[off + 2].toInt() and 0xFF}.${buf[off + 3].toInt() and 0xFF}"
}
