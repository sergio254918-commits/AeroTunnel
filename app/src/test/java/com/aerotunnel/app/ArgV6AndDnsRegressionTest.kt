package com.aerotunnel.app

import com.aerotunnel.app.data.AeroProfile
import com.aerotunnel.app.data.AeroServerParser
import com.aerotunnel.app.inspector.AeroPacketParser
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

class ArgV6AndDnsRegressionTest {

    @Test
    fun argV6_wrongPasswordReturnsNull() {
        val profile = AeroProfile(
            tunnelMethod = "SSH",
            ecosystem = "SSH",
            payload = "CONNECT [host_port] HTTP/1.1[crlf]Host: secure.example.net[crlf][crlf]",
            isLocked = true
        )
        val exported = profile.toArgJson(encryptIfLocked = true, exportPassword = "CorrectPassword#1")
        assertTrue(AeroProfile.isPasswordProtectedArg(exported))
        assertNull(AeroProfile.fromArgJson(exported, importPassword = "WrongPassword#2"))
        assertNull(AeroProfile.fromArgJson(exported, importPassword = ""))
    }

    @Test
    fun argV6_lockedExportWithoutPasswordThrows() {
        val profile = AeroProfile(isLocked = true, lockPayload = true)
        assertThrows(IllegalArgumentException::class.java) {
            profile.toArgJson(encryptIfLocked = true, exportPassword = "")
        }
    }

    @Test
    fun argV6_sameProfileProducesDistinctCiphertexts() {
        val profile = AeroProfile(
            tunnelMethod = "SSL",
            isLocked = true,
            authorNote = "Salt and IV uniqueness"
        )
        val first = profile.toArgJson(encryptIfLocked = true, exportPassword = "SamePassword123!")
        val second = profile.toArgJson(encryptIfLocked = true, exportPassword = "SamePassword123!")
        assertNotEquals(first, second)
        assertEquals(profile, AeroProfile.fromArgJson(first, importPassword = "SamePassword123!"))
        assertEquals(profile, AeroProfile.fromArgJson(second, importPassword = "SamePassword123!"))
    }

    @Test
    fun argV5LegacyBlob_stillImportsReadOnly() {
        val plain = """{"app":"AERO_TUNNEL_PRO","version":5,"serverIndex":1,"tunnelMethod":"SSH","ecosystem":"SSH","payload":"CONNECT [host_port] HTTP/1.1[crlf]","isLocked":true,"authorNote":"Legacy V5"}"""
        val digest = MessageDigest.getInstance("SHA-256")
            .digest("AeroTunnelPro-Evozi-Custom-AES256GCM-2026-SATA".toByteArray(Charsets.UTF_8))
        val key = SecretKeySpec(digest, "AES")
        val iv = ByteArray(12).also { SecureRandom().nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, iv))
        val encrypted = cipher.doFinal(plain.toByteArray(Charsets.UTF_8))
        val combined = ByteArray(iv.size + encrypted.size)
        System.arraycopy(iv, 0, combined, 0, iv.size)
        System.arraycopy(encrypted, 0, combined, iv.size, encrypted.size)
        val v5Text = "AERO_LOCKED_V5:" + Base64.getEncoder().encodeToString(combined)

        assertTrue(AeroProfile.isLegacyLockedArg(v5Text))
        val decoded = AeroProfile.fromArgJson(v5Text)
        assertNotNull(decoded)
        assertEquals(1, decoded!!.serverIndex)
        assertEquals("Legacy V5", decoded.authorNote)
        assertTrue(decoded.isLocked)
    }

    @Test
    fun dnsNxdomainReply_clampsQdCountToOneWhenRequestHasMultipleQuestions() {
        val dnsMultiQuestion = byteArrayOf(
            0x42, 0x24, 0x01, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // QDCOUNT = 2
            3, 'a'.code.toByte(), 'd'.code.toByte(), 's'.code.toByte(),
            3, 'n'.code.toByte(), 'e'.code.toByte(), 't'.code.toByte(),
            0, 0x00, 0x01, 0x00, 0x01, // Q1: ads.net A IN
            3, 'b'.code.toByte(), 'a'.code.toByte(), 'd'.code.toByte(),
            3, 'o'.code.toByte(), 'r'.code.toByte(), 'g'.code.toByte(),
            0, 0x00, 0x01, 0x00, 0x01  // Q2: bad.org A IN
        )
        val udpLen = 8 + dnsMultiQuestion.size
        val totalLen = 20 + udpLen
        val pkt = ByteArray(totalLen)
        pkt[0] = 0x45.toByte()
        pkt[2] = ((totalLen ushr 8) and 0xFF).toByte()
        pkt[3] = (totalLen and 0xFF).toByte()
        pkt[8] = 64
        pkt[9] = AeroPacketParser.PROTO_UDP.toByte()
        pkt[12] = 10; pkt[13] = 8; pkt[14] = 0; pkt[15] = 2
        pkt[16] = 1; pkt[17] = 1; pkt[18] = 1; pkt[19] = 1
        val sum = AeroPacketParser.computeChecksum(pkt, 0, 20)
        pkt[10] = ((sum ushr 8) and 0xFF).toByte()
        pkt[11] = (sum and 0xFF).toByte()
        pkt[20] = (54000 ushr 8).toByte()
        pkt[21] = (54000 and 0xFF).toByte()
        pkt[22] = 0
        pkt[23] = 53
        pkt[24] = ((udpLen ushr 8) and 0xFF).toByte()
        pkt[25] = (udpLen and 0xFF).toByte()
        System.arraycopy(dnsMultiQuestion, 0, pkt, 28, dnsMultiQuestion.size)

        val nxReply = AeroPacketParser.buildDnsNxdomainReply(pkt, pkt.size)
        assertNotNull(nxReply)
        val qdCountOut = ((nxReply!![28 + 4].toInt() and 0xFF) shl 8) or (nxReply[28 + 5].toInt() and 0xFF)
        assertEquals(1, qdCountOut)
        assertEquals(0x83.toByte(), nxReply[28 + 3]) // RA=1, RCODE=3 (NXDOMAIN)
    }

    @Test
    fun vlessParser_forcesAllowInsecureFalseEvenWhenUriRequestsIt() {
        val uri = "vless://11111111-2222-3333-4444-555555555555@example.com:443?type=ws&security=tls&allowInsecure=1&sni=example.com#VLESS-INSECURE"
        val parsed = AeroServerParser.parseFromTextOrUri(uri)
        assertNotNull(parsed)
        assertFalse(parsed!!.allowInsecure)
    }
}
