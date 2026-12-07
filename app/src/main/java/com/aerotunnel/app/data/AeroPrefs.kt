package com.aerotunnel.app.data

import android.content.Context
import android.util.Log
import com.aerotunnel.app.vpn.SshHostKeyStore
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.builtins.MapSerializer
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import java.io.File
import java.security.MessageDigest
import java.security.SecureRandom
import java.time.LocalDate
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

@Serializable
enum class FirewallRuleType {
    APP,
    DOMAIN,
    IP_CIDR
}

@Serializable
data class FirewallRule(
    val id: String = "",
    val type: FirewallRuleType = FirewallRuleType.DOMAIN,
    val value: String = "",
    val enabled: Boolean = true,
    val note: String = ""
)

@Serializable
data class AeroProfile(
    val serverIndex: Int = 0,
    val tunnelMethod: String = "SSH",
    val ecosystem: String = "SSH",
    val payload: String = DEFAULT_PAYLOAD,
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

    fun toArgJson(encryptIfLocked: Boolean = true, exportPassword: String = ""): String {
        val encodedProfile = prettyArgJson.encodeToJsonElement(serializer(), this).jsonObject
        val envelope = buildJsonObject {
            put("app", "AERO_TUNNEL_PRO")
            put("version", 6)
            encodedProfile.forEach { (key, value) ->
                if (key == "embeddedServer" && value is JsonNull) return@forEach
                put(key, value)
            }
        }
        val plainJson = prettyArgJson.encodeToString(JsonObject.serializer(), envelope)
        return if (encryptIfLocked && hasAnyLock()) {
            require(exportPassword.isNotBlank()) { "Se requiere contraseña para exportar perfil .arg bloqueado" }
            LOCKED_PREFIX_V6 + encryptAesGcmV6(plainJson.toByteArray(Charsets.UTF_8), exportPassword)
        } else {
            plainJson
        }
    }

    companion object {
        private const val LOCKED_PREFIX_V4 = "AERO_LOCKED_V4:"
        private const val LOCKED_PREFIX_V5 = "AERO_LOCKED_V5:"
        private const val LOCKED_PREFIX_V6 = "AERO_LOCKED_V6:"
        private val LOCK_KEY_V4 = "AeroTunnelPro-Evozi-2026-Key".toByteArray(Charsets.UTF_8)
        private const val LOCK_SEED_V5 = "AeroTunnelPro-Evozi-Custom-AES256GCM-2026-SATA"
        private const val PBKDF2_ITERATIONS = 210_000
        private const val PBKDF2_SALT_LEN = 16
        private const val GCM_IV_LEN = 12
        private const val GCM_TAG_BITS = 128
        private val DATE_ISO_REGEX = Regex("\\d{4}-\\d{2}-\\d{2}")
        private const val DEFAULT_PAYLOAD =
            "CONNECT [host_port] HTTP/1.1[crlf]\nHost: cdn.aerotunnel.net[crlf]"

        fun isPasswordProtectedArg(raw: String): Boolean =
            raw.trim().startsWith(LOCKED_PREFIX_V6)

        fun isLegacyLockedArg(raw: String): Boolean {
            val trimmed = raw.trim()
            return trimmed.startsWith(LOCKED_PREFIX_V5) || trimmed.startsWith(LOCKED_PREFIX_V4)
        }

        @OptIn(ExperimentalSerializationApi::class)
        private val prettyArgJson: Json = Json {
            encodeDefaults = true
            prettyPrint = true
            prettyPrintIndent = "  "
            ignoreUnknownKeys = true
        }

        private val lenientArgJson: Json = Json {
            ignoreUnknownKeys = true
            encodeDefaults = true
            coerceInputValues = true
            isLenient = true
        }

        private fun deriveKeyV6(password: String, salt: ByteArray): SecretKeySpec {
            val factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
            val spec = PBEKeySpec(password.toCharArray(), salt, PBKDF2_ITERATIONS, 256)
            return try {
                SecretKeySpec(factory.generateSecret(spec).encoded, "AES")
            } finally {
                spec.clearPassword()
            }
        }

        private fun encryptAesGcmV6(plainBytes: ByteArray, password: String): String {
            val rng = SecureRandom()
            val salt = ByteArray(PBKDF2_SALT_LEN).also { rng.nextBytes(it) }
            val iv = ByteArray(GCM_IV_LEN).also { rng.nextBytes(it) }
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, deriveKeyV6(password, salt), GCMParameterSpec(GCM_TAG_BITS, iv))
            val encrypted = cipher.doFinal(plainBytes)
            val combined = ByteArray(salt.size + iv.size + encrypted.size)
            System.arraycopy(salt, 0, combined, 0, salt.size)
            System.arraycopy(iv, 0, combined, salt.size, iv.size)
            System.arraycopy(encrypted, 0, combined, salt.size + iv.size, encrypted.size)
            return Base64.getEncoder().encodeToString(combined)
        }

        private fun decryptAesGcmV6(encoded: String, password: String): String {
            require(password.isNotBlank()) { "Contraseña requerida para perfil .arg v6" }
            val combined = Base64.getDecoder().decode(encoded.trim())
            require(combined.size > PBKDF2_SALT_LEN + GCM_IV_LEN) { "Invalid V6 ciphertext" }
            val salt = combined.copyOfRange(0, PBKDF2_SALT_LEN)
            val iv = combined.copyOfRange(PBKDF2_SALT_LEN, PBKDF2_SALT_LEN + GCM_IV_LEN)
            val cipherBytes = combined.copyOfRange(PBKDF2_SALT_LEN + GCM_IV_LEN, combined.size)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, deriveKeyV6(password, salt), GCMParameterSpec(GCM_TAG_BITS, iv))
            return String(cipher.doFinal(cipherBytes), Charsets.UTF_8)
        }

        private fun aesKeyV5Legacy(): SecretKeySpec {
            val digest = MessageDigest.getInstance("SHA-256").digest(LOCK_SEED_V5.toByteArray(Charsets.UTF_8))
            return SecretKeySpec(digest, "AES")
        }

        private fun decryptAesGcmV5Legacy(encoded: String): String {
            val combined = Base64.getDecoder().decode(encoded.trim())
            require(combined.size > GCM_IV_LEN) { "Invalid V5 ciphertext" }
            val iv = combined.copyOfRange(0, GCM_IV_LEN)
            val cipherBytes = combined.copyOfRange(GCM_IV_LEN, combined.size)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, aesKeyV5Legacy(), GCMParameterSpec(GCM_TAG_BITS, iv))
            return String(cipher.doFinal(cipherBytes), Charsets.UTF_8)
        }

        private fun xorBytesV4(data: ByteArray): ByteArray = ByteArray(data.size) { i ->
            (data[i].toInt() xor LOCK_KEY_V4[i % LOCK_KEY_V4.size].toInt()).toByte()
        }

        fun fromArgJson(raw: String, importPassword: String = ""): AeroProfile? = runCatching {
            val trimmed = raw.trim()
            val jsonSource = when {
                trimmed.startsWith(LOCKED_PREFIX_V6) -> {
                    decryptAesGcmV6(trimmed.removePrefix(LOCKED_PREFIX_V6), importPassword)
                }
                trimmed.startsWith(LOCKED_PREFIX_V5) -> {
                    decryptAesGcmV5Legacy(trimmed.removePrefix(LOCKED_PREFIX_V5))
                }
                trimmed.startsWith(LOCKED_PREFIX_V4) -> {
                    val payloadB64 = trimmed.removePrefix(LOCKED_PREFIX_V4).trim()
                    val decoded = Base64.getDecoder().decode(payloadB64)
                    String(xorBytesV4(decoded), Charsets.UTF_8)
                }
                else -> trimmed
            }

            PureJsonParser.ensureSafeJsonDepth(jsonSource)
            val rootEl = lenientArgJson.parseToJsonElement(jsonSource)
            val rootObj = rootEl as? JsonObject ?: return@runCatching null

            val appTag = (rootObj["app"] as? JsonPrimitive)?.contentOrNull
            val isAeroArg = appTag == "AERO_TUNNEL_PRO" ||
                "tunnelMethod" in rootObj ||
                "ecosystem" in rootObj ||
                "payload" in rootObj ||
                "connectionMode" in rootObj
            if (!isAeroArg) return@runCatching null

            val decoded = lenientArgJson.decodeFromJsonElement(serializer(), rootObj)
            val normalizedServer = decoded.embeddedServer
                ?.takeIf { (it.host.isNotBlank() || it.name.isNotBlank()) && it.id !in AeroServerRepository.DEMO_SERVER_IDS }
                ?.normalized(fallbackId = "arg_${System.currentTimeMillis()}")

            decoded.copy(
                dnsPrimary = decoded.dnsPrimary.ifBlank { "1.1.1.1" },
                dnsSecondary = decoded.dnsSecondary.ifBlank { "1.0.0.1" },
                sniHost = decoded.sniHost.ifBlank { "cdn.aerotunnel.net" },
                proxyPort = decoded.proxyPort.coerceIn(1, 65535),
                remoteProxyPort = decoded.remoteProxyPort.coerceIn(1, 65535),
                mtu = decoded.mtu.coerceIn(1200, 1500),
                dnsMode = decoded.dnsMode.ifBlank { "UDP" },
                splitTunnelMode = decoded.splitTunnelMode.ifBlank { "ALL" },
                splitTunnelPackages = decoded.splitTunnelPackages
                    .map { it.trim() }
                    .filter { it.isNotEmpty() },
                pcapOverIpPort = decoded.pcapOverIpPort.coerceIn(1024, 65535),
                embeddedServer = normalizedServer
            )
        }.getOrNull()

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

/**
 * Adaptador ligero sobre `kotlinx.serialization.json` con protección explícita
 * de profundidad máxima de anidamiento para parsear objetos JSON arbitrarios
 * (p. ej. Xray-core JSON y payloads VMess).
 */
internal class PureJsonParser(private val src: String) {

    companion object {
        private const val MAX_JSON_DEPTH = 64
        private val strictJson: Json = Json {
            isLenient = false
        }

        internal fun ensureSafeJsonDepth(text: String) {
            var depth = 0
            var inString = false
            var escaped = false
            for (ch in text) {
                if (inString) {
                    if (escaped) {
                        escaped = false
                    } else if (ch == '\\') {
                        escaped = true
                    } else if (ch == '"') {
                        inString = false
                    }
                } else {
                    when (ch) {
                        '"' -> inString = true
                        '{', '[' -> {
                            depth++
                            if (depth > MAX_JSON_DEPTH) {
                                throw IllegalArgumentException("JSON nesting too deep")
                            }
                        }
                        '}', ']' -> {
                            if (depth > 0) depth--
                        }
                    }
                }
            }
        }

        private fun toKotlinValue(element: JsonElement): Any? = when (element) {
            is JsonNull -> null
            is JsonObject -> LinkedHashMap<String, Any?>(element.size).apply {
                element.forEach { (k, v) -> put(k, toKotlinValue(v)) }
            }
            is JsonArray -> ArrayList<Any?>(element.size).apply {
                element.forEach { add(toKotlinValue(it)) }
            }
            is JsonPrimitive -> {
                if (element.isString) {
                    element.content
                } else {
                    element.booleanOrNull
                        ?: element.longOrNull
                        ?: element.doubleOrNull
                        ?: element.content
                }
            }
        }
    }

    fun parseRootObject(): Map<String, Any?>? {
        ensureSafeJsonDepth(src)
        val el = runCatching { strictJson.parseToJsonElement(src) }.getOrNull() ?: return null
        val obj = el as? JsonObject ?: return null
        @Suppress("UNCHECKED_CAST")
        return toKotlinValue(obj) as Map<String, Any?>
    }
}

class AeroPrefs(private val context: Context) : SshHostKeyStore {
    private val prefs = context.getSharedPreferences("aerotunnel_prefs", Context.MODE_PRIVATE)

    companion object {
        private val storageJson: Json = Json {
            ignoreUnknownKeys = true
            encodeDefaults = true
            coerceInputValues = true
            isLenient = true
        }
        private val stringMapSerializer = MapSerializer(String.serializer(), String.serializer())
        private val stringListSerializer = ListSerializer(String.serializer())
        private val serverListSerializer = ListSerializer(AeroServer.serializer())
        private val firewallRuleListSerializer = ListSerializer(FirewallRule.serializer())
    }

    @Synchronized
    override fun getFingerprint(hostKeyId: String): String? {
        val raw = prefs.getString("ssh_known_hosts_json", null) ?: return null
        return runCatching {
            val map = storageJson.decodeFromString(stringMapSerializer, raw)
            map[hostKeyId]?.takeIf { it.isNotBlank() }
        }.getOrNull()
    }

    @Synchronized
    override fun saveFingerprint(hostKeyId: String, sha256Fingerprint: String) {
        val map = runCatching {
            val raw = prefs.getString("ssh_known_hosts_json", null)
            if (raw.isNullOrBlank()) linkedMapOf<String, String>()
            else LinkedHashMap(storageJson.decodeFromString(stringMapSerializer, raw))
        }.getOrElse { linkedMapOf() }
        map[hostKeyId] = sha256Fingerprint
        prefs.edit()
            .putString("ssh_known_hosts_json", storageJson.encodeToString(stringMapSerializer, map))
            .apply()
    }

    @Synchronized
    override fun clearAll() {
        prefs.edit().remove("ssh_known_hosts_json").apply()
    }

    fun isImportedProfileLocked(): Boolean =
        prefs.getBoolean("is_imported_locked", false)

    fun setImportedProfileLocked(locked: Boolean) {
        prefs.edit().putBoolean("is_imported_locked", locked).apply()
    }

    private fun internalArgFile(): File {
        val dir = File(context.filesDir, "profiles").apply { mkdirs() }
        return File(dir, "aerotunnel_profile.arg")
    }

    private fun legacyExternalArgFile(): File? =
        context.getExternalFilesDir(null)?.let { File(it, "aerotunnel_profile.arg") }

    private fun cleanupLegacyExternalArgFile() {
        runCatching {
            val legacy = legacyExternalArgFile()
            if (legacy != null && legacy.exists()) {
                legacy.delete()
            }
        }
    }

    fun resetProfileToDefaults() {
        prefs.edit()
            .remove("is_locked")
            .remove("is_imported_locked")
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
        runCatching {
            val internal = internalArgFile()
            if (internal.exists()) internal.delete()
        }
        cleanupLegacyExternalArgFile()
    }

    fun saveProfile(profile: AeroProfile): Boolean {
        val encryptedProxyPass = try {
            AeroSecretStore.encrypt(profile.remoteProxyPass)
        } catch (err: SecretStorageException) {
            runCatching { Log.e("AeroPrefs", "Error cifrando remoteProxyPass: ${err.message}") }
            return false
        }
        val pkgJson = storageJson.encodeToString(stringListSerializer, profile.splitTunnelPackages)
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
            .putString("remote_proxy_pass", encryptedProxyPass)
            .putBoolean("enable_payload", profile.enablePayload)
            .putBoolean("enable_ssl_sni", profile.enableSslSni)
            .putBoolean("enable_remote_proxy", profile.enableRemoteProxy)
            .putBoolean("enable_tls_fragment", profile.enableTlsFragment)
            .putBoolean("enable_ipv6", profile.enableIpv6)
            .putBoolean("bypass_lan", profile.bypassLan)
            .putInt("mtu", profile.mtu)
            .putString("dns_mode", profile.dnsMode)
            .putString("split_tunnel_mode", profile.splitTunnelMode)
            .putString("split_tunnel_packages_json", pkgJson)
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
        return true
    }

    fun loadProfile(): AeroProfile {
        val pkgs = runCatching {
            val rawArr = prefs.getString("split_tunnel_packages_json", "[]") ?: "[]"
            storageJson.decodeFromString(stringListSerializer, rawArr)
                .map { it.trim() }
                .filter { it.isNotEmpty() }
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

    fun saveCustomServers(list: List<AeroServer>): Boolean {
        val encoded = try {
            encodeCustomServersJson(list)
        } catch (err: SecretStorageException) {
            runCatching { Log.e("AeroPrefs", "Error cifrando nodos personalizados: ${err.message}") }
            return false
        }
        prefs.edit().putString("custom_servers_json", encoded).apply()
        return true
    }

    fun loadCustomServers(): List<AeroServer> {
        val raw = prefs.getString("custom_servers_json", null) ?: return emptyList()
        return decodeCustomServersJson(raw)
    }

    fun saveCachedRemoteServers(list: List<AeroServer>): Boolean {
        val encoded = try {
            encodeCustomServersJson(list)
        } catch (err: SecretStorageException) {
            runCatching { Log.e("AeroPrefs", "Error cifrando caché de nodos remotos: ${err.message}") }
            return false
        }
        prefs.edit().putString("cached_remote_servers_json", encoded).apply()
        return true
    }

    fun loadCachedRemoteServers(): List<AeroServer> {
        val raw = prefs.getString("cached_remote_servers_json", null) ?: return emptyList()
        return decodeCustomServersJson(raw)
    }

    fun saveFirewallRules(rules: List<FirewallRule>) {
        val encoded = storageJson.encodeToString(firewallRuleListSerializer, rules)
        prefs.edit().putString("firewall_rules_json", encoded).apply()
    }

    fun loadFirewallRules(): List<FirewallRule> {
        val raw = prefs.getString("firewall_rules_json", null) ?: return emptyList()
        return decodeFirewallRulesJson(raw)
    }

    internal fun encodeCustomServersJson(list: List<AeroServer>): String =
        storageJson.encodeToString(serverListSerializer, list.map { it.withEncryptedSecrets() })

    fun writeExportedArgRaw(rawPayload: String): File {
        val file = internalArgFile()
        file.writeText(rawPayload)
        cleanupLegacyExternalArgFile()
        return file
    }

    fun exportArgFile(profile: AeroProfile, exportPassword: String = ""): File =
        writeExportedArgRaw(profile.toArgJson(exportPassword = exportPassword))

    fun readExportedArgRaw(): String? {
        val internal = internalArgFile()
        if (internal.exists()) return internal.readText()
        val legacy = legacyExternalArgFile()
        if (legacy != null && legacy.exists()) return legacy.readText()
        return null
    }

    fun readExportedArgFile(importPassword: String = ""): AeroProfile? {
        val raw = readExportedArgRaw() ?: return null
        return AeroProfile.fromArgJson(raw, importPassword = importPassword)
    }
}

internal fun decodeCustomServersJson(raw: String): List<AeroServer> = runCatching {
    val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
        coerceInputValues = true
        isLenient = true
    }
    val arr = json.parseToJsonElement(raw) as? JsonArray ?: return@runCatching emptyList()
    buildList {
        arr.forEachIndexed { index, element ->
            val decoded = runCatching {
                json.decodeFromJsonElement(AeroServer.serializer(), element)
            }.getOrNull() ?: return@forEachIndexed
            if (decoded.id in AeroServerRepository.DEMO_SERVER_IDS) return@forEachIndexed
            if (decoded.name.isBlank() && decoded.host.isBlank()) return@forEachIndexed
            add(decoded.withDecryptedSecrets().normalized(fallbackId = "custom_$index"))
        }
    }
}.getOrDefault(emptyList())

internal fun decodeFirewallRulesJson(raw: String): List<FirewallRule> = runCatching {
    val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
        coerceInputValues = true
        isLenient = true
    }
    val arr = json.parseToJsonElement(raw) as? JsonArray ?: return@runCatching emptyList()
    buildList {
        arr.forEachIndexed { index, element ->
            val decoded = runCatching {
                json.decodeFromJsonElement(FirewallRule.serializer(), element)
            }.getOrNull() ?: return@forEachIndexed
            val cleanVal = decoded.value.trim()
            if (cleanVal.isEmpty()) return@forEachIndexed
            add(
                decoded.copy(
                    id = decoded.id.ifBlank { "fw_$index" },
                    value = cleanVal
                )
            )
        }
    }
}.getOrDefault(emptyList())
