package com.aerotunnel.app.inspector

import com.aerotunnel.app.data.FirewallRule
import com.aerotunnel.app.data.FirewallRuleType
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap

data class FirewallDecision(
    val allowed: Boolean,
    val reason: String = ""
)

object AeroFirewallEngine {

    val AD_TRACKER_DOMAINS: Set<String> = setOf(
        "doubleclick.net",
        "ad.doubleclick.net",
        "stats.g.doubleclick.net",
        "googlesyndication.com",
        "pagead2.googlesyndication.com",
        "googleadservices.com",
        "adservice.google.com",
        "app-measurement.com",
        "analytics.google.com",
        "ads.facebook.com",
        "an.facebook.com",
        "pixel.facebook.com",
        "ads.tiktok.com",
        "analytics.tiktok.com",
        "log-va.tiktokv.com",
        "analytics.adjust.com",
        "app.adjust.com",
        "ads.mopub.com",
        "ads.unity3d.com",
        "unityads.unity3d.com",
        "applovin.com",
        "d.applovin.com",
        "rt.applovin.com",
        "vungle.com",
        "api.vungle.com",
        "ironsrc.com",
        "outcome-ssp.supersonicads.com",
        "chartboost.com",
        "flurry.com",
        "data.flurry.com",
        "crashlytics.com",
        "firebase-settings.crashlytics.com",
        "mixpanel.com",
        "api.mixpanel.com",
        "amplitude.com",
        "api2.amplitude.com",
        "branch.io",
        "api2.branch.io",
        "appsflyer.com",
        "t.appsflyer.com",
        "scorecardresearch.com",
        "taboola.com",
        "outbrain.com",
        "criteo.com",
        "rubiconproject.com",
        "pubmatic.com",
        "openx.net",
        "amazon-adsystem.com",
        "telemetry.mozilla.org",
        "events.data.microsoft.com",
        "vortex.data.microsoft.com",
        "settings-win.data.microsoft.com"
    )

    private data class CompiledIpRule(
        val original: String,
        val isIpv6: Boolean,
        val prefixLen: Int,
        val v4Network: Int = 0,
        val v4Mask: Int = 0,
        val v6Bytes: ByteArray = ByteArray(0)
    )

    private data class CompiledFirewallState(
        val blockedPackages: Map<String, String>,
        val blockedUids: Map<Int, String>,
        val blockedDomains: Map<String, String>,
        val ipRules: List<CompiledIpRule>
    ) {
        companion object {
            val EMPTY = CompiledFirewallState(emptyMap(), emptyMap(), emptyMap(), emptyList())
        }
    }

    @Volatile
    var enabled: Boolean = false

    @Volatile
    var adBlockEnabled: Boolean = false

    @Volatile
    private var compiledState: CompiledFirewallState = CompiledFirewallState.EMPTY

    @Volatile
    private var rulesSnapshot: List<FirewallRule> = emptyList()

    private val stateLock = Any()
    private val packageUidMap = ConcurrentHashMap<String, Int>()

    fun configure(
        firewallEnabled: Boolean,
        adBlocklistEnabled: Boolean,
        newRules: List<FirewallRule>
    ) {
        synchronized(stateLock) {
            enabled = firewallEnabled
            adBlockEnabled = adBlocklistEnabled
            rulesSnapshot = newRules.toList()
            rebuildCompiledStateLocked()
        }
    }

    fun updateRules(newRules: List<FirewallRule>) {
        synchronized(stateLock) {
            rulesSnapshot = newRules.toList()
            rebuildCompiledStateLocked()
        }
    }

    fun currentRules(): List<FirewallRule> = rulesSnapshot

    fun setPackageUidMapping(pkg: String, uid: Int) {
        if (pkg.isNotBlank() && uid >= 0) {
            synchronized(stateLock) {
                packageUidMap[pkg.trim().lowercase(Locale.US)] = uid
                if (rulesSnapshot.any { it.enabled && it.type == FirewallRuleType.APP }) {
                    rebuildCompiledStateLocked()
                }
            }
        }
    }

    fun setPackageUidMappings(mappings: Map<String, Int>) {
        if (mappings.isEmpty()) return
        synchronized(stateLock) {
            var changed = false
            mappings.forEach { (pkg, uid) ->
                if (pkg.isNotBlank() && uid >= 0) {
                    val norm = pkg.trim().lowercase(Locale.US)
                    if (packageUidMap.put(norm, uid) != uid) {
                        changed = true
                    }
                }
            }
            if (changed && rulesSnapshot.any { it.enabled && it.type == FirewallRuleType.APP }) {
                rebuildCompiledStateLocked()
            }
        }
    }

    fun clearPackageUidMap() {
        synchronized(stateLock) {
            packageUidMap.clear()
            if (rulesSnapshot.any { it.enabled && it.type == FirewallRuleType.APP }) {
                rebuildCompiledStateLocked()
            }
        }
    }

    private fun rebuildCompiledStateLocked() {
        val pkgMap = HashMap<String, String>()
        val uidMap = HashMap<Int, String>()
        val domMap = HashMap<String, String>()
        val ips = ArrayList<CompiledIpRule>()

        for (rule in rulesSnapshot) {
            if (!rule.enabled) continue
            val valStr = rule.value.trim()
            if (valStr.isEmpty()) continue
            when (rule.type) {
                FirewallRuleType.APP -> {
                    val lower = valStr.lowercase(Locale.US)
                    pkgMap[lower] = valStr
                    val numericUid = valStr.toIntOrNull()
                    if (numericUid != null && numericUid >= 0) {
                        uidMap[numericUid] = valStr
                    } else {
                        packageUidMap[lower]?.let { mappedUid ->
                            uidMap[mappedUid] = valStr
                        }
                    }
                }
                FirewallRuleType.DOMAIN -> {
                    val norm = normalizeDomain(valStr)
                    if (norm.isNotEmpty()) {
                        domMap[norm] = valStr
                    }
                }
                FirewallRuleType.IP_CIDR -> {
                    compileIpRule(valStr)?.let { ips.add(it) }
                }
            }
        }

        compiledState = CompiledFirewallState(
            blockedPackages = pkgMap,
            blockedUids = uidMap,
            blockedDomains = domMap,
            ipRules = ips
        )
    }

    fun evaluate(
        uid: Int,
        packageName: String,
        dstIp: String,
        hostName: String
    ): FirewallDecision {
        if (!enabled && !adBlockEnabled) {
            return FirewallDecision(allowed = true)
        }

        val cleanHost = normalizeDomain(hostName)
        val cleanIp = dstIp.trim()
        val cleanPkg = packageName.trim().lowercase(Locale.US)

        if (enabled) {
            val state = compiledState
            if (uid >= 0) {
                state.blockedUids[uid]?.let { label ->
                    return FirewallDecision(false, "Firewall App: $label")
                }
            }
            if (cleanPkg.isNotEmpty()) {
                state.blockedPackages[cleanPkg]?.let { label ->
                    return FirewallDecision(false, "Firewall App: $label")
                }
            }
            if (cleanHost.isNotEmpty() && state.blockedDomains.isNotEmpty()) {
                findMatchingDomainValue(cleanHost, state.blockedDomains)?.let { label ->
                    return FirewallDecision(false, "Firewall Dominio: $label")
                }
            }
            if (cleanIp.isNotEmpty() && state.ipRules.isNotEmpty()) {
                val ipV4 = ipv4ToInt(cleanIp)
                val ipV6 = if (ipV4 == null) parseIpv6ToBytes(cleanIp) else null
                for (ipRule in state.ipRules) {
                    val matched = when {
                        !ipRule.isIpv6 && ipV4 != null -> (ipV4 and ipRule.v4Mask) == ipRule.v4Network
                        ipRule.isIpv6 && ipV6 != null -> matchesPrefixBytes(ipV6, ipRule.v6Bytes, ipRule.prefixLen)
                        else -> false
                    }
                    if (matched) {
                        return FirewallDecision(false, "Firewall IP: ${ipRule.original}")
                    }
                }
            }
        }

        if (adBlockEnabled && cleanHost.isNotEmpty()) {
            findMatchingDomainInSet(cleanHost, AD_TRACKER_DOMAINS)?.let { adDomain ->
                return FirewallDecision(false, "AdBlock/Tracker: $adDomain")
            }
        }

        return FirewallDecision(allowed = true)
    }

    fun matchesDomain(domain: String, rulePattern: String): Boolean {
        val cleanDomain = normalizeDomain(domain)
        val cleanPattern = normalizeDomain(rulePattern)
        if (cleanDomain.isEmpty() || cleanPattern.isEmpty()) return false
        return cleanDomain == cleanPattern || cleanDomain.endsWith(".$cleanPattern")
    }

    fun matchesIpOrCidr(ip: String, rule: String): Boolean {
        val compiled = compileIpRule(rule.trim()) ?: return false
        val cleanIp = ip.trim()
        if (cleanIp.isEmpty()) return false
        return if (!compiled.isIpv6) {
            val v4 = ipv4ToInt(cleanIp) ?: return false
            (v4 and compiled.v4Mask) == compiled.v4Network
        } else {
            val v6 = parseIpv6ToBytes(cleanIp) ?: return false
            matchesPrefixBytes(v6, compiled.v6Bytes, compiled.prefixLen)
        }
    }

    private fun normalizeDomain(raw: String): String = raw.trim()
        .removePrefix("*.")
        .removePrefix(".")
        .trimEnd('.')
        .lowercase(Locale.US)

    private fun findMatchingDomainValue(cleanHost: String, map: Map<String, String>): String? {
        var idx = 0
        while (true) {
            val candidate = if (idx == 0) cleanHost else cleanHost.substring(idx)
            map[candidate]?.let { return it }
            val dot = cleanHost.indexOf('.', idx)
            if (dot < 0 || dot + 1 >= cleanHost.length) break
            idx = dot + 1
        }
        return null
    }

    private fun findMatchingDomainInSet(cleanHost: String, set: Set<String>): String? {
        var idx = 0
        while (true) {
            val candidate = if (idx == 0) cleanHost else cleanHost.substring(idx)
            if (candidate in set) return candidate
            val dot = cleanHost.indexOf('.', idx)
            if (dot < 0 || dot + 1 >= cleanHost.length) break
            idx = dot + 1
        }
        return null
    }

    private fun compileIpRule(rawRule: String): CompiledIpRule? {
        val cleanRule = rawRule.trim()
        if (cleanRule.isEmpty()) return null
        val hasSlash = cleanRule.contains('/')
        val netPart = if (hasSlash) cleanRule.substringBefore('/').trim() else cleanRule
        val prefixPart = if (hasSlash) cleanRule.substringAfter('/', "").trim().toIntOrNull() else null
        if (hasSlash && prefixPart == null) return null

        val v4 = ipv4ToInt(netPart)
        if (v4 != null) {
            val prefix = prefixPart ?: 32
            if (prefix !in 0..32) return null
            val mask = if (prefix == 0) 0 else (-1 shl (32 - prefix))
            return CompiledIpRule(
                original = cleanRule,
                isIpv6 = false,
                prefixLen = prefix,
                v4Network = v4 and mask,
                v4Mask = mask
            )
        }

        val v6 = parseIpv6ToBytes(netPart) ?: return null
        val prefix = prefixPart ?: 128
        if (prefix !in 0..128) return null
        return CompiledIpRule(
            original = cleanRule,
            isIpv6 = true,
            prefixLen = prefix,
            v6Bytes = v6
        )
    }

    private fun matchesPrefixBytes(addr: ByteArray, net: ByteArray, prefixLen: Int): Boolean {
        if (addr.size != 16 || net.size != 16) return false
        val fullBytes = prefixLen / 8
        for (i in 0 until fullBytes) {
            if (addr[i] != net[i]) return false
        }
        val remBits = prefixLen % 8
        if (remBits != 0) {
            val mask = (0xFF shl (8 - remBits)) and 0xFF
            if ((addr[fullBytes].toInt() and mask) != (net[fullBytes].toInt() and mask)) {
                return false
            }
        }
        return true
    }

    private fun parseIpv6ToBytes(ip: String): ByteArray? {
        var clean = ip.trim().trim('[', ']')
        val zoneIdx = clean.indexOf('%')
        if (zoneIdx >= 0) {
            clean = clean.substring(0, zoneIdx)
        }
        if (clean.isEmpty() || !clean.contains(':')) return null

        val doubleColonIdx = clean.indexOf("::")
        if (doubleColonIdx >= 0 && clean.indexOf("::", doubleColonIdx + 2) >= 0) return null

        val headGroups = ArrayList<Int>(8)
        val tailGroups = ArrayList<Int>(8)

        fun parseSegment(seg: String, out: MutableList<Int>): Boolean {
            if (seg.isEmpty()) return true
            val parts = seg.split(':')
            for (idx in parts.indices) {
                val part = parts[idx]
                if (part.isEmpty()) return false
                if (part.contains('.')) {
                    if (idx != parts.lastIndex) return false
                    val v4 = ipv4ToInt(part) ?: return false
                    out.add((v4 ushr 16) and 0xFFFF)
                    out.add(v4 and 0xFFFF)
                } else {
                    if (part.length > 4) return false
                    val group = part.toIntOrNull(16) ?: return false
                    if (group !in 0..0xFFFF) return false
                    out.add(group)
                }
            }
            return true
        }

        if (doubleColonIdx >= 0) {
            val left = clean.substring(0, doubleColonIdx)
            val right = clean.substring(doubleColonIdx + 2)
            if (!parseSegment(left, headGroups)) return null
            if (!parseSegment(right, tailGroups)) return null
            if (headGroups.size + tailGroups.size > 8) return null
        } else {
            if (!parseSegment(clean, headGroups)) return null
            if (headGroups.size != 8) return null
        }

        val out = ByteArray(16)
        val zeroGroups = 8 - headGroups.size - tailGroups.size
        var pos = 0
        for (g in headGroups) {
            out[pos++] = ((g ushr 8) and 0xFF).toByte()
            out[pos++] = (g and 0xFF).toByte()
        }
        pos += zeroGroups * 2
        for (g in tailGroups) {
            out[pos++] = ((g ushr 8) and 0xFF).toByte()
            out[pos++] = (g and 0xFF).toByte()
        }
        return out
    }

    private fun ipv4ToInt(ip: String): Int? {
        val parts = ip.split(".")
        if (parts.size != 4) return null
        var acc = 0
        for (p in parts) {
            val octet = p.toIntOrNull() ?: return null
            if (octet !in 0..255) return null
            acc = (acc shl 8) or octet
        }
        return acc
    }

    fun getBlockedDomains(): List<String> {
        val set = LinkedHashSet<String>()
        if (enabled) {
            rulesSnapshot.filter { it.enabled && it.type == FirewallRuleType.DOMAIN }
                .mapNotNull { it.value.trim().removePrefix("*.").removePrefix(".").takeIf { s -> s.isNotEmpty() } }
                .forEach { set += "domain:$it" }
        }
        if (adBlockEnabled) {
            AD_TRACKER_DOMAINS.forEach { set += "domain:$it" }
        }
        return set.toList()
    }

    fun getBlockedIps(): List<String> {
        if (!enabled) return emptyList()
        return rulesSnapshot.filter { it.enabled && it.type == FirewallRuleType.IP_CIDR }
            .mapNotNull { it.value.trim().takeIf { s -> s.isNotEmpty() } }
            .distinct()
    }
}
