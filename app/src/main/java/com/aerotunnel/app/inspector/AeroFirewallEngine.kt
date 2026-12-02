package com.aerotunnel.app.inspector

import com.aerotunnel.app.data.FirewallRule
import com.aerotunnel.app.data.FirewallRuleType
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList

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
        "graph.facebook.com",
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

    @Volatile
    var enabled: Boolean = false

    @Volatile
    var adBlockEnabled: Boolean = false

    private val rules = CopyOnWriteArrayList<FirewallRule>()
    private val packageUidMap = ConcurrentHashMap<String, Int>()

    fun configure(
        firewallEnabled: Boolean,
        adBlocklistEnabled: Boolean,
        newRules: List<FirewallRule>
    ) {
        enabled = firewallEnabled
        adBlockEnabled = adBlocklistEnabled
        rules.clear()
        rules.addAll(newRules)
    }

    fun updateRules(newRules: List<FirewallRule>) {
        rules.clear()
        rules.addAll(newRules)
    }

    fun currentRules(): List<FirewallRule> = rules.toList()

    fun setPackageUidMapping(pkg: String, uid: Int) {
        if (pkg.isNotBlank() && uid >= 0) {
            packageUidMap[pkg.trim()] = uid
        }
    }

    fun clearPackageUidMap() {
        packageUidMap.clear()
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

        val cleanHost = hostName.trim().lowercase(Locale.US)
        val cleanIp = dstIp.trim()
        val cleanPkg = packageName.trim()

        if (enabled) {
            for (rule in rules) {
                if (!rule.enabled) continue
                val valStr = rule.value.trim()
                if (valStr.isEmpty()) continue
                when (rule.type) {
                    FirewallRuleType.APP -> {
                        val ruleUid = packageUidMap[valStr]
                        if ((cleanPkg.isNotEmpty() && cleanPkg.equals(valStr, ignoreCase = true)) ||
                            (uid >= 0 && ruleUid != null && ruleUid == uid) ||
                            (uid >= 0 && valStr == uid.toString())
                        ) {
                            return FirewallDecision(false, "Firewall App: $valStr")
                        }
                    }
                    FirewallRuleType.DOMAIN -> {
                        if (cleanHost.isNotEmpty() && matchesDomain(cleanHost, valStr)) {
                            return FirewallDecision(false, "Firewall Dominio: $valStr")
                        }
                    }
                    FirewallRuleType.IP_CIDR -> {
                        if (cleanIp.isNotEmpty() && matchesIpOrCidr(cleanIp, valStr)) {
                            return FirewallDecision(false, "Firewall IP: $valStr")
                        }
                    }
                }
            }
        }

        if (adBlockEnabled && cleanHost.isNotEmpty()) {
            for (adDomain in AD_TRACKER_DOMAINS) {
                if (matchesDomain(cleanHost, adDomain)) {
                    return FirewallDecision(false, "AdBlock/Tracker: $adDomain")
                }
            }
        }

        return FirewallDecision(allowed = true)
    }

    fun matchesDomain(domain: String, rulePattern: String): Boolean {
        val cleanDomain = domain.trim().trimEnd('.').lowercase(Locale.US)
        val cleanPattern = rulePattern.trim()
            .removePrefix("*.")
            .removePrefix(".")
            .trimEnd('.')
            .lowercase(Locale.US)
        if (cleanDomain.isEmpty() || cleanPattern.isEmpty()) return false
        return cleanDomain == cleanPattern || cleanDomain.endsWith(".$cleanPattern")
    }

    fun matchesIpOrCidr(ip: String, rule: String): Boolean {
        val cleanIp = ip.trim()
        val cleanRule = rule.trim()
        if (cleanIp.isEmpty() || cleanRule.isEmpty()) return false
        if (!cleanRule.contains("/")) {
            return cleanIp.equals(cleanRule, ignoreCase = true)
        }
        val netStr = cleanRule.substringBefore("/").trim()
        val prefix = cleanRule.substringAfter("/", "").trim().toIntOrNull() ?: return false
        if (prefix !in 0..32) return false
        val ipInt = ipv4ToInt(cleanIp) ?: return false
        val netInt = ipv4ToInt(netStr) ?: return false
        val mask = if (prefix == 0) 0 else (-1 shl (32 - prefix))
        return (ipInt and mask) == (netInt and mask)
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
            rules.filter { it.enabled && it.type == FirewallRuleType.DOMAIN }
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
        return rules.filter { it.enabled && it.type == FirewallRuleType.IP_CIDR }
            .mapNotNull { it.value.trim().takeIf { s -> s.isNotEmpty() } }
            .distinct()
    }
}
