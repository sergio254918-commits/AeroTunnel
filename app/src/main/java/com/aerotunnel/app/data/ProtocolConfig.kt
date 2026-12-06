package com.aerotunnel.app.data

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.util.Locale

val aeroJsonFormat: Json = Json {
    ignoreUnknownKeys = true
    encodeDefaults = true
}

@Serializable
data class XrayTransportConfig(
    val network: String = "ws",
    val path: String = "/vmess",
    val grpcMode: String = "gun",
    val httpHostHeader: String = "",
    val tls: Boolean = true,
    val sni: String = "",
    val allowInsecure: Boolean = false,
    val alpn: String = "h3",
    val fingerprint: String = "chrome",
    val muxEnabled: Boolean = false,
    val muxConcurrency: Int = 8
)

@Serializable
data class RealityConfig(
    val publicKey: String = "",
    val shortId: String = "",
    val fingerprint: String = "chrome",
    val spiderX: String = ""
)

@Serializable
data class RemoteProxyConfig(
    val host: String = "",
    val port: Int = 8080,
    val user: String = "",
    val pass: String = ""
)

@Serializable
sealed interface ProtocolConfig {

    @Serializable
    @SerialName("VMESS")
    data class VmessConfig(
        val uuid: String = "",
        val alterId: Int = 0,
        val security: String = "auto",
        val transport: XrayTransportConfig = XrayTransportConfig()
    ) : ProtocolConfig

    @Serializable
    @SerialName("VLESS")
    data class VlessConfig(
        val uuid: String = "",
        val flow: String = "",
        val transport: XrayTransportConfig = XrayTransportConfig(),
        val reality: RealityConfig = RealityConfig()
    ) : ProtocolConfig

    @Serializable
    @SerialName("TROJAN")
    data class TrojanConfig(
        val password: String = "",
        val flow: String = "",
        val transport: XrayTransportConfig = XrayTransportConfig(),
        val reality: RealityConfig = RealityConfig()
    ) : ProtocolConfig

    @Serializable
    @SerialName("SHADOWSOCKS")
    data class ShadowsocksConfig(
        val password: String = "",
        val method: String = "aes-256-gcm",
        val transport: XrayTransportConfig = XrayTransportConfig(network = "tcp", path = "/")
    ) : ProtocolConfig

    @Serializable
    @SerialName("WIREGUARD")
    data class WireGuardConfig(
        val privateKey: String = "",
        val publicKey: String = "",
        val localAddress: String = "10.66.66.2/32",
        val reservedOrFlow: String = "",
        val tls: Boolean = false,
        val network: String = "udp"
    ) : ProtocolConfig

    @Serializable
    @SerialName("HYSTERIA2")
    data class Hysteria2Config(
        val password: String = "",
        val sni: String = "",
        val allowInsecure: Boolean = false,
        val obfsType: String = "",
        val obfsPassword: String = "",
        val portHopping: String = "",
        val upMbps: Int = 100,
        val downMbps: Int = 100,
        val alpn: String = "h3",
        val network: String = "udp"
    ) : ProtocolConfig

    @Serializable
    @SerialName("SSH")
    data class SshConfig(
        val protocolTag: String = "SSH",
        val username: String = "",
        val password: String = "",
        val privateKeyPem: String = "",
        val compression: Boolean = false,
        val tls: Boolean = true,
        val sni: String = "",
        val allowInsecure: Boolean = false,
        val udpgwPort: Int = 7300,
        val nsDomain: String = "",
        val dnsPublicKey: String = "",
        val slowDnsResolver: String = "1.1.1.1"
    ) : ProtocolConfig

    @Serializable
    @SerialName("XRAY_JSON")
    data class XrayJsonConfig(
        val rawJson: String = "",
        val sni: String = "",
        val allowInsecure: Boolean = false
    ) : ProtocolConfig

    @Serializable
    @SerialName("DIRECT")
    data class DirectConfig(
        val protocolTag: String = "DIRECT",
        val tls: Boolean = true,
        val sni: String = "",
        val allowInsecure: Boolean = false,
        val ovpnConfig: String = "",
        val obfsPassword: String = "",
        val upMbps: Int = 100,
        val downMbps: Int = 100,
        val alpn: String = "h3"
    ) : ProtocolConfig
}

@Serializable
data class TypedAeroServer(
    val id: String = "",
    val name: String = "",
    val host: String = "",
    val port: Int = 443,
    val recommendedMethod: String = "SSL",
    val flagTopHex: Long = 0xFFFDB913,
    val flagMidHex: Long = 0xFF006A44,
    val flagBotHex: Long = 0xFFC1272D,
    val remoteProxy: RemoteProxyConfig = RemoteProxyConfig(),
    val config: ProtocolConfig = ProtocolConfig.DirectConfig()
)

fun AeroServer.toProtocolConfig(): ProtocolConfig {
    val upper = protocol.trim().uppercase(Locale.US)
    val transport = XrayTransportConfig(
        network = network,
        path = path,
        grpcMode = grpcMode,
        httpHostHeader = httpHostHeader,
        tls = tls,
        sni = sni,
        allowInsecure = allowInsecure,
        alpn = alpn,
        fingerprint = realityFingerprint,
        muxEnabled = muxEnabled,
        muxConcurrency = muxConcurrency
    )
    val reality = RealityConfig(
        publicKey = realityPublicKey,
        shortId = realityShortId,
        fingerprint = realityFingerprint,
        spiderX = realitySpiderX
    )
    return when (upper) {
        "VMESS" -> ProtocolConfig.VmessConfig(
            uuid = uuid,
            alterId = alterId,
            security = security,
            transport = transport
        )
        "VLESS" -> ProtocolConfig.VlessConfig(
            uuid = uuid,
            flow = flow,
            transport = transport,
            reality = reality
        )
        "TROJAN" -> ProtocolConfig.TrojanConfig(
            password = password,
            flow = flow,
            transport = transport,
            reality = reality
        )
        "SHADOWSOCKS" -> ProtocolConfig.ShadowsocksConfig(
            password = password,
            method = security,
            transport = transport
        )
        "WIREGUARD" -> ProtocolConfig.WireGuardConfig(
            privateKey = wgPrivateKey,
            publicKey = wgPublicKey,
            localAddress = wgAddress,
            reservedOrFlow = flow,
            tls = tls,
            network = network
        )
        "HYSTERIA2" -> ProtocolConfig.Hysteria2Config(
            password = password,
            sni = sni,
            allowInsecure = allowInsecure,
            obfsType = obfsType,
            obfsPassword = obfsPassword,
            portHopping = portHopping,
            upMbps = upMbps,
            downMbps = downMbps,
            alpn = alpn,
            network = network
        )
        "XRAY_JSON" -> ProtocolConfig.XrayJsonConfig(
            rawJson = customXrayJson,
            sni = sni,
            allowInsecure = allowInsecure
        )
        "SSH", "SSH_STUNNEL", "SSH_WS", "SSH_SLOWDNS", "SSH_UDP", "NOOBZVPN" -> ProtocolConfig.SshConfig(
            protocolTag = upper,
            username = username,
            password = password,
            privateKeyPem = sshPrivateKey,
            compression = sshCompression,
            tls = tls,
            sni = sni,
            allowInsecure = allowInsecure,
            udpgwPort = udpgwPort,
            nsDomain = nsDomain,
            dnsPublicKey = dnsPublicKey,
            slowDnsResolver = slowDnsResolver
        )
        else -> ProtocolConfig.DirectConfig(
            protocolTag = if (upper.isBlank()) "DIRECT" else upper,
            tls = tls,
            sni = sni,
            allowInsecure = allowInsecure,
            ovpnConfig = ovpnConfig,
            obfsPassword = obfsPassword,
            upMbps = upMbps,
            downMbps = downMbps,
            alpn = alpn
        )
    }
}

fun AeroServer.toTypedServer(): TypedAeroServer = TypedAeroServer(
    id = id,
    name = name,
    host = host,
    port = port,
    recommendedMethod = recommendedMethod,
    flagTopHex = flagTopHex,
    flagMidHex = flagMidHex,
    flagBotHex = flagBotHex,
    remoteProxy = RemoteProxyConfig(
        host = remoteProxyHost,
        port = remoteProxyPort,
        user = remoteProxyUser,
        pass = remoteProxyPass
    ),
    config = toProtocolConfig()
)

fun TypedAeroServer.toAeroServer(): AeroServer {
    val base = AeroServer(
        id = id,
        name = name,
        host = host,
        port = port,
        recommendedMethod = recommendedMethod,
        flagTopHex = flagTopHex,
        flagMidHex = flagMidHex,
        flagBotHex = flagBotHex,
        remoteProxyHost = remoteProxy.host,
        remoteProxyPort = remoteProxy.port,
        remoteProxyUser = remoteProxy.user,
        remoteProxyPass = remoteProxy.pass
    )
    return when (val cfg = config) {
        is ProtocolConfig.VmessConfig -> base.copy(
            protocol = "VMESS",
            uuid = cfg.uuid,
            alterId = cfg.alterId,
            security = cfg.security,
            network = cfg.transport.network,
            path = cfg.transport.path,
            grpcMode = cfg.transport.grpcMode,
            httpHostHeader = cfg.transport.httpHostHeader,
            tls = cfg.transport.tls,
            sni = cfg.transport.sni,
            allowInsecure = cfg.transport.allowInsecure,
            alpn = cfg.transport.alpn,
            realityFingerprint = cfg.transport.fingerprint,
            muxEnabled = cfg.transport.muxEnabled,
            muxConcurrency = cfg.transport.muxConcurrency
        )
        is ProtocolConfig.VlessConfig -> base.copy(
            protocol = "VLESS",
            uuid = cfg.uuid,
            flow = cfg.flow,
            network = cfg.transport.network,
            path = cfg.transport.path,
            grpcMode = cfg.transport.grpcMode,
            httpHostHeader = cfg.transport.httpHostHeader,
            tls = cfg.transport.tls,
            sni = cfg.transport.sni,
            allowInsecure = cfg.transport.allowInsecure,
            alpn = cfg.transport.alpn,
            muxEnabled = cfg.transport.muxEnabled,
            muxConcurrency = cfg.transport.muxConcurrency,
            realityPublicKey = cfg.reality.publicKey,
            realityShortId = cfg.reality.shortId,
            realityFingerprint = cfg.reality.fingerprint,
            realitySpiderX = cfg.reality.spiderX
        )
        is ProtocolConfig.TrojanConfig -> base.copy(
            protocol = "TROJAN",
            password = cfg.password,
            flow = cfg.flow,
            network = cfg.transport.network,
            path = cfg.transport.path,
            grpcMode = cfg.transport.grpcMode,
            httpHostHeader = cfg.transport.httpHostHeader,
            tls = cfg.transport.tls,
            sni = cfg.transport.sni,
            allowInsecure = cfg.transport.allowInsecure,
            alpn = cfg.transport.alpn,
            muxEnabled = cfg.transport.muxEnabled,
            muxConcurrency = cfg.transport.muxConcurrency,
            realityPublicKey = cfg.reality.publicKey,
            realityShortId = cfg.reality.shortId,
            realityFingerprint = cfg.reality.fingerprint,
            realitySpiderX = cfg.reality.spiderX
        )
        is ProtocolConfig.ShadowsocksConfig -> base.copy(
            protocol = "SHADOWSOCKS",
            password = cfg.password,
            security = cfg.method,
            network = cfg.transport.network,
            path = cfg.transport.path,
            grpcMode = cfg.transport.grpcMode,
            httpHostHeader = cfg.transport.httpHostHeader,
            tls = cfg.transport.tls,
            sni = cfg.transport.sni,
            allowInsecure = cfg.transport.allowInsecure,
            alpn = cfg.transport.alpn,
            muxEnabled = cfg.transport.muxEnabled,
            muxConcurrency = cfg.transport.muxConcurrency
        )
        is ProtocolConfig.WireGuardConfig -> base.copy(
            protocol = "WIREGUARD",
            wgPrivateKey = cfg.privateKey,
            wgPublicKey = cfg.publicKey,
            wgAddress = cfg.localAddress,
            flow = cfg.reservedOrFlow,
            tls = cfg.tls,
            network = cfg.network
        )
        is ProtocolConfig.Hysteria2Config -> base.copy(
            protocol = "HYSTERIA2",
            password = cfg.password,
            sni = cfg.sni,
            allowInsecure = cfg.allowInsecure,
            obfsType = cfg.obfsType,
            obfsPassword = cfg.obfsPassword,
            portHopping = cfg.portHopping,
            upMbps = cfg.upMbps,
            downMbps = cfg.downMbps,
            alpn = cfg.alpn,
            network = cfg.network
        )
        is ProtocolConfig.SshConfig -> base.copy(
            protocol = cfg.protocolTag,
            username = cfg.username,
            password = cfg.password,
            sshPrivateKey = cfg.privateKeyPem,
            sshCompression = cfg.compression,
            tls = cfg.tls,
            sni = cfg.sni,
            allowInsecure = cfg.allowInsecure,
            udpgwPort = cfg.udpgwPort,
            nsDomain = cfg.nsDomain,
            dnsPublicKey = cfg.dnsPublicKey,
            slowDnsResolver = cfg.slowDnsResolver
        )
        is ProtocolConfig.XrayJsonConfig -> base.copy(
            protocol = "XRAY_JSON",
            customXrayJson = cfg.rawJson,
            sni = cfg.sni,
            allowInsecure = cfg.allowInsecure
        )
        is ProtocolConfig.DirectConfig -> base.copy(
            protocol = cfg.protocolTag,
            tls = cfg.tls,
            sni = cfg.sni,
            allowInsecure = cfg.allowInsecure,
            ovpnConfig = cfg.ovpnConfig,
            obfsPassword = cfg.obfsPassword,
            upMbps = cfg.upMbps,
            downMbps = cfg.downMbps,
            alpn = cfg.alpn
        )
    }
}
