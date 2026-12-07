---
name: aerotunnel-dev
description: >-
  Runbook específico de AeroTunnel Pro (com.aerotunnel.app): mapa de símbolos,
  invariantes VPN/Xray/SSH/Inspector, R8 y comando único de verificación.
---

# AeroTunnel Pro — Runbook de Desarrollo

Lee `AGENTS.md` en la raíz antes de explorar archivos. No releas archivos completos >300 LOC sin `grep -n`.

## Mapa Rápido de Archivos
- `app/src/main/java/com/aerotunnel/app/MainActivity.kt` — Navegación Compose, `AeroMainViewModel` binding, launchers `.arg`/`.pcap`, `ArgPasswordDialog`.
- `app/src/main/java/com/aerotunnel/app/ui/AeroMainViewModel.kt` — Estado reactivo `StateFlow<AeroUiState>` y persistencia asíncrona.
- `app/src/main/java/com/aerotunnel/app/ui/screens/` — Pantallas modulares (`HomeScreen`, `ServerSelectorDialog`, `PayloadGeneratorScreen`, `EcosystemsScreen`, `SettingsScreen`, `InspectorScreen` + pestañas, `LogsAndToolsScreens`).
- `app/src/main/java/com/aerotunnel/app/data/` — `AeroPrefs.kt` (`.arg` v6 PBKDF2+AES-GCM, V4/V5 solo lectura legacy, `SshHostKeyStore`), `AeroSecretStore.kt`, `ProtocolConfig.kt`, `AeroVpnLaunchStore.kt`, `AeroServerParser.kt` & `AeroServerRepository.kt` (`allowInsecure=false` forzado).
- `app/src/main/java/com/aerotunnel/app/vpn/` — `AeroVpnService.kt` (orquestador VPN, Always-On vía `AeroVpnLaunchStore`, auto-reconexión), `XrayCoreManager.kt`, `XrayConfigBuilder.kt`, `LocalHttpTunnelProxy.kt`, `VpnNotificationManager.kt`, `SshTunnelManager.kt` (`TofuHostKeyRepository` + TLS `HTTPS` hostname).
- `app/src/main/java/com/aerotunnel/app/inspector/` — `AeroPacketTapBridge.kt`, `AeroTrafficRepository.kt` (`ConcurrentHashMap.compute`), `AeroFirewallEngine.kt` (IPv4/IPv6 CIDR), `AeroPacketParser.kt` (NXDOMAIN IPv4/IPv6 `QDCOUNT=1`), `AeroPcapAndHarExporter.kt`.
- `app/src/main/java/com/aerotunnel/app/network/` — `NetworkTools.kt`, `AeroWifiProxyServer.kt` (Hotshare Basic 407 + filtro RFC 1918 + anti-SSRF), `PayloadExpander.kt`, `AeroRelayPool.kt`, `AeroHttpProxyUtils.kt`.

## Invariantes Críticos
1. `allowInsecure = false` forzado en parsers URI, Firestore, `.arg` embebidos y `upgradeToTls`.
2. `Hotshare` (`AeroWifiProxyServer`) exige HTTP 407 Basic Auth y solo se detiene en `requestStopVpnTunnel`/`onDestroy`, nunca en reconexiones.
3. `.arg` bloqueado exporta exclusivamente con `AERO_LOCKED_V6:` (PBKDF2 210k iter + AES-256-GCM); `isImportedLocked` separa perfil importado de edición local.
4. `PCAP-over-IP` enlaza a `127.0.0.1` y la escritura PCAP va fuera del hot-path de red.
5. Firma Release vía `keystore.properties` / variables `AERO_*` + R8 (`src/main/keepRules/rules.keep`) + `splits.abi`.

## Verificación en 1 Comando
```bash
./gradlew testDebugUnitTest lintDebug assembleDebug assembleRelease bundleRelease compileDebugAndroidTestKotlin --no-daemon
```
Al finalizar cambios estructurales o de pruebas, actualiza `AGENTS.md`.
