# AeroTunnel Pro (`com.aerotunnel.app`) — Guía Rápida para Agentes

Lee este archivo **una sola vez** al iniciar sesión (ver skill `token-smart-ecc` y `.agents/skills/aerotunnel-dev/SKILL.md`). No releas `README.md` ni archivos `>300 LOC` completos para redescubrir arquitectura.

## Stack y Build
- Kotlin `2.2.10`, AGP `9.4.1`, Compose BOM `2026.02.01`, `minSdk = 26`, `compileSdk = 37`, `targetSdk = 37`, `kotlinx.serialization.json`.
- Motores nativos: `app/libs/libv2ray.aar` (Xray-core + `geoip.dat`/`geosite.dat`) y `com.github.mwiede:jsch:2.28.8`.
- R8 + shrinkResources activos en `release` con `app/src/main/keepRules/rules.keep` y `splits.abi` (`armeabi-v7a`, `arm64-v8a`, `x86_64`, `isUniversalApk = true`).
- Firma Release por `keystore.properties` (ignorado en git) o variables `AERO_KEYSTORE_PATH`, `AERO_KEYSTORE_PASSWORD`, `AERO_KEYSTORE_ALIAS`, `AERO_KEY_PASSWORD`.

## Mapa de Archivos Clave
- `app/src/main/java/com/aerotunnel/app/MainActivity.kt` — `NavHost` (`inicio`, `monitor`, `logs`, `herramientas`, `ajustes`), launchers SAF/VPN y diálogos `.arg` v6 (`ArgPasswordDialog`).
- `app/src/main/java/com/aerotunnel/app/ui/AeroMainViewModel.kt` — `StateFlow<AeroUiState>` (sobrevive rotación), manejo de perfil/nodos/firewall, bloqueo `.arg` (`isImportedLocked`).
- `app/src/main/java/com/aerotunnel/app/ui/screens/` — Pantallas modulares (`HomeScreen`, `ServerSelectorDialog`, `PayloadGeneratorScreen`, `EcosystemsScreen`, `SettingsScreen`, `InspectorScreen` + sub-pestañas, `LogsAndToolsScreens`).
- `app/src/main/java/com/aerotunnel/app/data/` — `AeroPrefs.kt` (`.arg` **V6** `PBKDF2WithHmacSHA256` 210k iter + AES-256-GCM en `filesDir/profiles/`; V4/V5 solo lectura legacy; caché remoto offline; `SshHostKeyStore`), `AeroSecretStore.kt` (Android Keystore fail-closed), `ProtocolConfig.kt`, `AeroVpnLaunchStore.kt`, `AeroServerParser.kt` & `AeroServerRepository.kt` (`allowInsecure = false` forzado).
- `app/src/main/java/com/aerotunnel/app/vpn/` — `AeroVpnService.kt` (túnel VPN, Always-On VPN con `AeroVpnLaunchStore` y validación de expiración, auto-reconexión exponencial, Hotshare persistente en reconexiones), `XrayCoreManager.kt`, `XrayConfigBuilder.kt` (`IPIfNonMatch`, `XRAY_JSON` sin inbounds foráneos y `allowInsecure=false`), `LocalHttpTunnelProxy.kt`, `VpnNotificationManager.kt`, `SshTunnelManager.kt` (TOFU por tipo de clave RFC 4253 + `upgradeToTls` con `endpointIdentificationAlgorithm = "HTTPS"`).
- `app/src/main/java/com/aerotunnel/app/inspector/` — `AeroPacketTapBridge.kt`, `AeroTrafficRepository.kt` (`ConcurrentHashMap.compute` atómico + TTL), `AeroFirewallEngine.kt` (IPv4/IPv6 CIDR sincronizado), `AeroPacketParser.kt` (DNS `NXDOMAIN` IPv4/IPv6 con `QDCOUNT = 1`), `AeroPcapAndHarExporter.kt` (`PCAP-over-IP` en `127.0.0.1`, HAR con redacción de cabeceras y query params).
- `app/src/main/java/com/aerotunnel/app/network/` — `NetworkTools.kt`, `AeroWifiProxyServer.kt` (Hotshare con HTTP 407 Basic Auth sin clave en logs, filtro RFC 1918/IPs ofuscadas/embebidas fail-closed, anti-SSRF/anti-smuggling RFC 9112), `PayloadExpander.kt`, `AeroRelayPool.kt` (`Semaphore(120)`), `AeroHttpProxyUtils.kt`.
- `app/src/main/res/xml/network_security_config.xml` — Cleartext deshabilitado globalmente (permitido solo en `127.0.0.1` / `localhost`).

## Invariantes Críticos
1. `isImportedLocked` distingue perfiles `.arg` importados bloqueados del toggle local del autor; nunca bloquear al autor antes de exportar.
2. `AeroWifiProxyServer` (Hotshare) solo se detiene en `requestStopVpnTunnel()` y `onDestroy()`, nunca durante reconexiones (`stopHotshare = false` en `establishTunnelSession`).
3. `allowInsecure = false` forzado en parsers URI, Firestore y `.arg` embebidos; nunca usar `LOCK_SEED_V5` para cifrar nuevos `.arg`.
4. No usar `git commit` ni `git push` sin confirmación explícita del usuario.

## Verificación Única
```bash
./gradlew testDebugUnitTest lintDebug assembleDebug assembleRelease bundleRelease compileDebugAndroidTestKotlin --no-daemon
```
Estado verificado: **70/70** tests unitarios en verde (`AeroTunnelPhase2..6Test`: 29, `AeroTunnelProSuiteTest`: 14, `ExampleUnitTest`: 11, `ArgV6AndDnsRegressionTest`: 6, `SecurityHardeningV3Test`: 10), `lintDebug`, `assembleDebug`, `assembleRelease` (R8 + ABI splits), `bundleRelease` (AAB) y `compileDebugAndroidTestKotlin` exitosos.
