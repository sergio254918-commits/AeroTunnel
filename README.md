<p align="center">
  <img src="app/src/main/res/drawable-nodpi/icono_globo_marca.webp" alt="AeroTunnel Pro" width="140" />
</p>

<h1 align="center">AeroTunnel Pro (<code>com.aerotunnel.app</code>)</h1>

Cliente VPN nativo para **Android** desarrollado en **Kotlin + Jetpack Compose** con arquitectura híbrida de túneles reales sobre **`Xray-core` (`libv2ray.aar`)**, **`JSch` (`SSH + Payloads HTTP/SSL`)** y un puente de inspección de paquetes en tiempo real (**TapBridge L3/L4/L7 + Firewall + PCAP**).

---

## 1. Especificaciones Técnicas Base

- **Application ID:** `com.aerotunnel.app`
- **SDK:** `minSdk = 26` (Android 8.0) · `targetSdk = 37` · `compileSdk = 37`
- **UI:** Jetpack Compose + Material 3 (estética *Aero Glass*)
- **Motores de Túnel Embebidos:**
  - **`libv2ray.aar` (`Xray-core` / `libgojni.so`):** Compilado para `arm64-v8a`, `armeabi-v7a`, `x86` y `x86_64`.
  - **`com.github.mwiede:jsch:2.28.8`:** Cliente SSH2 nativo en JVM con servidor local **SOCKS5 RFC 1928/1929** autenticado (`127.0.0.1`).
- **Persistencia y Nube:** `SharedPreferences` (`AeroPrefs` sobre `kotlinx.serialization.json` + `AeroSecretStore` fail-closed en AndroidKeyStore) con caché offline de nodos y Cloud Firestore opcional (`firebase-bom:33.9.0`, sin `firebase-analytics` ni `AD_ID`, tolerante a dispositivos sin Firebase/GMS como Waydroid).

---

## 2. Arquitectura del Túnel y Flujo de Datos

```text
[Apps Android]
      │
      ▼  (0.0.0.0/0 + ::/0 via VpnService.Builder.establish())
[tun0 (ParcelFileDescriptor)]
      │
      ├──► (Si Inspector / Firewall / PCAP activo)
      │       └─► AeroPacketTapBridge (AF_UNIX socketpair SOCK_DGRAM)
      │             ├─► AeroPacketParser (IPv4/IPv6, TCP/UDP, DNS, TLS SNI, HTTP)
      │             ├─► AeroFirewallEngine (reglas por UID/app, dominio e IP + NXDOMAIN)
      │             └─► AeroPcapWriter / AeroPcapOverIpServer (.pcap / Wireshark TCP)
      │
      ▼
[Xray-core (tun-in, socks-in :10808, http-in :10809)]
      │
      ├──► Protocolos nativos Xray: VMess, VLESS (TLS/Reality), Trojan,
      │    Shadowsocks, WireGuard, Hysteria2, XRAY_JSON
      │
      ├──► Túneles SSH (via localUpstreamSocksPort):
      │    SshTunnelManager (JSch + protect(sock) + RFC 1928 SOCKS5)
      │    └─ Modos: SSH_DIRECT, SSH_PAYLOAD, SSH_PROXY_PAYLOAD, SSH_SSL, SSH_SSL_PAYLOAD
      │
      └──► Túneles HTTP / SSL Payload (via localUpstreamHttpPort):
           Proxy HTTP local en AeroVpnService (CONNECT / TLS Split / Payload chunks)
```

---

## 3. Estructura del Código Fuente

| Módulo / Archivo | Responsabilidad Técnica |
| :--- | :--- |
| `app/src/main/java/com/aerotunnel/app/vpn/` (`AeroVpnService.kt`, `XrayCoreManager.kt`, `LocalHttpTunnelProxy.kt`, `VpnNotificationManager.kt`) | Servicio principal `VpnService` (`FOREGROUND_SERVICE_TYPE_SPECIAL_USE`, `SUPPORTS_ALWAYS_ON=true`), ciclo de vida `START_NOT_STICKY`, tokens por sesión para proxies loopback, `registerDefaultNetworkCallback`, sondas reales y cierre limpio de sockets/FDs. |
| `app/src/main/java/com/aerotunnel/app/vpn/SshTunnelManager.kt` | Gestor SSH con `JSch`. Implementa `SocketFactory` con `protectSocket`, TLS + SNI (`upgradeToTls`), inyección de payloads por chunks con `[delay_split]`, `PushbackInputStream`, servidor local SOCKS5 RFC 1928/1929 con autenticación por sesión y cierre sincronizado. |
| `app/src/main/java/com/aerotunnel/app/vpn/XrayConfigBuilder.kt` | Generador dinámico del JSON de `Xray-core`: configura `tun-in`, `socks-in`/`http-in` autenticados, `dns-out`, reglas de firewall (`blackhole`), bypass LAN acotado a `tun-in` por CIDR explícitos, Hysteria2 (`quicParams`/`brutal`/`udpHop`), WireGuard (`noKernelTun`/`reserved`) y sanitización de `XRAY_JSON`. |
| `app/src/main/java/com/aerotunnel/app/inspector/AeroPacketTapBridge.kt` | Puente `socketpair` (`AF_UNIX`, `SOCK_DGRAM`) entre `tun0` y `Xray-core` para inspección de tráfico, bloqueo DNS (`NXDOMAIN`), rate-limit de logs de bloqueo, guardia atómica `closed` y `Os.shutdown(SHUT_RDWR)` previo al cierre. |
| `app/src/main/java/com/aerotunnel/app/inspector/AeroTrafficRepository.kt` | Repositorio en memoria de conexiones capturadas, caché `flowUidCache` por 5-tupla, índice HTTP O(1) y snapshots *dirty-checked*. |
| `app/src/main/java/com/aerotunnel/app/inspector/AeroFirewallEngine.kt` | Motor sincronizado de evaluación de reglas por paquete/UID, dominio e IP/CIDR y lista de bloqueo. |
| `app/src/main/java/com/aerotunnel/app/inspector/AeroPacketParser.kt` & `AeroPcapAndHarExporter.kt` | Parseo IP/TCP/UDP/DNS/TLS/HTTP, grabación `.pcap` acotada con bandera `limitReached` y exportación `.har` con redacción por defecto de cabeceras sensibles. |
| `app/src/main/java/com/aerotunnel/app/data/` (`AeroServerRepository.kt`, `AeroServerParser.kt`, `AeroPrefs.kt`, `AeroSecretStore.kt`, `ProtocolConfig.kt`, `AeroVpnLaunchStore.kt`) | Catálogo local, parsers resilientes (`vmess://`, `vless://`, `trojan://`, `hy2://`, `ss://`, `ssh://`, `wg://`, WireGuard `.ini`, Xray JSON), persistencia unificada con `kotlinx.serialization.json` y perfiles `.arg` **V6** (`PBKDF2-HMAC-SHA256` 210k iter + AES-256-GCM con contraseña; V4/V5 solo lectura legacy). |
| `app/src/main/java/com/aerotunnel/app/network/` (`NetworkTools.kt`, `AeroWifiProxyServer.kt`, `PayloadExpander.kt`, `AeroRelayPool.kt`) | Expansor de payloads, pool acotado por `Semaphore(120)`, escáner SNI, cazador de IPs, benchmark DNS, test de velocidad, suscripciones HTTPS validadas y proxy Wi-Fi local endurecido. |
| `app/src/main/java/com/aerotunnel/app/MainActivity.kt` & `ui/screens/` | Interfaz Compose modular (`HomeScreen`, `ServerSelectorDialog`, `PayloadGeneratorScreen`, `EcosystemsScreen`, `SettingsScreen`, `InspectorScreen` + sub-pestañas, `LogsAndToolsScreens`). |

---

## 4. Protocolos Soportados y Validación Real

- **Soportados de forma nativa y verificada:**
  - `VMESS`, `VLESS`, `TROJAN`, `SHADOWSOCKS`, `WIREGUARD`, `HYSTERIA2`, `XRAY_JSON`
  - `SSH`, `SSH_STUNNEL`, `SSH_WS`, `SSH_UDP`, `NOOBZVPN`, `DIRECT`
  - `LOCAL_INSPECTOR` (modo monitor local + firewall sin servidor remoto)
- **Bloqueados explícitamente (sin fallbacks silenciosos):**
  - `OPENVPN`, `HYSTERIA1`, `SLOWUDP`: rechazados con mensaje de error claro porque `libv2ray.aar` + `JSch` no los soportan nativamente.
  - `SSH_SLOWDNS`: rechazado explícitamente mientras no se integre un cliente nativo `dnstt` empaquetado.

---

## 5. Compilación y Depuración (Waydroid / ADB)

### Compilar pruebas, Debug, Release APK y App Bundle (Linux / macOS / Windows)
El plugin `google-services` se aplica de forma condicional solo si existe `app/google-services.json`, por lo que el proyecto compila en cualquier sistema tras clonar (solo requiere Android SDK configurado en `ANDROID_HOME` o `local.properties`).

**Linux / macOS:**
```bash
./gradlew testDebugUnitTest lintDebug assembleDebug assembleRelease bundleRelease --no-daemon
```
**Windows (PowerShell / CMD):**
```powershell
.\gradlew.bat testDebugUnitTest lintDebug assembleDebug assembleRelease bundleRelease --no-daemon
```
- **Opcional (APK más liviana sin `geoip.dat`/`geosite.dat`):** agrega `-PstripXrayGeoAssets=true` si no usas reglas `geoip:`/`geosite:` en `XRAY_JSON` personalizado.
- **APK Release (`v1.1.0`):** `app/build/outputs/apk/release/` (splits por ABI + universal)
- **App Bundle (Play Store):** `app/build/outputs/bundle/release/app-release.aab`
- **APK Debug:** `app/build/outputs/apk/debug/app-debug.apk`

### Depuración en vivo con Waydroid / ADB
Instalar manualmente sobre Waydroid o dispositivo físico:
```bash
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

---

## 6. Seguridad, Privacidad y Control de Versiones

- **Respaldo y credenciales:** `android:allowBackup="false"` en `AndroidManifest.xml`, exclusión explícita de `aerotunnel_prefs.xml` en `backup_rules.xml` / `data_extraction_rules.xml` y `AeroSecretStore` fail-closed en `AndroidKeyStore` (nunca degrada a texto plano). Los archivos locales `.arg` y `.pcap` se almacenan en directorios privados internos (`filesDir/profiles/` y `filesDir/captures/`) y se exportan únicamente bajo demanda vía SAF.
- **TLS seguro por defecto:** `allowInsecure = false` forzado en parsers URI, Firestore, `.arg` embebidos, alta de nodos y configuración `XRAY_JSON` (también en `XrayConfigBuilder` y `AeroServer.normalized`); `SshTunnelManager` activa `endpointIdentificationAlgorithm = "HTTPS"` sobre TLS y TOFU por tipo de clave RFC 4253.
- **Firma Release:** Compatible con `keystore.properties` en raíz (ver `keystore.properties.example`, rutas relativas a raíz soportadas) o variables de entorno `AERO_KEYSTORE_PATH`, `AERO_KEYSTORE_PASSWORD`, `AERO_KEY_ALIAS` y `AERO_KEY_PASSWORD`.
- **Servicios locales restringidos:** `AeroPcapOverIpServer` enlaza exclusivamente en `127.0.0.1`; `AeroWifiProxyServer` rechaza IPs privadas/ofuscadas/embebidas (`fail-closed` por defecto), cabeceras de HTTP request smuggling (`CL+TE` / múltiples `Content-Length`), exige Basic Auth (sin escribir la clave en logs), enlaza con `AeroVpnService` y persiste durante reconexiones automáticas; `mergeCustomXrayJson` descarta inbounds foráneos, fija `domainStrategy = "IPIfNonMatch"` y bloquea dominios/CIDRs locales en `http-in`.
- **Perfiles `.arg`:** El empaquetado `.arg` **V6** cifra los perfiles bloqueados con `PBKDF2-HMAC-SHA256` (210,000 iteraciones, salt aleatorio de 16 bytes) + AES-256-GCM usando la contraseña del autor (resistente a rotación vía `ViewModel`); los formatos legacy `.arg` V4/V5 se mantienen solo para importación de lectura.
- **Aviso de Privacidad (Inspector PCAP/HAR):** Cuando el usuario activa el modo Inspector, Firewall o grabación `.pcap`, la app procesa cabeceras de paquetes (IP, puertos, DNS, SNI TLS y cabeceras HTTP) **100% de forma local en el dispositivo**. No se envían capturas ni credenciales de nodos a servidores externos ni a Firestore. La exportación `.har` redacta por defecto cabeceras sensibles y parámetros secretos en query strings.
- **Verificación de binario nativo (`app/libs/libv2ray.aar`):**
  - SHA-256: `cdfef146218233a31a8b52c8b1016557730d3b63fc121d4c84cacea50e669155`
- **Git hygiene:** `.gitignore` excluye `app/google-services.json`, `local.properties`, `*.jks`, `*.keystore`, `*.apk`, `build/`, `.gradle/` y `.idea/`.

---

## 7. Nota para Revisores y Agentes de Auditoría (Evaluación Honesta)

Si estás revisando este repositorio como ingeniero colaborador o como **agente de auditoría con contexto limpio**, valoramos una evaluación **100% honesta y sin concesiones** del proyecto:

1. **Viabilidad y futuro:** Con base en el código real actual, ¿le ves futuro técnico y de producto a AeroTunnel Pro o qué te haría dudar?
2. **Fortalezas reales:** Qué partes de la arquitectura (túnel híbrido Xray + SSH, TapBridge, Firewall/PCAP, herramientas de red) están bien resueltas.
3. **Brechas y deuda prioritaria:** Qué problemas reales (seguridad, arquitectura, rendimiento, UX o mantenimiento) atacarías primero y cómo propones resolverlos.

