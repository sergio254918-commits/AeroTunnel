#!/usr/bin/env bash
set -euo pipefail

TARGET="${1:-192.168.240.112:5555}"
PKG="com.aerotunnel.app"

adb connect "$TARGET" >/dev/null 2>&1 || true
adb -s "$TARGET" wait-for-device

PID="$(adb -s "$TARGET" shell pidof "$PKG" 2>/dev/null | tr -d '\r' || true)"
echo "[AeroTunnel Debug] Dispositivo: $TARGET | PID actual: ${PID:-no iniciado}"
echo "[AeroTunnel Debug] Mostrando errores FATAL, VpnService, Xray, SSH y AeroTunnel (Ctrl+C para salir)..."

adb -s "$TARGET" logcat -v time | grep -iE "(aerotunnel|AeroVpnService|Xray|libv2ray|gojni|AndroidRuntime|FATAL|VpnService|SshTunnel)"
