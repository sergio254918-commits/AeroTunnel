# Guía de Contribución y Auditoría — AeroTunnel Pro

Gracias por revisar o contribuir a **AeroTunnel Pro** (`com.aerotunnel.app`).

## 1. Compilación Multiplataforma (Windows / Linux / macOS)

- El plugin `com.google.gms.google-services` se aplica de forma **condicional** solo si existe `app/google-services.json`, por lo que cualquier colaborador puede clonar y compilar sin claves privadas de Firebase.
- Solo se requiere tener el **Android SDK** (`compileSdk = 37`) configurado en `ANDROID_HOME` o `local.properties`.

### Windows (PowerShell / CMD)
```powershell
.\gradlew.bat testDebugUnitTest lintDebug assembleDebug assembleRelease --no-daemon
```

### Linux / macOS
```bash
./gradlew testDebugUnitTest lintDebug assembleDebug assembleRelease --no-daemon
```

## 2. Reglas de Revisión y Parches

Si encuentras un hallazgo en auditoría estática o pruebas de red:
1. **Propón el parche concreto** (archivo, líneas y cambio mínimo verificable) sin introducir simulaciones ni fallbacks silenciosos.
2. **Ejecuta siempre la suite unitaria y Lint** (`testDebugUnitTest lintDebug`) antes de abrir PR o compartir tu parche para asegurar todas las pruebas en verde y 0 errores de Lint.
3. **Nunca subas** `app/google-services.json`, `local.properties`, `*.jks`, `*.keystore` ni archivos `.apk`.
