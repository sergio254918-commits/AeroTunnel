package com.aerotunnel.app.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

private val AeroColorScheme = darkColorScheme(
    primary = AeroCyanStart,
    secondary = AeroCyanEnd,
    tertiary = AeroGreenStart,
    background = AeroOceanDeep,
    surface = AeroOceanTop,
    onPrimary = Color(0xFF002233),
    onSecondary = Color(0xFF002233),
    onTertiary = Color.White,
    onBackground = AeroTextPrimary,
    onSurface = AeroTextPrimary
)

@Composable
fun AeroTunnelTheme(
    darkTheme: Boolean = true,
    // Dynamic color is available on Android 12+
    dynamicColor: Boolean = false,
    content: @Composable () -> Unit
) {
    MaterialTheme(
        colorScheme = AeroColorScheme,
        typography = Typography,
        content = content
    )
}
