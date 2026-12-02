package com.aerotunnel.app.ui.components

import androidx.annotation.DrawableRes
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxScope
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.aerotunnel.app.R
import com.aerotunnel.app.ui.theme.AeroBorderBright
import com.aerotunnel.app.ui.theme.AeroBorderCyan
import com.aerotunnel.app.ui.theme.AeroCyanEnd
import com.aerotunnel.app.ui.theme.AeroCyanStart
import com.aerotunnel.app.ui.theme.AeroGlassCyan
import com.aerotunnel.app.ui.theme.AeroGlassNavy
import com.aerotunnel.app.ui.theme.AeroGlassWhite
import com.aerotunnel.app.ui.theme.AeroGreenEnd
import com.aerotunnel.app.ui.theme.AeroGreenStart
import com.aerotunnel.app.ui.theme.AeroOceanDeep
import com.aerotunnel.app.ui.theme.AeroOceanMid
import com.aerotunnel.app.ui.theme.AeroOceanTop
import com.aerotunnel.app.ui.theme.AeroTextPrimary
import com.aerotunnel.app.ui.theme.AeroTextSecondary

enum class AeroTab(val title: String, @param:DrawableRes val iconRes: Int) {
    INICIO("INICIO", R.drawable.icono_inicio),
    MONITOR("MONITOR", R.drawable.herramienta_escaner_sni),
    LOGS("LOGS", R.drawable.icono_logs),
    HERRAMIENTAS("HERRAMIENTAS", R.drawable.icono_herramientas),
    AJUSTES("AJUSTES", R.drawable.icono_ajustes)
}

@Composable
fun AeroBackground(
    modifier: Modifier = Modifier,
    content: @Composable BoxScope.() -> Unit
) {
    Box(
        modifier = modifier
            .fillMaxSize()
            .background(
                brush = Brush.verticalGradient(
                    colors = listOf(
                        AeroOceanTop,
                        AeroOceanMid,
                        AeroOceanDeep
                    )
                )
            )
    ) {
        // Destellos ambientales estilo Frutiger Aero
        Canvas(modifier = Modifier.fillMaxSize()) {
            drawCircle(
                brush = Brush.radialGradient(
                    colors = listOf(Color(0x4400F0FF), Color.Transparent),
                    center = Offset(size.width * 0.5f, size.height * 0.34f),
                    radius = size.width * 0.65f
                ),
                center = Offset(size.width * 0.5f, size.height * 0.34f),
                radius = size.width * 0.65f
            )
            drawCircle(
                brush = Brush.radialGradient(
                    colors = listOf(Color(0x2838FFD6), Color.Transparent),
                    center = Offset(size.width * 0.15f, size.height * 0.12f),
                    radius = size.width * 0.45f
                ),
                center = Offset(size.width * 0.15f, size.height * 0.12f),
                radius = size.width * 0.45f
            )
            drawCircle(
                brush = Brush.radialGradient(
                    colors = listOf(Color(0x2200D4FF), Color.Transparent),
                    center = Offset(size.width * 0.85f, size.height * 0.78f),
                    radius = size.width * 0.5f
                ),
                center = Offset(size.width * 0.85f, size.height * 0.78f),
                radius = size.width * 0.5f
            )
        }
        content()
    }
}

@Composable
fun AeroGlassCard(
    modifier: Modifier = Modifier,
    cornerRadius: Dp = 20.dp,
    contentPadding: PaddingValues = PaddingValues(14.dp),
    onClick: (() -> Unit)? = null,
    content: @Composable BoxScope.() -> Unit
) {
    val shape = RoundedCornerShape(cornerRadius)
    val baseModifier = modifier
        .shadow(
            elevation = 12.dp,
            shape = shape,
            ambientColor = Color(0x99001833),
            spotColor = Color(0x9900F0FF)
        )
        .clip(shape)
        .background(
            brush = Brush.linearGradient(
                colors = listOf(
                    AeroGlassWhite,
                    AeroGlassCyan,
                    AeroGlassNavy
                ),
                start = Offset(0f, 0f),
                end = Offset(600f, 600f)
            )
        )
        .border(
            width = 1.5.dp,
            brush = Brush.linearGradient(
                colors = listOf(
                    AeroBorderBright,
                    AeroBorderCyan,
                    AeroBorderBright
                )
            ),
            shape = shape
        )
        .let { mod ->
            if (onClick != null) mod.clickable { onClick() } else mod
        }

    Box(modifier = baseModifier) {
        // Reflejo glossy superior sutil
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(26.dp)
                .background(
                    brush = Brush.verticalGradient(
                        colors = listOf(
                            Color(0x38FFFFFF),
                            Color.Transparent
                        )
                    )
                )
        )
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .padding(contentPadding),
            content = content
        )
    }
}

@Composable
fun AeroGlossyPill(
    text: String,
    modifier: Modifier = Modifier,
    isGreen: Boolean = false,
    onClick: (() -> Unit)? = null
) {
    val shape = RoundedCornerShape(50)
    val bgBrush = if (isGreen) {
        Brush.horizontalGradient(
            colors = listOf(
                Color(0xFF0E8A58),
                AeroGreenStart,
                AeroGreenEnd
            )
        )
    } else {
        Brush.horizontalGradient(
            colors = listOf(
                Color(0xFF0A6C82),
                 Color(0xFF14A8B8),
                Color(0xFF0B6078)
            )
        )
    }

    Box(
        modifier = modifier
            .shadow(8.dp, shape, spotColor = AeroCyanStart)
            .clip(shape)
            .background(bgBrush)
            .border(
                width = 1.5.dp,
                brush = Brush.verticalGradient(
                    colors = listOf(Color(0xCCFFFFFF), AeroCyanEnd)
                ),
                shape = shape
            )
            .let { if (onClick != null) it.clickable { onClick() } else it }
            .padding(horizontal = 24.dp, vertical = 9.dp),
        contentAlignment = Alignment.Center
    ) {
        // Reflejo Glossy mitad superior
        Box(
            modifier = Modifier
                .matchParentSize()
                .background(
                    brush = Brush.verticalGradient(
                        colors = listOf(Color(0x55FFFFFF), Color.Transparent),
                        startY = 0f,
                        endY = 45f
                    )
                )
        )
        Text(
            text = text,
            color = AeroCyanEnd,
            fontWeight = FontWeight.ExtraBold,
            fontSize = 15.sp,
            letterSpacing = 1.2.sp
        )
    }
}

@Composable
fun AeroTopBar(
    titleOverride: String? = null,
    onMenuClick: () -> Unit,
    onSettingsClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    AeroGlassCard(
        modifier = modifier.fillMaxWidth(),
        cornerRadius = 24.dp,
        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            // Botón Hamburguesa Circular Aero
            AeroIconCircleButton(
                iconRes = R.drawable.icono_menu_hamburguesa,
                contentDescription = "Menú Ecosistemas",
                onClick = onMenuClick
            )

            if (titleOverride != null) {
                Text(
                    text = titleOverride,
                    color = AeroTextPrimary,
                    fontSize = 18.sp,
                    fontWeight = FontWeight.Bold,
                    letterSpacing = 1.sp,
                    textAlign = TextAlign.Center
                )
            } else {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.Center
                ) {
                    Text(
                        text = "AERO",
                        color = AeroTextPrimary,
                        fontSize = 20.sp,
                        fontWeight = FontWeight.ExtraBold,
                        letterSpacing = 1.5.sp
                    )
                    Spacer(modifier = Modifier.width(6.dp))
                    Image(
                        painter = painterResource(id = R.drawable.icono_globo_marca),
                        contentDescription = "Globo AeroTunnel",
                        modifier = Modifier.size(44.dp),
                        contentScale = ContentScale.Fit
                    )
                    Spacer(modifier = Modifier.width(6.dp))
                    Column {
                        Text(
                            text = "TUNNEL",
                            color = AeroTextPrimary,
                            fontSize = 13.sp,
                            fontWeight = FontWeight.Bold,
                            lineHeight = 13.sp
                        )
                        Text(
                            text = "PRO",
                            color = AeroCyanStart,
                            fontSize = 12.sp,
                            fontWeight = FontWeight.ExtraBold,
                            lineHeight = 12.sp
                        )
                    }
                }
            }

            AeroIconCircleButton(
                iconRes = R.drawable.icono_ajustes_mini,
                contentDescription = "Ajustes Rápidos",
                onClick = onSettingsClick
            )
        }
    }
}

@Composable
fun AeroIconCircleButton(
    @DrawableRes iconRes: Int,
    contentDescription: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    Box(
        modifier = modifier
            .size(42.dp)
            .clip(CircleShape)
            .background(
                brush = Brush.radialGradient(
                    colors = listOf(Color(0x4400F0FF), Color(0x33002244))
                )
            )
            .border(1.2.dp, AeroBorderBright, CircleShape)
            .clickable { onClick() }
            .padding(7.dp),
        contentAlignment = Alignment.Center
    ) {
        Image(
            painter = painterResource(id = iconRes),
            contentDescription = contentDescription,
            modifier = Modifier.fillMaxSize(),
            contentScale = ContentScale.Fit
        )
    }
}

@Composable
fun AeroBottomNavBar(
    selectedTab: AeroTab,
    onTabSelected: (AeroTab) -> Unit,
    modifier: Modifier = Modifier
) {
    AeroGlassCard(
        modifier = modifier.fillMaxWidth(),
        cornerRadius = 26.dp,
        contentPadding = PaddingValues(horizontal = 4.dp, vertical = 6.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceEvenly,
            verticalAlignment = Alignment.CenterVertically
        ) {
            AeroTab.entries.forEach { tab ->
                val isSelected = tab == selectedTab
                Column(
                    modifier = Modifier
                        .weight(1f)
                        .clip(RoundedCornerShape(16.dp))
                        .clickable { onTabSelected(tab) }
                        .padding(vertical = 3.dp),
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    Box(
                        modifier = Modifier
                            .size(40.dp)
                            .then(
                                if (isSelected) {
                                    Modifier
                                        .clip(CircleShape)
                                        .background(
                                            brush = Brush.radialGradient(
                                                colors = listOf(
                                                    Color(0x9938FFD6),
                                                    Color(0x4400F0FF),
                                                    Color.Transparent
                                                )
                                            )
                                        )
                                        .border(1.5.dp, AeroCyanEnd, CircleShape)
                                } else {
                                    Modifier
                                }
                            )
                            .padding(5.dp),
                        contentAlignment = Alignment.Center
                    ) {
                        Image(
                            painter = painterResource(id = tab.iconRes),
                            contentDescription = tab.title,
                            modifier = Modifier.fillMaxSize(),
                            contentScale = ContentScale.Fit
                        )
                    }
                    Spacer(modifier = Modifier.height(2.dp))
                    Text(
                        text = tab.title,
                        color = if (isSelected) AeroCyanEnd else AeroTextSecondary,
                        fontSize = 8.5.sp,
                        fontWeight = if (isSelected) FontWeight.ExtraBold else FontWeight.SemiBold,
                        letterSpacing = 0.sp,
                        maxLines = 1,
                        softWrap = false
                    )
                }
            }
        }
    }
}
