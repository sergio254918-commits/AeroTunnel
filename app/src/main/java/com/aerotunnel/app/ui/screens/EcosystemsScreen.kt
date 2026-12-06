package com.aerotunnel.app.ui.screens

import androidx.annotation.DrawableRes
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.aerotunnel.app.R
import com.aerotunnel.app.ui.components.AeroGlassCard
import com.aerotunnel.app.ui.components.AeroGlossyPill
import com.aerotunnel.app.ui.theme.AeroTextPrimary
import com.aerotunnel.app.ui.theme.AeroTextSecondary
private data class EcosystemCardData(
    val id: String,
    val title: String,
    val subtitle: String,
    @param:DrawableRes val iconRes: Int
)

@Composable
fun EcosystemsScreen(
    activeEcosystem: String,
    onSelectEcosystem: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    val ecosystems = listOf(
        EcosystemCardData(
            id = "SSH",
            title = "ECOSISTEMA\nSSH",
            subtitle = "Túnel Directo, Proxy+Payload & SSL/TLS (JSch + Xray)",
            iconRes = R.drawable.herramienta_payload
        ),
        EcosystemCardData(
            id = "V2RAY & XRAY",
            title = "ECOSISTEMA\nV2RAY & XRAY",
            subtitle = "VMess, VLESS, Reality, XHTTP, Trojan & WireGuard",
            iconRes = R.drawable.herramienta_dns
        ),
        EcosystemCardData(
            id = "UDP Y HYSTERIA",
            title = "UDP Y\nHYSTERIA",
            subtitle = "QUIC Hysteria2, Salamander & Gaming Baja Latencia",
            iconRes = R.drawable.herramienta_speedtest
        ),
        EcosystemCardData(
            id = "LOCAL_INSPECTOR",
            title = "MONITOR LOCAL\n(PCAPDROID)",
            subtitle = "Inspección de tráfico, Firewall y .PCAP/.HAR sin servidor VPN remoto",
            iconRes = R.drawable.herramienta_escaner_sni
        )
    )

    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState()),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text(
            text = "ECOSISTEMAS DE CONEXIÓN",
            color = AeroTextPrimary,
            fontSize = 18.sp,
            fontWeight = FontWeight.ExtraBold,
            letterSpacing = 1.sp,
            textAlign = TextAlign.Center
        )

        ecosystems.forEach { item ->
            val isSelected = activeEcosystem == item.id
            AeroGlassCard(
                modifier = Modifier.fillMaxWidth(),
                cornerRadius = 22.dp,
                contentPadding = PaddingValues(14.dp),
                onClick = { onSelectEcosystem(item.id) }
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Image(
                        painter = painterResource(id = item.iconRes),
                        contentDescription = item.title,
                        modifier = Modifier.size(80.dp),
                        contentScale = ContentScale.Fit
                    )
                    Spacer(modifier = Modifier.width(12.dp))
                    Column(
                        modifier = Modifier.weight(1f),
                        horizontalAlignment = Alignment.End
                    ) {
                        Text(
                            text = item.title,
                            color = AeroTextPrimary,
                            fontSize = 16.sp,
                            fontWeight = FontWeight.ExtraBold,
                            textAlign = TextAlign.End,
                            lineHeight = 19.sp
                        )
                        Spacer(modifier = Modifier.height(4.dp))
                        Text(
                            text = item.subtitle,
                            color = AeroTextSecondary,
                            fontSize = 11.sp,
                            textAlign = TextAlign.End
                        )
                        Spacer(modifier = Modifier.height(10.dp))
                        AeroGlossyPill(
                            text = if (isSelected) "ACTIVO ✓" else "SELECCIONAR",
                            isGreen = isSelected,
                            onClick = { onSelectEcosystem(item.id) }
                        )
                    }
                }
            }
        }
    }
}
