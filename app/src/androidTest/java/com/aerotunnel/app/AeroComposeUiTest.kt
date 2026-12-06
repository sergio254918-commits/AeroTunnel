package com.aerotunnel.app

import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.aerotunnel.app.ui.screens.EcosystemsScreen
import com.aerotunnel.app.ui.screens.LogsScreen
import com.aerotunnel.app.ui.screens.SettingsScreen
import com.aerotunnel.app.ui.theme.AeroTunnelTheme
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class AeroComposeUiTest {

    @get:Rule
    val composeRule = createComposeRule()

    @Test
    fun logsScreen_updatesLiveAndAppliesCategoryFilter() {
        val logsState = mutableStateOf(
            listOf("[12:00:00] [SISTEMA] Motor listo")
        )
        composeRule.setContent {
            AeroTunnelTheme {
                LogsScreen(
                    logs = logsState.value,
                    onClearLogs = { logsState.value = emptyList() }
                )
            }
        }

        composeRule.onNodeWithText("[12:00:00] [SISTEMA] Motor listo").assertIsDisplayed()

        // Append a new live log entry and ensure it renders without stalling
        composeRule.runOnIdle {
            logsState.value = logsState.value + "[12:00:01] [Firewall] Bloqueado ads.example.com"
        }
        composeRule.onNodeWithText("[12:00:01] [Firewall] Bloqueado ads.example.com").assertIsDisplayed()

        composeRule.onNodeWithText("FIREWALL").performClick()
        composeRule.onNodeWithText("[12:00:01] [Firewall] Bloqueado ads.example.com").assertIsDisplayed()
    }

    @Test
    fun ecosystemsScreen_showsActiveSelectionAndCallsCallback() {
        var selected = "SSH"
        composeRule.setContent {
            AeroTunnelTheme {
                EcosystemsScreen(
                    activeEcosystem = selected,
                    onSelectEcosystem = { selected = it }
                )
            }
        }

        composeRule.onNodeWithText("ECOSISTEMAS DE CONEXIÓN").assertIsDisplayed()
        composeRule.onNodeWithText("ACTIVO ✓").assertIsDisplayed()
        composeRule.onNodeWithText("MONITOR LOCAL\n(PCAPDROID)").performClick()
        composeRule.runOnIdle {
            assertEquals("LOCAL_INSPECTOR", selected)
        }
    }

    @Test
    fun settingsScreen_rendersImportedLockedProfileSafely() {
        composeRule.setContent {
            AeroTunnelTheme {
                SettingsScreen(
                    activeEcosystem = "SSH",
                    autoReconnect = true,
                    customDns = true,
                    udpForwarding = false,
                    wakeLock = false,
                    isImportedLocked = true,
                    lockPayload = true,
                    onToggleAutoReconnect = {},
                    onToggleCustomDns = {},
                    onToggleUdpForwarding = {},
                    onToggleWakeLock = {},
                    onExportArg = {},
                    onImportArg = {},
                    onOpenEcosystems = {}
                )
            }
        }

        composeRule.onNodeWithText("CONEXIÓN Y RED").assertIsDisplayed()
        composeRule.onNodeWithText("PERFILES .ARG").performClick()
        composeRule.onNodeWithText("RESTABLECER Y DESBLOQUEAR PERFIL").assertIsDisplayed()
    }
}
