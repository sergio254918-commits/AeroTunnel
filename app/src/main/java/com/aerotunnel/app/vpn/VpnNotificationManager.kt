package com.aerotunnel.app.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import androidx.core.app.NotificationCompat
import com.aerotunnel.app.MainActivity
import com.aerotunnel.app.R

/**
 * Gestiona el canal de notificación y la construcción/actualización de la notificación
 * en primer plano para [AeroVpnService].
 */
internal class VpnNotificationManager(private val context: Context) {

    fun ensureChannel() {
        val channel = NotificationChannel(
            CHANNEL_ID,
            "AeroTunnel Pro VPN",
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            description = "Estado en vivo del túnel AeroTunnel Pro"
        }
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        nm.createNotificationChannel(channel)
    }

    fun buildForegroundNotification(title: String, text: String): Notification {
        val openIntent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP
        }
        val pendingOpen = PendingIntent.getActivity(
            context,
            0,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val stopIntent = Intent(context, AeroVpnService::class.java).apply {
            action = AeroVpnService.ACTION_DISCONNECT
        }
        val pendingStop = PendingIntent.getService(
            context,
            1,
            stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        return NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_aerotunnel)
            .setContentTitle(title)
            .setContentText(text)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(pendingOpen)
            .addAction(0, "DESCONECTAR", pendingStop)
            .build()
    }

    fun update(title: String, text: String) {
        runCatching {
            val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            nm.notify(NOTIFICATION_ID, buildForegroundNotification(title, text))
        }
    }

    companion object {
        const val CHANNEL_ID = "aerotunnel_vpn_channel"
        const val NOTIFICATION_ID = 1001
    }
}
