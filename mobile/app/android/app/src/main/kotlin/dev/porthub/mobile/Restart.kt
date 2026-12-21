package dev.porthub.mobile

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService

// Only user intent belongs here. Enrollment remains encrypted in Vault.
class Restart(context: Context) {
    private val prefs = context.getSharedPreferences("restart", Context.MODE_PRIVATE)
    var enabled: Boolean
        get() = prefs.getBoolean("enabled", false)
        set(value) { prefs.edit().putBoolean("enabled", value).apply() }
    var wanted: Boolean
        get() = prefs.getBoolean("wanted", false)
        set(value) { prefs.edit().putBoolean("wanted", value).apply() }
    var serveVirtualHosts: Boolean
        get() = prefs.getBoolean("serve_virtual_hosts", true)
        set(value) { prefs.edit().putBoolean("serve_virtual_hosts", value).apply() }

    fun clear() { prefs.edit().clear().apply() }
}

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return
        val restart = Restart(context)
        if (!restart.enabled || !restart.wanted) return
        try {
            if (VpnService.prepare(context) != null) {
                restart.wanted = false
                return
            }
            context.startForegroundService(Intent(context, PhoneVpn::class.java))
        } catch (_: RuntimeException) {
            PhoneVpn.state = mapOf("state" to "disconnected", "error" to "permission")
        }
    }
}
