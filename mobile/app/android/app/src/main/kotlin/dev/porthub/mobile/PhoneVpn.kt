package dev.porthub.mobile

import android.app.*
import android.content.Intent
import android.net.*
import android.os.ParcelFileDescriptor
import android.system.*
import org.json.JSONObject
import kotlin.concurrent.thread

class PhoneVpn : VpnService() {
    companion object {
        @Volatile var state = mapOf("state" to "disconnected")
        @Volatile var running = false
        @Volatile var hostingActive = false
            private set

        fun disconnect() {
            hostingActive = false
            // Android binds the VPN service until the TUN descriptor is closed.
            running = false
            state = mapOf("state" to "disconnected")
        }
    }
    private var pump: Thread? = null
    private var hostingConfig: String? = null
    private val preferences by lazy { Restart(this) }
    private val networks by lazy { getSystemService(ConnectivityManager::class.java) }

    private fun updateHosting(network: Network?, connected: Boolean) {
        val config = if (connected && preferences.serveVirtualHosts) wifiConfig(network) else null
        if (config == hostingConfig) return
        val applied = !Core.call("hosting", config ?: "null").has("error")
        hostingConfig = if (applied) config else null
        hostingActive = applied && config != null
    }

    private fun wifiConfig(network: Network?): String? {
        if (network == null) return null
        val capabilities = networks.getNetworkCapabilities(network) ?: return null
        if (!capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return null
        val local = networks.getLinkProperties(network)?.linkAddresses?.singleOrNull {
            it.address is java.net.Inet4Address && it.address.isSiteLocalAddress && it.prefixLength in 8..30
        } ?: return null
        return JSONObject()
            .put("handle", network.networkHandle)
            .put("address", local.address.hostAddress)
            .put("prefix", local.prefixLength)
            .toString()
    }

    @Volatile private var changed = true
    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) { changed = true }
        override fun onLost(network: Network) { changed = true }
        override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) {
            changed = true
        }
        override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) { changed = true }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, id: Int): Int {
        if (running) return START_NOT_STICKY
        pump?.join(500)
        running = true
        val manager = getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(NotificationChannel("vpn", "Private network", NotificationManager.IMPORTANCE_LOW))
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        startForeground(9, Notification.Builder(this,"vpn").setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("PortHub private network").setContentText("Tap to view status or disconnect")
            .setContentIntent(open).setOngoing(true).build())
        networks.registerDefaultNetworkCallback(callback)
        pump = thread(name = "private-network") {
            try { runTunnel() } catch (_: Exception) {
                if (running) state = mapOf("state" to "disconnected","error" to "unavailable")
            } finally {
                hostingActive = false
                hostingConfig = null
                Core.call("stop")
                running = false
                if (state["state"] != "revoked" && state["state"] != "disconnected") {
                    state = mapOf("state" to "disconnected")
                }
                stopSelfResult(id)
            }
        }
        return START_NOT_STICKY
    }

    private fun configure(config: JSONObject): ParcelFileDescriptor {
        val builder = Builder().setSession("PortHub").setMtu(1380)
            .addDisallowedApplication(packageName)
            .allowFamily(OsConstants.AF_INET6)
            .addAddress(config.getString("address"), 32)
            .addDnsServer(config.getString("dns")).addRoute(config.getString("dns"), 32)
        val routes = config.getJSONArray("routes")
        for (i in 0 until routes.length()) builder.addRoute(routes.getString(i), 32)
        return checkNotNull(builder.establish())
    }

    private fun runTunnel() {
        val profile = checkNotNull(Vault(this).read())
        var tunnel: ParcelFileDescriptor? = null
        var previous = ""
        var source = ""
        val packet = ByteArray(4096)
        val poll = StructPollfd().apply { events = OsConstants.POLLIN.toShort() }
        val fds = arrayOf(poll)
        var next = 0L
        try {
            while (running) {
                val now = android.os.SystemClock.elapsedRealtime()
                if (changed || now >= next) {
                    changed = false
                    next = now + 300
                    val network = networks.activeNetwork
                    val resolver = networks.getLinkProperties(network)?.dnsServers?.firstOrNull()?.hostAddress
                    if (network == null || resolver == null || resolver == "192.0.2.53") {
                        updateHosting(null, false)
                        if (source.isNotEmpty()) { Core.call("stop"); source = "" }
                        state = mapOf("state" to "reconnecting")
                        Thread.sleep(250)
                        continue
                    }
                    if ("$network/$resolver" != source) {
                        hostingActive = false
                        hostingConfig = null
                        source = "$network/$resolver"
                        setUnderlyingNetworks(arrayOf(network))
                        Core.call("start", resolver + "\n" + profile)
                    }
                    val config = Core.call("status")
                    val phase = config.getString("state")
                    if (phase == "connected" && previous != config.toString()) {
                        val fresh = configure(config)
                        tunnel?.close()
                        tunnel = fresh
                        poll.fd = fresh.fileDescriptor
                        previous = config.toString()
                    }
                    updateHosting(network, phase == "connected")
                    state = listOf("state","hostname","address","error").filter(config::has).associateWith(config::getString)
                    if (phase == "revoked") Restart(this).wanted = false
                    if (phase == "revoked" || phase == "disconnected") return
                }
                val fd = tunnel?.fileDescriptor
                if (fd == null) { Thread.sleep(100); continue }
                if (Os.poll(fds, 12) > 0) {
                    if (poll.revents.toInt() and OsConstants.POLLIN == 0) return
                    val size = Os.read(fd,packet,0,packet.size)
                    if (state["state"] == "connected") Core.send(packet,size)
                }
                for (i in 0 until 64) {
                    val size = Core.receive(packet)
                    if (size == 0) break
                    try { Os.write(fd,packet,0,size) }
                    catch (e: ErrnoException) { if (e.errno != OsConstants.EAGAIN) throw e }
                }
            }
        } finally { tunnel?.close() }
    }

    override fun onRevoke() { Restart(this).wanted = false; disconnect() }

    override fun onDestroy() {
        running = false
        networks.unregisterNetworkCallback(callback)
        pump?.interrupt()
        pump?.join(500)
        if (state["state"] != "revoked" && state["error"] == null) state = mapOf("state" to "disconnected")
        super.onDestroy()
    }
}
