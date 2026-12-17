package li.vda.pqpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Handler
import android.os.HandlerThread
import android.os.ParcelFileDescriptor
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import uniffi.pqpn_android.Host
import uniffi.pqpn_android.RouteInfo
import uniffi.pqpn_android.State
import uniffi.pqpn_android.Vpn

/** What the UI shows. */
sealed interface VpnUi {
    data object Disconnected : VpnUi
    data object Connecting : VpnUi
    data class Connected(val ip: String) : VpnUi
    data class Failed(val message: String) : VpnUi
}

/**
 * Owns the [Vpn] engine. All state is touched on [handler]'s thread only, so
 * the blocking `connect` never stalls the UI and network events queue behind
 * it. The Rust side forwards packets on its own two workers.
 *
 * Once a session has been up, losing the gateway or switching networks
 * (Wi-Fi <-> mobile) reconnects on its own, with backoff; a failure before the
 * first success is shown to the user instead.
 */
class PqpnVpnService : VpnService() {
    private val worker = HandlerThread("pqpn-worker").apply { start() }
    private val handler = Handler(worker.looper)
    private val cm by lazy { getSystemService(ConnectivityManager::class.java) }

    @Volatile private var wanted = false
    private var vpn: Vpn? = null

    /** The engine of the connect in flight or the running one, for `stop` from any thread. */
    @Volatile private var current: Vpn? = null
    private var tun: ParcelFileDescriptor? = null
    private var network: Network? = null
    private var everConnected = false
    private var attempt = 0
    private var callback: ConnectivityManager.NetworkCallback? = null

    private val refreshTask = Runnable { refresh() }
    private val retry = Runnable {
        network = bestNetwork()
        if (network != null) reconnect()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_DISCONNECT) {
            wanted = false
            ui.value = VpnUi.Disconnected
            // Cancels a handshake in flight instead of waiting behind it on the worker.
            current?.stop()
            handler.post(::teardown)
            return START_NOT_STICKY
        }
        startForeground(NOTIFICATION_ID, notification())
        wanted = true
        everConnected = false
        attempt = 0
        ui.value = VpnUi.Connecting
        handler.post(::watchNetworks)
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        wanted = false
        ui.value = VpnUi.Disconnected
        handler.post(::teardown)
    }

    override fun onDestroy() {
        handler.post(::teardown)
        worker.quitSafely()
    }

    /** Non-VPN networks that work, preferring Wi-Fi/Ethernet over mobile data. */
    private fun bestNetwork(): Network? = cm.allNetworks
        .mapNotNull { n -> cm.getNetworkCapabilities(n)?.let { n to it } }
        .filter { (_, c) ->
            c.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                c.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
                c.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
        }
        .maxByOrNull { (_, c) -> if (c.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) 0 else 1 }
        ?.first

    private fun watchNetworks() {
        if (callback != null) return
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) = settle()
            override fun onLost(network: Network) = settle()
            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) = settle()
        }
        callback = cb
        // Not registerDefaultNetworkCallback: with the VPN up, that is the VPN itself.
        cm.registerNetworkCallback(
            NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build(),
            cb,
            handler,
        )
    }

    /** A network switch fires several events in a row; act once they stop. */
    private fun settle() {
        handler.removeCallbacks(refreshTask)
        handler.postDelayed(refreshTask, 1000)
    }

    /** A different usable network appeared or the current one went away. */
    private fun refresh() {
        if (!wanted) return
        val best = bestNetwork()
        // No network at all: keep the tunnel; liveness probes decide if it is dead.
        if (best == null || best == network) return
        network = best
        reconnect()
    }

    private fun newEngine(): Vpn {
        lateinit var engine: Vpn
        engine = Vpn(object : Host {
            override fun protect(fd: Int) = this@PqpnVpnService.protect(fd)
            override fun onState(state: State, detail: String) {
                handler.post { if (vpn === engine) lost() }
            }
        })
        current = engine
        return engine
    }

    private fun lost() {
        stopEngine()
        if (!wanted) return
        ui.value = VpnUi.Connecting
        handler.removeCallbacks(retry)
        handler.postDelayed(retry, minOf(1L shl attempt++.coerceAtMost(5), 30L) * 1000)
    }

    private fun reconnect() {
        if (!wanted) return
        handler.removeCallbacks(retry)
        stopEngine()
        ui.value = VpnUi.Connecting
        val engine = newEngine()
        try {
            val profile = ProfileStore(this).load() ?: error("no profile; join first")
            val route = engine.connect(profile)
            val fd = buildInterface(route).establish() ?: error("VPN permission was revoked")
            vpn = engine
            tun = fd
            // Ownership of the fd moves to the engine; it closes it on stop.
            engine.run(fd.detachFd())
            tun = null
            setUnderlyingNetworks(network?.let { arrayOf(it) })
            everConnected = true
            attempt = 0
            if (wanted) ui.value = VpnUi.Connected(route.assignedIpv4 ?: "")
        } catch (e: Exception) {
            engine.stop()
            tun?.close()
            tun = null
            vpn = null
            if (everConnected && wanted) {
                lost()
            } else if (wanted) {
                ui.value = VpnUi.Failed(e.message ?: e.toString())
                teardown()
            }
        }
    }

    private fun buildInterface(r: RouteInfo): Builder = Builder().apply {
        setSession("PQPN")
        setMtu(r.mtu.toInt())
        r.assignedIpv4?.let { addAddress(it, 32) }
        r.assignedIpv6?.let { addAddress(it, 128) }
        for (cidr in r.routes) {
            val parts = cidr.split('/')
            val len = parts.getOrNull(1)?.toIntOrNull()
            if (parts.size == 2 && len != null) addRoute(parts[0], len) else android.util.Log.w("pqpn", "ignoring malformed route: $cidr")
        }
        r.dnsServers.forEach { addDnsServer(it) }
        val split = SplitStore(this@PqpnVpnService)
        // "Only" with nothing selected tunnels nothing (just this app) rather than everything.
        val apps = split.packages.ifEmpty { setOf(packageName) }
        when (split.mode) {
            SplitMode.ALL -> {}
            SplitMode.ONLY -> apps.forEach { addPackage(it, allowed = true) }
            SplitMode.EXCEPT -> split.packages.forEach { addPackage(it, allowed = false) }
        }
    }

    /** An app uninstalled since it was selected is skipped. */
    private fun Builder.addPackage(pkg: String, allowed: Boolean) {
        try {
            if (allowed) addAllowedApplication(pkg) else addDisallowedApplication(pkg)
        } catch (_: PackageManager.NameNotFoundException) {
        }
    }

    private fun stopEngine() {
        vpn?.stop()
        vpn = null
        tun?.close()
        tun = null
    }

    private fun teardown() {
        wanted = false
        handler.removeCallbacks(retry)
        handler.removeCallbacks(refreshTask)
        callback?.let { cm.unregisterNetworkCallback(it) }
        callback = null
        stopEngine()
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun notification(): Notification {
        getSystemService(NotificationManager::class.java).createNotificationChannel(
            NotificationChannel(CHANNEL, "VPN status", NotificationManager.IMPORTANCE_LOW),
        )
        return Notification.Builder(this, CHANNEL)
            .setContentTitle("PQPN")
            .setContentText("Post-quantum VPN active")
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setOngoing(true)
            .build()
    }

    companion object {
        const val ACTION_DISCONNECT = "li.vda.pqpn.DISCONNECT"
        private const val CHANNEL = "vpn"
        private const val NOTIFICATION_ID = 1

        private val ui = MutableStateFlow<VpnUi>(VpnUi.Disconnected)
        val state: StateFlow<VpnUi> = ui
    }
}
