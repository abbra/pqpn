package li.vda.pqpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.graphics.drawable.Icon
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Handler
import android.os.HandlerThread
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import uniffi.pqpn_android.Host
import uniffi.pqpn_android.RouteInfo
import uniffi.pqpn_android.SharedService
import uniffi.pqpn_android.State
import uniffi.pqpn_android.Vpn

/** What the UI shows. */
sealed interface VpnUi {
    data object Disconnected : VpnUi
    data object Connecting : VpnUi
    data class Connected(val ip: String) : VpnUi
    data class Failed(val message: String) : VpnUi

    /** Refused, because an administrator still has to approve this device. */
    data object Unapproved : VpnUi
}

/** Bytes through the tunnel and time up since the connection was started (across reconnects), and the last second's rates. */
data class Traffic(val rx: Long, val tx: Long, val rxRate: Long, val txRate: Long, val upMs: Long)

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
    @Volatile private var connId: String? = null
    private var vpn: Vpn? = null

    /** The engine of the connect in flight or the running one, for `stop` from any thread. */
    @Volatile private var current: Vpn? = null
    private var tun: ParcelFileDescriptor? = null
    private var network: Network? = null
    private var everConnected = false
    private var attempt = 0
    private var callback: ConnectivityManager.NetworkCallback? = null

    // Counters of engines already stopped in this connection, so totals survive a reconnect.
    private var baseRx = 0L
    private var baseTx = 0L
    private var prevRx = 0L
    private var prevTx = 0L
    private var prevAt = 0L
    private var startedAt = 0L

    /** Samples the engine once a second, only while the UI is open: no wake-ups with the screen off. */
    private val sampler = object : Runnable {
        override fun run() {
            if (!watching || !wanted) {
                traffic.value = null
                shared.value = null
                return
            }
            shared.value = vpn?.shares()
            vpn?.stats()?.let { s ->
                val rx = baseRx + s.rxBytes.toLong()
                val tx = baseTx + s.txBytes.toLong()
                val now = SystemClock.elapsedRealtime()
                val dt = now - prevAt
                val rate = { cur: Long, prev: Long -> if (prevAt == 0L || dt <= 0) 0L else ((cur - prev) * 1000 / dt).coerceAtLeast(0) }
                traffic.value = Traffic(rx, tx, rate(rx, prevRx), rate(tx, prevTx), now - startedAt)
                prevRx = rx
                prevTx = tx
                prevAt = now
            }
            handler.postDelayed(this, 1000)
        }
    }

    private fun startSampling() {
        handler.removeCallbacks(sampler)
        prevAt = 0
        handler.post(sampler)
    }

    private val refreshTask = Runnable { refresh() }
    private val retry = Runnable {
        network = bestNetwork()
        if (network != null) reconnect()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_DISCONNECT) {
            wanted = false
            ui.value = VpnUi.Disconnected
            active.value = null
            // Cancels a handshake in flight instead of waiting behind it on the worker.
            current?.cancel()
            handler.post(::teardown)
            return START_NOT_STICKY
        }
        val store = ConnectionStore(this)
        val conn = (intent?.getStringExtra(EXTRA_CONNECTION) ?: store.lastUsed)?.let(store::get)
            ?: store.list().firstOrNull()
        // startForegroundService obliges a startForeground, even when there is nothing to connect to.
        startForeground(NOTIFICATION_ID, notification(conn?.name, "Connecting..."))
        if (conn == null) {
            ui.value = VpnUi.Failed("There is no connection yet. Add one first.")
            handler.post(::teardown)
            return START_NOT_STICKY
        }
        store.lastUsed = conn.id
        connId = conn.id
        active.value = conn.id
        wanted = true
        ui.value = VpnUi.Connecting
        // Switching connection or split profile: cut a handshake short; the
        // worker's reconnect() stops what is running.
        current?.cancel()
        handler.post {
            everConnected = false
            attempt = 0
            baseRx = 0
            baseTx = 0
            startedAt = 0
            watchNetworks()
            network = null
            refresh()
        }
        return START_NOT_STICKY
    }

    override fun onCreate() {
        super.onCreate()
        self = this
    }

    override fun onRevoke() {
        wanted = false
        ui.value = VpnUi.Disconnected
        current?.cancel()
        handler.post(::teardown)
    }

    override fun onDestroy() {
        self = null
        current?.cancel()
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
        val store = ConnectionStore(this)
        val conn = connId?.let(store::get)
        try {
            if (conn == null) error("connection was removed")
            val route = engine.connect(store.profile(conn))
            val fd = buildInterface(route, conn.split, conn.ipv4Exit).establish() ?: error("VPN permission was revoked")
            vpn = engine
            tun = fd
            // Ownership of the fd moves to the engine; it closes it on stop.
            engine.run(fd.detachFd())
            tun = null
            if (conn.unapprovedId != null) store.update(conn.copy(unapprovedId = null))
            setUnderlyingNetworks(network?.let { arrayOf(it) })
            everConnected = true
            attempt = 0
            if (wanted) {
                if (startedAt == 0L) startedAt = SystemClock.elapsedRealtime()
                startSampling()
                ui.value = VpnUi.Connected(route.assignedIpv4 ?: "")
                getSystemService(NotificationManager::class.java).notify(
                    NOTIFICATION_ID,
                    notification(conn.name, "Connected (${route.assignedIpv4}) - ${conn.split.name}"),
                )
            }
        } catch (e: Exception) {
            engine.stop()
            tun?.close()
            tun = null
            vpn = null
            if (everConnected && wanted) {
                lost()
            } else if (wanted) {
                val message = e.message ?: e.toString()
                ui.value = if (conn?.unapprovedId != null && isRefusal(message)) VpnUi.Unapproved else VpnUi.Failed(message)
                teardown()
            }
        }
    }

    private fun buildInterface(r: RouteInfo, split: SplitProfile, ipv4Exit: Ipv4ExitMode): Builder = Builder().apply {
        setSession("PQPN")
        setMtu(r.mtu.toInt())
        r.assignedIpv4?.let { addAddress(it, 32) }
        r.assignedIpv6?.let { addAddress(it, 128) }
        for (cidr in ipv4ExitRoutes(r.routes, ipv4Exit)) {
            val parts = cidr.split('/')
            val len = parts.getOrNull(1)?.toIntOrNull()
            if (parts.size == 2 && len != null) addRoute(parts[0], len) else android.util.Log.w("pqpn", "ignoring malformed route: $cidr")
        }
        r.dnsServers.forEach { addDnsServer(it) }
        when (split.mode) {
            SplitMode.ALL -> {}
            // Nothing selected tunnels nothing (just this app) rather than everything.
            SplitMode.ONLY -> split.packages.ifEmpty { setOf(packageName) }.forEach { addPackage(it, allowed = true) }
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
        vpn?.let { v ->
            v.stats()?.let {
                baseRx += it.rxBytes.toLong()
                baseTx += it.txBytes.toLong()
            }
            v.stop()
        }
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
        active.value = null
        traffic.value = null
        shared.value = null
        stopEngine()
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun notification(name: String?, text: String): Notification {
        getSystemService(NotificationManager::class.java).createNotificationChannel(
            NotificationChannel(CHANNEL, "VPN status", NotificationManager.IMPORTANCE_LOW),
        )
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        val stop = PendingIntent.getService(
            this, 0, Intent(this, PqpnVpnService::class.java).setAction(ACTION_DISCONNECT), PendingIntent.FLAG_IMMUTABLE,
        )
        return Notification.Builder(this, CHANNEL)
            .setContentTitle(if (name == null) "PQPN" else "PQPN - $name")
            .setContentText(text)
            .setSmallIcon(R.drawable.ic_stat_pqpn)
            .setContentIntent(open)
            .addAction(
                Notification.Action.Builder(
                    Icon.createWithResource(this, android.R.drawable.ic_menu_close_clear_cancel), "Disconnect", stop,
                ).build(),
            )
            .setOngoing(true)
            .build()
    }

    companion object {
        const val ACTION_DISCONNECT = "li.vda.pqpn.DISCONNECT"
        private const val EXTRA_CONNECTION = "connection"
        private const val CHANNEL = "vpn"
        private const val NOTIFICATION_ID = 1

        private val ui = MutableStateFlow<VpnUi>(VpnUi.Disconnected)
        val state: StateFlow<VpnUi> = ui

        private val active = MutableStateFlow<String?>(null)
        private val traffic = MutableStateFlow<Traffic?>(null)

        /** Live throughput and totals; null unless connected and [watch]ed. */
        val stats: StateFlow<Traffic?> = traffic

        private val shared = MutableStateFlow<List<SharedService>?>(null)

        /** Services other devices share with this one; null as for [stats], or if the gateway does not tell. */
        val shares: StateFlow<List<SharedService>?> = shared

        @Volatile private var watching = false
        @Volatile private var self: PqpnVpnService? = null

        /** Sampling runs only while something (the open UI) watches. */
        fun watch(on: Boolean) {
            watching = on
            self?.let { s -> s.handler.post { if (on) s.startSampling() } }
        }

        /** The connection being brought up or running, if any. */
        val activeConnection: StateFlow<String?> = active

        /** Connect to [connection], or the last used one; switches if another is running. */
        fun connect(context: Context, connection: String? = null) {
            context.startForegroundService(
                Intent(context, PqpnVpnService::class.java).apply { connection?.let { putExtra(EXTRA_CONNECTION, it) } },
            )
        }

        fun disconnect(context: Context) {
            context.startService(Intent(context, PqpnVpnService::class.java).setAction(ACTION_DISCONNECT))
        }
    }
}
