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
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import uniffi.pqpn_android.Host
import uniffi.pqpn_android.RouteInfo
import uniffi.pqpn_android.ScreenshareAttachRequest
import uniffi.pqpn_android.ScreenshareAudioCodec
import uniffi.pqpn_android.ScreenshareBridge
import uniffi.pqpn_android.ScreenshareBridgeInfo
import uniffi.pqpn_android.ScreenshareHost
import uniffi.pqpn_android.ScreenshareHostConfig
import uniffi.pqpn_android.ScreenshareHostListener
import uniffi.pqpn_android.ScreenshareList
import uniffi.pqpn_android.ScreenshareMouseButton
import uniffi.pqpn_android.ScreenshareStartRequest
import uniffi.pqpn_android.ScreenshareViewer
import uniffi.pqpn_android.ScreenshareViewerInfo
import uniffi.pqpn_android.ScreenshareViewerListener
import uniffi.pqpn_android.SharedService
import uniffi.pqpn_android.State
import uniffi.pqpn_android.Vpn
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException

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

private const val MAX_REMOTE_CLIPBOARD_CHARS = 256 * 1024

/** Live built-in `IronRDP` viewer session owned by [PqpnVpnService]. */
internal class ActiveViewerSession(
    val info: ScreenshareViewerInfo,
    val frames: ScreenshareFrameStore,
    val audio: ScreenshareAudioPlayer,
    private val viewer: ScreenshareViewer,
) {
    private val _remoteClipboard = MutableSharedFlow<String>(extraBufferCapacity = 4)
    val remoteClipboard: SharedFlow<String> = _remoteClipboard

    internal fun emitRemoteClipboard(text: String) {
        if (text.isEmpty() || text.length > MAX_REMOTE_CLIPBOARD_CHARS) return
        _remoteClipboard.tryEmit(text)
    }

    fun isRunning(): Boolean = runCatching { viewer.isRunning() }.getOrDefault(false)
    fun sendMouseMove(x: UShort, y: UShort) { runCatching { viewer.sendMouseMove(x, y) } }
    fun sendMouseButton(button: ScreenshareMouseButton, pressed: Boolean) { runCatching { viewer.sendMouseButton(button, pressed) } }
    fun sendWheel(horizontal: Boolean, steps: Short) { runCatching { viewer.sendWheel(horizontal, steps) } }
    fun sendKey(scancode: UByte, extended: Boolean, pressed: Boolean) { runCatching { viewer.sendKey(scancode, extended, pressed) } }
    fun sendResize(width: UShort, height: UShort) { runCatching { viewer.sendResize(width, height) } }
    fun sendClipboardText(text: String) { runCatching { viewer.sendClipboardText(text) } }

    fun dispose() {
        runCatching { viewer.stop() }
        runCatching { viewer.close() }
        runCatching { audio.close() }
        runCatching { frames.close() }
    }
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
    private val screenshareExec = Executors.newFixedThreadPool(3) { r ->
        Thread(r, "pqpn-screenshare").apply { isDaemon = true }
    }
    private val bridgeLock = Any()
    private var activeBridge: ScreenshareBridge? = null
    private var activeBridgeSessionId: String? = null
    private var activeViewerSession: ActiveViewerSession? = null
    private val cm by lazy { getSystemService(ConnectivityManager::class.java) }

    @Volatile private var wanted = false
    @Volatile private var connId: String? = null
    @Volatile private var vpn: Vpn? = null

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
            pollScreenshareBridge()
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
        closeScreenshareBridge()
        closeScreenshareViewer()
        screenshareExec.shutdownNow()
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
                if (watching) runScreenshareList {}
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
        val oldVpn: Vpn?
        val oldBridge: ScreenshareBridge?
        val oldViewer: ActiveViewerSession?
        synchronized(bridgeLock) {
            oldVpn = vpn
            vpn = null
            oldBridge = activeBridge
            activeBridge = null
            activeBridgeSessionId = null
            oldViewer = activeViewerSession
            activeViewerSession = null
            screenshareBridge.value = null
            screenshareViewer.value = null
            screenshareSnapshot.value = null
        }
        disposeBridge(oldBridge)
        oldViewer?.dispose()
        runCatching { ScreenshareHostService.stopIfRunning(this) }
        oldVpn?.let { v ->
            v.stats()?.let {
                baseRx += it.rxBytes.toLong()
                baseTx += it.txBytes.toLong()
            }
            v.stop()
        }
        tun?.close()
        tun = null
    }

    private fun disposeBridge(bridge: ScreenshareBridge?) {
        if (bridge == null) return
        runCatching { bridge.stop() }
        runCatching { bridge.close() }
    }

    private fun closeScreenshareBridge(onlyIfSessionId: String? = null, offMainThread: Boolean = false) {
        val old = synchronized(bridgeLock) {
            if (onlyIfSessionId != null && activeBridgeSessionId != onlyIfSessionId) {
                return
            }
            val prev = activeBridge
            activeBridge = null
            activeBridgeSessionId = null
            screenshareBridge.value = null
            prev
        }
        if (old == null) return
        if (offMainThread) {
            try {
                screenshareExec.execute { disposeBridge(old) }
            } catch (_: RejectedExecutionException) {
                Thread({ disposeBridge(old) }, "pqpn-screenshare-close").apply { isDaemon = true }.start()
            }
        } else {
            disposeBridge(old)
        }
    }

    private fun pollScreenshareBridge() {
        val finishedBridge = synchronized(bridgeLock) {
            val cur = activeBridge
            if (cur != null && !cur.isRunning()) {
                activeBridge = null
                activeBridgeSessionId = null
                screenshareBridge.value = null
                cur
            } else {
                null
            }
        }
        if (finishedBridge != null) {
            runCatching { finishedBridge.close() }
        }
        val finishedViewer = synchronized(bridgeLock) {
            val cur = activeViewerSession
            if (cur != null && !cur.isRunning()) {
                activeViewerSession = null
                screenshareViewer.value = null
                cur
            } else {
                null
            }
        }
        finishedViewer?.dispose()
    }

    private fun closeScreenshareViewer(
        onlyIfSessionId: String? = null,
        onlyIfInstance: ActiveViewerSession? = null,
        offMainThread: Boolean = false,
    ) {
        val old = synchronized(bridgeLock) {
            val cur = activeViewerSession ?: return
            if (onlyIfSessionId != null && cur.info.sessionId != onlyIfSessionId) return
            if (onlyIfInstance != null && cur !== onlyIfInstance) return
            activeViewerSession = null
            screenshareViewer.value = null
            cur
        }
        if (offMainThread) {
            try {
                screenshareExec.execute { old.dispose() }
            } catch (_: RejectedExecutionException) {
                Thread({ old.dispose() }, "pqpn-ss-viewer-close").apply { isDaemon = true }.start()
            }
        } else {
            old.dispose()
        }
    }

    private fun runOpenViewer(
        initialWidth: Int,
        initialHeight: Int,
        openCall: (Vpn, ScreenshareViewerListener) -> ScreenshareViewer,
        onResult: (Result<ScreenshareViewerInfo>) -> Unit,
    ) {
        submitScreenshare({ onResult(Result.failure(it)) }) {
            val engine = vpn
            if (engine == null) {
                onResult(Result.failure(IllegalStateException("VPN is not connected")))
                return@submitScreenshare
            }
            val frames = ScreenshareFrameStore(initialWidth, initialHeight)
            val audio = ScreenshareAudioPlayer()
            val sessionRef = java.util.concurrent.atomic.AtomicReference<ActiveViewerSession?>(null)
            val listener = object : ScreenshareViewerListener {
                override fun onResize(width: UShort, height: UShort) {
                    frames.onResize(width.toInt(), height.toInt())
                }
                override fun onRgbaRect(x: UShort, y: UShort, width: UShort, height: UShort, rgba: ByteArray) {
                    frames.onRgbaRect(x.toInt(), y.toInt(), width.toInt(), height.toInt(), rgba)
                }
                override fun onH264Frame(width: UShort, height: UShort, nalData: ByteArray) {
                    frames.onH264Frame(width.toInt(), height.toInt(), nalData)
                }
                override fun onAudio(
                    codec: ScreenshareAudioCodec,
                    sampleRate: UInt,
                    channels: UShort,
                    timestampMs: UInt,
                    data: ByteArray,
                ) {
                    audio.onAudio(codec, sampleRate.toInt(), channels.toInt(), data)
                }
                override fun onClipboardText(text: String) {
                    sessionRef.get()?.emitRemoteClipboard(text)
                }
                override fun onClosed(reason: String) {
                    sessionRef.get()?.let { s ->
                        closeScreenshareViewer(onlyIfInstance = s, offMainThread = true)
                    }
                    runScreenshareList {}
                }
            }

            val result = runCatching {
                val viewer = openCall(engine, listener)
                val info = viewer.info()
                frames.onResize(info.width.toInt(), info.height.toInt())
                val session = ActiveViewerSession(info, frames, audio, viewer)
                sessionRef.set(session)
                var previousViewer: ActiveViewerSession? = null
                var previousBridge: ScreenshareBridge? = null
                val stale = synchronized(bridgeLock) {
                    if (vpn !== engine) {
                        true
                    } else {
                        previousViewer = activeViewerSession
                        previousBridge = activeBridge
                        activeBridge = null
                        activeBridgeSessionId = null
                        screenshareBridge.value = null
                        activeViewerSession = session
                        screenshareViewer.value = session
                        false
                    }
                }
                if (stale) {
                    session.dispose()
                    error("VPN disconnected before screenshare viewer completed")
                }
                previousViewer?.dispose()
                disposeBridge(previousBridge)
                if (!session.isRunning()) {
                    closeScreenshareViewer(onlyIfInstance = session)
                }
                info
            }.onFailure {
                if (sessionRef.get() == null) {
                    audio.close()
                    frames.close()
                }
            }
            result.onSuccess { runScreenshareList {} }
            onResult(result)
        }
    }

    private fun installScreenshareBridge(engine: Vpn, bridge: ScreenshareBridge): ScreenshareBridgeInfo {
        val info = bridge.info()
        var previous: ScreenshareBridge? = null
        val stale = synchronized(bridgeLock) {
            if (vpn !== engine) {
                true
            } else {
                previous = activeBridge
                activeBridge = bridge
                activeBridgeSessionId = info.sessionId
                screenshareBridge.value = info
                false
            }
        }
        if (stale) {
            disposeBridge(bridge)
            error("VPN disconnected before screenshare bridge completed")
        }
        disposeBridge(previous)
        return info
    }

    private fun submitScreenshare(onRejected: (Throwable) -> Unit, task: () -> Unit) {
        try {
            screenshareExec.execute(task)
        } catch (_: RejectedExecutionException) {
            onRejected(IllegalStateException("VPN is not connected"))
        }
    }

    private fun runScreenshareList(onResult: (Result<ScreenshareList>) -> Unit) {
        submitScreenshare({ onResult(Result.failure(it)) }) {
            val engine = vpn
            if (engine == null) {
                onResult(Result.failure(IllegalStateException("VPN is not connected")))
                return@submitScreenshare
            }
            val result = runCatching { engine.screenshareList() }
            result.onSuccess { list ->
                synchronized(bridgeLock) {
                    if (vpn === engine) screenshareSnapshot.value = list
                }
            }
            onResult(result)
        }
    }

    private fun runScreenshareStart(
        request: ScreenshareStartRequest,
        onResult: (Result<ScreenshareBridgeInfo>) -> Unit,
    ) {
        submitScreenshare({ onResult(Result.failure(it)) }) {
            val engine = vpn
            if (engine == null) {
                onResult(Result.failure(IllegalStateException("VPN is not connected")))
                return@submitScreenshare
            }
            val result = runCatching {
                val bridge = engine.screenshareConnect(request)
                installScreenshareBridge(engine, bridge)
            }
            result.onSuccess { runScreenshareList {} }
            onResult(result)
        }
    }

    private fun runScreenshareAttach(
        request: ScreenshareAttachRequest,
        onResult: (Result<ScreenshareBridgeInfo>) -> Unit,
    ) {
        submitScreenshare({ onResult(Result.failure(it)) }) {
            val engine = vpn
            if (engine == null) {
                onResult(Result.failure(IllegalStateException("VPN is not connected")))
                return@submitScreenshare
            }
            val result = runCatching {
                val bridge = engine.screenshareAttach(request)
                installScreenshareBridge(engine, bridge)
            }
            result.onSuccess { runScreenshareList {} }
            onResult(result)
        }
    }

    private fun runScreenshareStop(
        sessionId: String,
        onResult: (Result<Unit>) -> Unit,
    ) {
        submitScreenshare({ onResult(Result.failure(it)) }) {
            val engine = vpn
            if (engine == null) {
                onResult(Result.failure(IllegalStateException("VPN is not connected")))
                return@submitScreenshare
            }
            val result = runCatching {
                engine.screenshareStop(sessionId)
                closeScreenshareBridge(onlyIfSessionId = sessionId)
                closeScreenshareViewer(onlyIfSessionId = sessionId)
            }
            result.onSuccess { runScreenshareList {} }
            onResult(result)
        }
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

        private val screenshareSnapshot = MutableStateFlow<ScreenshareList?>(null)

        /** Online screenshare hosts and sessions reported by the gateway while connected. */
        val screenshareList: StateFlow<ScreenshareList?> = screenshareSnapshot

        private val screenshareBridge = MutableStateFlow<ScreenshareBridgeInfo?>(null)

        /** Active local loopback RDP bridge owned by the foreground service, if any. */
        val activeScreenshare: StateFlow<ScreenshareBridgeInfo?> = screenshareBridge

        private val screenshareViewer = MutableStateFlow<ActiveViewerSession?>(null)

        /** Active built-in `IronRDP` viewer session owned by the foreground service, if any. */
        internal val activeViewer: StateFlow<ActiveViewerSession?> = screenshareViewer

        @Volatile private var watching = false
        @Volatile private var self: PqpnVpnService? = null

        /** Sampling runs only while something (the open UI) watches. */
        fun watch(on: Boolean) {
            watching = on
            self?.let { s ->
                s.handler.post {
                    if (on) {
                        s.startSampling()
                        if (s.vpn != null && screenshareSnapshot.value == null) {
                            s.runScreenshareList {}
                        }
                    }
                }
            }
        }

        fun refreshScreenshare(onResult: (Result<ScreenshareList>) -> Unit = {}) {
            val s = self
            if (s == null) {
                onResult(Result.failure(IllegalStateException("VPN is not connected")))
                return
            }
            s.runScreenshareList(onResult)
        }

        fun startScreenshare(
            request: ScreenshareStartRequest,
            onResult: (Result<ScreenshareBridgeInfo>) -> Unit,
        ) {
            val s = self
            if (s == null) {
                onResult(Result.failure(IllegalStateException("VPN is not connected")))
                return
            }
            s.runScreenshareStart(request, onResult)
        }

        fun attachScreenshare(
            request: ScreenshareAttachRequest,
            onResult: (Result<ScreenshareBridgeInfo>) -> Unit,
        ) {
            val s = self
            if (s == null) {
                onResult(Result.failure(IllegalStateException("VPN is not connected")))
                return
            }
            s.runScreenshareAttach(request, onResult)
        }

        fun stopScreenshareSession(
            sessionId: String,
            onResult: (Result<Unit>) -> Unit,
        ) {
            val s = self
            if (s == null) {
                onResult(Result.failure(IllegalStateException("VPN is not connected")))
                return
            }
            s.runScreenshareStop(sessionId, onResult)
        }

        fun disconnectScreenshareBridge() {
            self?.closeScreenshareBridge(offMainThread = true)
        }

        fun openScreenshareViewer(
            request: ScreenshareStartRequest,
            onResult: (Result<ScreenshareViewerInfo>) -> Unit,
        ) {
            val s = self
            if (s == null) {
                onResult(Result.failure(IllegalStateException("VPN is not connected")))
                return
            }
            s.runOpenViewer(
                initialWidth = 1280,
                initialHeight = 720,
                openCall = { engine, listener -> engine.screenshareOpenViewer(request, listener) },
                onResult = onResult,
            )
        }

        fun attachScreenshareViewer(
            request: ScreenshareAttachRequest,
            onResult: (Result<ScreenshareViewerInfo>) -> Unit,
        ) {
            val s = self
            if (s == null) {
                onResult(Result.failure(IllegalStateException("VPN is not connected")))
                return
            }
            s.runOpenViewer(
                initialWidth = 1280,
                initialHeight = 720,
                openCall = { engine, listener -> engine.screenshareAttachViewer(request, listener) },
                onResult = onResult,
            )
        }

        fun disconnectScreenshareViewer() {
            self?.closeScreenshareViewer(offMainThread = true)
        }

        internal fun startScreenshareHostBlocking(
            config: ScreenshareHostConfig,
            listener: ScreenshareHostListener,
        ): Result<ScreenshareHost> {
            val engine = self?.vpn
                ?: return Result.failure(IllegalStateException("VPN is not connected"))
            return runCatching { engine.screenshareStartHost(config, listener) }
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
