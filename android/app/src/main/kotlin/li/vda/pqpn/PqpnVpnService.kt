package li.vda.pqpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import uniffi.pqpn_android.Host
import uniffi.pqpn_android.RouteInfo
import uniffi.pqpn_android.State
import uniffi.pqpn_android.Vpn
import kotlin.concurrent.thread

/** What the UI shows. */
sealed interface VpnUi {
    data object Disconnected : VpnUi
    data object Connecting : VpnUi
    data class Connected(val ip: String) : VpnUi
    data class Failed(val message: String) : VpnUi
}

/**
 * Owns the [Vpn] engine. `connect` blocks, so it runs on its own thread; the
 * Rust side then forwards packets on its own two workers.
 */
class PqpnVpnService : VpnService() {
    private var vpn: Vpn? = null
    private var tun: ParcelFileDescriptor? = null

    private val host = object : Host {
        override fun protect(fd: Int) = this@PqpnVpnService.protect(fd)

        override fun onState(state: State, detail: String) {
            ui.value = VpnUi.Failed(detail)
            teardown()
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_DISCONNECT) {
            teardown()
            ui.value = VpnUi.Disconnected
            return START_NOT_STICKY
        }
        startForeground(NOTIFICATION_ID, notification())
        ui.value = VpnUi.Connecting
        thread(name = "pqpn-connect") { connect() }
        return START_NOT_STICKY
    }

    override fun onDestroy() = teardown()

    private fun connect() {
        val engine = Vpn(host)
        try {
            val profile = ProfileStore(this).load() ?: error("no profile; join first")
            val route = engine.connect(profile)
            val fd = buildInterface(route).establish() ?: error("VPN permission was revoked")
            vpn = engine
            tun = fd
            // Ownership of the fd moves to the engine; it closes it on stop.
            engine.run(fd.detachFd())
            tun = null
            ui.value = VpnUi.Connected(route.assignedIpv4 ?: "")
        } catch (e: Exception) {
            engine.stop()
            tun?.close()
            ui.value = VpnUi.Failed(e.message ?: e.toString())
            teardown()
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
    }

    private fun teardown() {
        vpn?.stop()
        vpn = null
        tun?.close()
        tun = null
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
