package li.vda.pqpn

import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.launchIn
import kotlinx.coroutines.flow.onEach

/** Quick Settings toggle. Needs the app for the one-time join and VPN consent. */
class PqpnTileService : TileService() {
    private var watching: Job? = null

    override fun onStartListening() {
        watching = PqpnVpnService.state.onEach { render(it) }.launchIn(CoroutineScope(Dispatchers.Main))
    }

    override fun onStopListening() {
        watching?.cancel()
    }

    override fun onClick() {
        val ui = PqpnVpnService.state.value
        when {
            ui is VpnUi.Connecting || ui is VpnUi.Connected ->
                startService(Intent(this, PqpnVpnService::class.java).setAction(PqpnVpnService.ACTION_DISCONNECT))
            !ProfileStore(this).exists() || VpnService.prepare(this) != null -> openApp()
            else -> startForegroundService(Intent(this, PqpnVpnService::class.java))
        }
    }

    private fun render(ui: VpnUi) {
        val tile = qsTile ?: return
        tile.state = if (ui is VpnUi.Connected) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.subtitle = when (ui) {
            VpnUi.Connecting -> "Connecting..."
            is VpnUi.Connected -> ui.ip
            is VpnUi.Failed -> "Failed"
            VpnUi.Disconnected -> null
        }
        tile.updateTile()
    }

    private fun openApp() {
        val intent = Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        if (Build.VERSION.SDK_INT >= 34) {
            startActivityAndCollapse(PendingIntent.getActivity(this, 0, intent, PendingIntent.FLAG_IMMUTABLE))
        } else {
            @Suppress("DEPRECATION")
            startActivityAndCollapse(intent)
        }
    }
}
