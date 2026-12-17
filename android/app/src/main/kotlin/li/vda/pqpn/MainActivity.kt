package li.vda.pqpn

import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import uniffi.pqpn_android.Host
import uniffi.pqpn_android.State
import uniffi.pqpn_android.Vpn
import uniffi.pqpn_android.newIdentity
import kotlin.concurrent.thread

class MainActivity : ComponentActivity() {
    private val store by lazy { ProfileStore(this) }
    private var invite by mutableStateOf("")
    private var joined by mutableStateOf(false)
    private var joinError by mutableStateOf<String?>(null)
    private var joining by mutableStateOf(false)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        joined = store.load() != null
        invite = intent?.dataString.orEmpty()
        setContent { MaterialTheme { Screen() } }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        intent.dataString?.let { invite = it }
    }

    /** One-time enrollment: new identity, redeem the invite, keep the profile. */
    private fun join() {
        joining = true
        joinError = null
        thread(name = "pqpn-join") {
            val result = runCatching {
                // The VPN is not up yet, so there is nothing to protect.
                val host = object : Host {
                    override fun protect(fd: Int) = true
                    override fun onState(state: State, detail: String) {}
                }
                val identity = newIdentity().identity
                store.save(Vpn(host).join(invite.trim(), identity))
            }
            runOnUiThread {
                joining = false
                joined = result.isSuccess
                // Some Throwables (e.g. UnsatisfiedLinkError) have no message.
                joinError = result.exceptionOrNull()?.let { android.util.Log.e("pqpn", "join failed", it); it.toString() }
            }
        }
    }

    @Composable
    private fun Screen() {
        Column(
            Modifier.fillMaxSize().padding(24.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp, androidx.compose.ui.Alignment.CenterVertically),
        ) {
            Text("PQPN", style = MaterialTheme.typography.headlineLarge)
            if (joined) Connection() else Onboarding()
        }
    }

    @Composable
    private fun Onboarding() {
        Text("Open an invite link, or paste it here.")
        OutlinedTextField(
            value = invite,
            onValueChange = { invite = it },
            label = { Text("pqpn://join?...") },
            // An invite with an embedded certificate is over 1 KB: keep Join on screen.
            maxLines = 3,
            modifier = Modifier.fillMaxWidth(),
        )
        val scan = rememberLauncherForActivityResult(ScanContract()) { r ->
            r.contents?.let { invite = it; join() }
        }
        OutlinedButton(
            onClick = { scan.launch(ScanOptions().setDesiredBarcodeFormats(ScanOptions.QR_CODE).setBeepEnabled(false).setOrientationLocked(false)) },
            enabled = !joining,
            modifier = Modifier.fillMaxWidth(),
        ) { Text("Scan QR code") }
        Button(onClick = ::join, enabled = invite.isNotBlank() && !joining, modifier = Modifier.fillMaxWidth()) {
            Text(if (joining) "Joining..." else "Join")
        }
        joinError?.let { Text(it, color = MaterialTheme.colorScheme.error) }
    }

    @Composable
    private fun Connection() {
        val ui by PqpnVpnService.state.collectAsState()
        val consent = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) {
            if (it.resultCode == RESULT_OK) startForegroundService(Intent(this, PqpnVpnService::class.java))
        }
        val active = ui is VpnUi.Connecting || ui is VpnUi.Connected
        Text(
            when (val s = ui) {
                VpnUi.Disconnected -> "Not connected"
                VpnUi.Connecting -> "Connecting..."
                is VpnUi.Connected -> "Connected (${s.ip})"
                is VpnUi.Failed -> "Failed: ${s.message}"
            },
        )
        Button(
            onClick = {
                if (active) {
                    startService(Intent(this, PqpnVpnService::class.java).setAction(PqpnVpnService.ACTION_DISCONNECT))
                } else {
                    val prepare = VpnService.prepare(this)
                    if (prepare == null) startForegroundService(Intent(this, PqpnVpnService::class.java))
                    else consent.launch(prepare)
                }
            },
            modifier = Modifier.fillMaxWidth(),
        ) { Text(if (active) "Disconnect" else "Connect") }
        OutlinedButton(
            onClick = { store.clear(); joined = false },
            enabled = !active,
            modifier = Modifier.fillMaxWidth(),
        ) { Text("Forget this gateway") }
    }
}
