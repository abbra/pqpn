package li.vda.pqpn

import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.Checkbox
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import uniffi.pqpn_android.Host
import uniffi.pqpn_android.State
import uniffi.pqpn_android.Vpn
import uniffi.pqpn_android.newIdentity
import kotlin.concurrent.thread

private sealed interface Route {
    data object Home : Route
    data object Add : Route
    data class Splits(val connection: String) : Route
}

class MainActivity : ComponentActivity() {
    private val store by lazy { ConnectionStore(this) }
    private var conns by mutableStateOf(emptyList<Connection>())
    private var route by mutableStateOf<Route>(Route.Home)
    private var invite by mutableStateOf("")
    private var joinError by mutableStateOf<String?>(null)
    private var joining by mutableStateOf(false)

    /** A connection waiting for the system's one-time VPN consent. */
    private var pendingConsent: String? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        conns = store.list()
        invite = intent?.dataString.orEmpty()
        if (conns.isEmpty() || invite.isNotEmpty()) route = Route.Add
        setContent { MaterialTheme { Screen() } }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent) // a recreated activity must see this link, not the first launch's
        intent.dataString?.let {
            invite = it
            route = Route.Add
        }
    }

    private fun reload() {
        conns = store.list()
    }

    /** Enrollment: new identity, redeem the invite, save as a new connection. */
    private fun join() {
        joining = true
        joinError = null
        thread(name = "pqpn-join") {
            val result = runCatching {
                // The VPN may not be up, and a join must not go through it anyway.
                val host = object : Host {
                    override fun protect(fd: Int) = true
                    override fun onState(state: State, detail: String) {}
                }
                store.add(Vpn(host).join(invite.trim(), newIdentity().identity))
            }
            runOnUiThread {
                joining = false
                result.onSuccess {
                    invite = ""
                    reload()
                    route = Route.Home
                }
                // Some Throwables (e.g. UnsatisfiedLinkError) have no message.
                joinError = result.exceptionOrNull()?.let { android.util.Log.e("pqpn", "join failed", it); it.toString() }
            }
        }
    }

    private val consent = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        if (it.resultCode == RESULT_OK) PqpnVpnService.connect(this, pendingConsent)
    }

    private fun connect(id: String) {
        val prepare = VpnService.prepare(this)
        if (prepare == null) {
            PqpnVpnService.connect(this, id)
        } else {
            pendingConsent = id
            consent.launch(prepare)
        }
    }

    @Composable
    private fun Screen() {
        val ui by PqpnVpnService.state.collectAsState()
        val activeId by PqpnVpnService.activeConnection.collectAsState()
        BackHandler(enabled = route != Route.Home && conns.isNotEmpty()) { route = Route.Home }
        when (val r = route) {
            Route.Home -> Home(ui, activeId)
            Route.Add -> Add()
            is Route.Splits -> conns.firstOrNull { it.id == r.connection }
                ?.let { Splits(it, active = activeId == it.id) } ?: run { route = Route.Home }
        }
    }

    @Composable
    private fun Home(ui: VpnUi, activeId: String?) {
        Column(Modifier.fillMaxSize().padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text("PQPN", style = MaterialTheme.typography.headlineLarge)
            Text(
                when (ui) {
                    VpnUi.Disconnected -> "Not connected"
                    VpnUi.Connecting -> "Connecting..."
                    is VpnUi.Connected -> "Connected (${ui.ip})"
                    is VpnUi.Failed -> "Failed: ${ui.message}"
                },
                color = if (ui is VpnUi.Failed) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface,
            )
            LazyColumn(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                items(conns, key = { it.id }) { c -> ConnectionCard(c, activeId, ui) }
            }
            OutlinedButton(onClick = { route = Route.Add }, modifier = Modifier.fillMaxWidth()) { Text("Add connection") }
        }
    }

    @Composable
    private fun ConnectionCard(c: Connection, activeId: String?, ui: VpnUi) {
        val running = (ui is VpnUi.Connecting || ui is VpnUi.Connected) && activeId != null
        val mine = running && activeId == c.id
        var menu by remember { mutableStateOf(false) }
        var renaming by remember { mutableStateOf(false) }
        var forgetting by remember { mutableStateOf(false) }

        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text(c.name, style = MaterialTheme.typography.titleMedium)
                        if (c.name != c.address) Text(c.address, style = MaterialTheme.typography.bodySmall)
                    }
                    TextButton(onClick = { menu = true }) { Text("Manage") }
                    DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
                        DropdownMenuItem(text = { Text("Rename") }, onClick = { menu = false; renaming = true })
                        DropdownMenuItem(text = { Text("Split profiles") }, onClick = { menu = false; route = Route.Splits(c.id) })
                        DropdownMenuItem(text = { Text("Forget") }, enabled = !mine, onClick = { menu = false; forgetting = true })
                    }
                }
                Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    c.splits.forEach { s ->
                        FilterChip(
                            selected = s.id == c.activeSplit,
                            onClick = {
                                store.update(c.copy(activeSplit = s.id))
                                reload()
                                // Takes effect now if this is the running connection.
                                if (mine) connect(c.id)
                            },
                            label = { Text(s.name) },
                        )
                    }
                }
                Button(
                    onClick = { if (mine) PqpnVpnService.disconnect(this@MainActivity) else connect(c.id) },
                    modifier = Modifier.fillMaxWidth(),
                ) { Text(if (mine) "Disconnect" else if (running) "Switch here" else "Connect") }
            }
        }

        if (renaming) {
            var name by remember { mutableStateOf(c.name) }
            AlertDialog(
                onDismissRequest = { renaming = false },
                title = { Text("Rename") },
                text = { OutlinedTextField(value = name, onValueChange = { name = it }, singleLine = true) },
                confirmButton = {
                    TextButton(enabled = name.isNotBlank(), onClick = {
                        store.update(c.copy(name = name.trim()))
                        reload()
                        renaming = false
                    }) { Text("Save") }
                },
                dismissButton = { TextButton(onClick = { renaming = false }) { Text("Cancel") } },
            )
        }
        if (forgetting) {
            AlertDialog(
                onDismissRequest = { forgetting = false },
                title = { Text("Forget ${c.name}?") },
                text = { Text("Its identity is deleted from this phone. Joining again needs a new invite.") },
                confirmButton = {
                    TextButton(onClick = {
                        store.remove(c.id)
                        reload()
                        forgetting = false
                        if (conns.isEmpty()) route = Route.Add
                    }) { Text("Forget") }
                },
                dismissButton = { TextButton(onClick = { forgetting = false }) { Text("Cancel") } },
            )
        }
    }

    @Composable
    private fun Add() {
        Column(
            Modifier.fillMaxSize().padding(24.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp, Alignment.CenterVertically),
        ) {
            Text(if (conns.isEmpty()) "PQPN" else "Add connection", style = MaterialTheme.typography.headlineLarge)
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
                // Shown in the field, like a link: the person sees the gateway and taps Join.
                r.contents?.let { invite = it }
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
            if (conns.isNotEmpty()) {
                TextButton(onClick = { route = Route.Home }, modifier = Modifier.fillMaxWidth()) { Text("Cancel") }
            }
        }
    }

    @Composable
    private fun Splits(c: Connection, active: Boolean) {
        val done = {
            // The new apps take effect by reconnecting, if this connection is up.
            if (active) connect(c.id)
            route = Route.Home
        }
        BackHandler(onBack = done)
        var query by remember { mutableStateOf("") }
        var apps by remember { mutableStateOf<List<Pair<String, String>>>(emptyList()) }
        LaunchedEffect(Unit) {
            apps = withContext(Dispatchers.IO) {
                packageManager
                    .queryIntentActivities(Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER), 0)
                    .map { it.loadLabel(packageManager).toString() to it.activityInfo.packageName }
                    .distinctBy { it.second }
                    .sortedBy { it.first.lowercase() }
            }
        }
        val s = c.split
        fun save(new: SplitProfile) {
            store.update(c.copy(splits = c.splits.map { if (it.id == new.id) new else it }))
            reload()
        }

        Column(Modifier.fillMaxSize().padding(24.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Split profiles", style = MaterialTheme.typography.headlineMedium)
            Text(c.name, style = MaterialTheme.typography.bodySmall)
            Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                c.splits.forEach { p ->
                    FilterChip(
                        selected = p.id == s.id,
                        onClick = { store.update(c.copy(activeSplit = p.id)); reload() },
                        label = { Text(p.name) },
                    )
                }
                AssistChip(
                    onClick = {
                        val p = SplitProfile(name = "Profile ${c.splits.size + 1}")
                        store.update(c.copy(splits = c.splits + p, activeSplit = p.id))
                        reload()
                    },
                    label = { Text("New profile") },
                )
            }
            OutlinedTextField(
                value = s.name,
                onValueChange = { save(s.copy(name = it)) },
                label = { Text("Name") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            SplitMode.entries.forEach { m ->
                Row(
                    Modifier.fillMaxWidth().selectable(s.mode == m, onClick = { save(s.copy(mode = m)) }),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    RadioButton(selected = s.mode == m, onClick = null)
                    Text(m.label, Modifier.padding(start = 12.dp))
                }
            }
            if (s.mode != SplitMode.ALL) {
                OutlinedTextField(
                    value = query,
                    onValueChange = { query = it },
                    label = { Text("Search apps") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                LazyColumn(Modifier.weight(1f)) {
                    items(apps.filter { it.first.contains(query, ignoreCase = true) }, key = { it.second }) { (label, pkg) ->
                        val on = pkg in s.packages
                        Row(
                            Modifier.fillMaxWidth().toggleable(on, onValueChange = {
                                save(s.copy(packages = if (it) s.packages + pkg else s.packages - pkg))
                            }).padding(vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Checkbox(checked = on, onCheckedChange = null)
                            Text(label, Modifier.padding(start = 12.dp))
                        }
                    }
                }
            } else {
                Text("Every app uses the tunnel.", Modifier.weight(1f))
            }
            if (c.splits.size > 1) {
                TextButton(onClick = {
                    val rest = c.splits.filter { it.id != s.id }
                    store.update(c.copy(splits = rest, activeSplit = rest.first().id))
                    reload()
                }) { Text("Delete this profile") }
            }
            Button(onClick = done, modifier = Modifier.fillMaxWidth()) { Text("Done") }
        }
    }
}
