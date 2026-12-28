package li.vda.pqpn

import android.content.ActivityNotFoundException
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Intent
import android.content.pm.ActivityInfo
import android.media.projection.MediaProjectionManager
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.PersistableBundle
import android.provider.OpenableColumns
import android.provider.Settings
import java.io.File
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.enableEdgeToEdge
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.lifecycle.Lifecycle
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Surface
import androidx.compose.runtime.produceState
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.core.graphics.drawable.toBitmap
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
import androidx.compose.foundation.verticalScroll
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
import androidx.compose.runtime.DisposableEffect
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
import uniffi.pqpn_android.JoinScopeInfo
import uniffi.pqpn_android.SharedService
import uniffi.pqpn_android.previewInvite
import kotlin.concurrent.thread

private sealed interface Route {
    data object Home : Route
    data object Add : Route
    data class Splits(val connection: String) : Route
    data class Screenshare(val connection: String) : Route
    data class ScreenshareViewer(val connection: String) : Route
    data class ScreenshareTrust(val connection: String, val returnToScreenshare: Boolean) : Route
}

class MainActivity : ComponentActivity() {
    private val store by lazy { ConnectionStore(this) }
    private val screenshareStore by lazy { AndroidScreenshareTrustStore(this) }
    private var conns by mutableStateOf(emptyList<Connection>())
    private var route by mutableStateOf<Route>(Route.Home)
    private var invite by mutableStateOf("")
    private var joinError by mutableStateOf<String?>(null)
    private var joining by mutableStateOf(false)
    private var screenshareRefreshing by mutableStateOf(false)
    private var screenshareListError by mutableStateOf<String?>(null)
    private var screenshareRefreshGen = 0L
    private var trustRevision by mutableStateOf(0)
    private var hostAllowRemoteControl by mutableStateOf(false)
    private var hostShareAudio by mutableStateOf(false)
    private var hostRequireApproval by mutableStateOf(true)
    private val screenshareController by lazy {
        ScreenshareController(
            store = screenshareStore,
            startViewer = { req, cb ->
                PqpnVpnService.openScreenshareViewer(
                    request = req,
                    onResult = { res -> runOnUiThread { cb(res) } },
                )
            },
            attachViewer = { req, cb ->
                PqpnVpnService.attachScreenshareViewer(
                    request = req,
                    onResult = { res -> runOnUiThread { cb(res) } },
                )
            },
            onConnected = {
                trustRevision++
                PqpnVpnService.activeConnection.value?.let { id ->
                    route = Route.ScreenshareViewer(id)
                }
            },
        )
    }
    private val approval = InviteApproval(
        ::previewInvite,
        ::fetchScope,
        ::join,
        background = { work -> thread(name = "pqpn-scope", block = work) },
        onError = { e -> runOnUiThread { joinError = failureText(e) } },
    )

    // The VPN may not be up, and a join must not go through it anyway.
    private val offlineHost = object : Host {
        override fun protect(fd: Int) = true
        override fun onState(state: State, detail: String) {}
    }

    private fun fetchScope(uri: String) = Vpn(offlineHost).joinScope(uri)

    /** A connection waiting for the system's one-time VPN consent. */
    private var pendingConsent: String? = null

    override fun onStart() {
        super.onStart()
        PqpnVpnService.watch(true)
    }

    override fun onStop() {
        PqpnVpnService.watch(false)
        super.onStop()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        conns = store.list()
        invite = intent?.dataString.orEmpty()
        if (conns.isEmpty() || invite.isNotEmpty()) route = Route.Add
        enableEdgeToEdge()
        setContent { PqpnTheme { Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) { Screen() } } }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent) // a recreated activity must see this link, not the first launch's
        intent.dataString?.let {
            approval.decline()
            invite = it
            joinError = null
            route = Route.Add
        }
    }

    private fun reload() {
        conns = store.list()
    }

    /** Enrollment: new identity, redeem the invite, save as a new connection. */
    private fun join(approvedInvite: String, approvedScope: JoinScopeInfo) {
        joining = true
        joinError = null
        thread(name = "pqpn-join") {
            val result = runCatching {
                val id = newIdentity()
                val joined = Vpn(offlineHost).join(approvedInvite, id.identity, approvedScope)
                store.add(joined.profile, id.peerId.takeIf { joined.pending })
            }
            runOnUiThread {
                joining = false
                result.onSuccess {
                    reload()
                    if (invite.trim() == approvedInvite) {
                        invite = ""
                        // Or a recreated activity (theme change, rotation) offers the used link again.
                        setIntent(Intent(this, MainActivity::class.java))
                        route = Route.Home
                    }
                }
                joinError = result.exceptionOrNull()?.let { android.util.Log.e("pqpn", "join failed", it); failureText(it) }
            }
        }
    }

    private val consent = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        if (it.resultCode == RESULT_OK) PqpnVpnService.connect(this, pendingConsent)
    }

    // Without this (API 33+) the foreground notification, and its Disconnect action, stay hidden.
    private val notifications = registerForActivityResult(ActivityResultContracts.RequestPermission()) {
        pendingConsent?.let(::askConsent)
    }

    private val screenCaptureConsent = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { res ->
        val data = res.data
        if (res.resultCode == RESULT_OK && data != null) {
            ScreenshareHostService.start(
                context = this,
                resultCode = res.resultCode,
                resultData = data,
                allowRemoteControl = hostAllowRemoteControl,
                shareAudio = hostShareAudio,
                requireApproval = hostRequireApproval,
            )
        } else {
            toast("Screen sharing cancelled")
        }
    }

    private val audioPermission = registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        if (!granted) {
            hostShareAudio = false
            toast("Audio permission denied; sharing screen without audio")
        }
        launchScreenCapturePrompt()
    }

    private val pickFileToSend = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        val viewer = PqpnVpnService.activeViewer.value ?: return@registerForActivityResult
        if (uri == null) return@registerForActivityResult
        uploadPickedFile(viewer, uri)
    }

    private fun uploadPickedFile(viewer: ActiveViewerSession, uri: Uri) {
        thread(name = "pqpn-file-upload") {
            val res = runCatching {
                val displayName = sanitizeTransferDisplayName(resolveDisplayName(uri))
                val stagingDir = ensurePrivateTransferDir(cacheDir, "pqpn-upload")
                val tmp = File.createTempFile("send-", ".bin", stagingDir)
                try {
                    contentResolver.openInputStream(uri)?.use { input ->
                        tmp.outputStream().use { output ->
                            val buf = ByteArray(64 * 1024)
                            var total = 0L
                            while (true) {
                                val n = input.read(buf)
                                if (n < 0) break
                                total += n
                                if (total > MAX_ANDROID_UPLOAD_BYTES) {
                                    error("File exceeds 256 MiB upload limit")
                                }
                                output.write(buf, 0, n)
                            }
                        }
                    } ?: error("cannot open selected file")
                } catch (e: Throwable) {
                    runCatching { tmp.delete() }
                    throw e
                }
                viewer.sendFileFromTemp(displayName, tmp).getOrThrow()
                displayName
            }
            runOnUiThread {
                res.onSuccess { name -> toast("Uploading $name…") }
                    .onFailure { err -> toast(failureText(err)) }
            }
        }
    }

    private fun resolveDisplayName(uri: Uri): String? {
        contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
            if (c.moveToFirst()) {
                val idx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (idx >= 0) return c.getString(idx)?.takeIf { it.isNotBlank() }
            }
        }
        return uri.lastPathSegment?.substringAfterLast('/')?.takeIf { it.isNotBlank() }
    }

    private fun incomingTransferStagingDir(): File =
        ensurePrivateTransferDir(cacheDir, "pqpn-downloads")

    private fun startHostingScreen() {
        if (hostShareAudio && Build.VERSION.SDK_INT >= 29 &&
            checkSelfPermission(android.Manifest.permission.RECORD_AUDIO) != android.content.pm.PackageManager.PERMISSION_GRANTED
        ) {
            audioPermission.launch(android.Manifest.permission.RECORD_AUDIO)
        } else {
            launchScreenCapturePrompt()
        }
    }

    private fun launchScreenCapturePrompt() {
        val mgr = getSystemService(MediaProjectionManager::class.java)
        screenCaptureConsent.launch(mgr.createScreenCaptureIntent())
    }

    private fun openAccessibilitySettings() {
        try {
            startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
        } catch (_: ActivityNotFoundException) {
            toast("Could not open Accessibility settings")
        }
    }

    private fun connect(id: String) {
        pendingConsent = id
        if (android.os.Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) != android.content.pm.PackageManager.PERMISSION_GRANTED
        ) {
            notifications.launch(android.Manifest.permission.POST_NOTIFICATIONS)
        } else {
            askConsent(id)
        }
    }

    private fun askConsent(id: String) {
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
        val screenshareList by PqpnVpnService.screenshareList.collectAsState()
        val activeViewer by PqpnVpnService.activeViewer.collectAsState()
        val activeBridge by PqpnVpnService.activeScreenshare.collectAsState()
        val hostState by ScreenshareHostService.state.collectAsState()
        val pendingViewerApproval by ScreenshareHostService.pendingApproval.collectAsState()
        val accessibilityEnabled by PqpnInputAccessibilityService.isEnabled.collectAsState()
        // The service clears the mark of a device that has been approved.
        LaunchedEffect(ui, activeId) {
            if (ui is VpnUi.Connected) {
                reload()
                val cur = route
                if ((cur is Route.Screenshare && cur.connection != activeId) ||
                    (cur is Route.ScreenshareViewer && cur.connection != activeId)
                ) {
                    screenshareController.reset()
                    screenshareRefreshGen++
                    screenshareRefreshing = false
                    screenshareListError = null
                    route = Route.Home
                }
            } else {
                screenshareController.reset()
                screenshareRefreshGen++
                screenshareRefreshing = false
                screenshareListError = null
                if (route is Route.Screenshare || route is Route.ScreenshareViewer) route = Route.Home
            }
        }
        BackHandler(enabled = route != Route.Home && conns.isNotEmpty()) {
            val r = route
            route = when {
                r is Route.ScreenshareViewer && ui is VpnUi.Connected && activeId == r.connection ->
                    Route.Screenshare(r.connection)
                r is Route.ScreenshareTrust && r.returnToScreenshare && ui is VpnUi.Connected && activeId == r.connection ->
                    Route.Screenshare(r.connection)
                else -> Route.Home
            }
        }
        val screenBg = if (route is Route.ScreenshareViewer) Color(0xFF0A1014) else MaterialTheme.colorScheme.background
        Box(Modifier.fillMaxSize().background(screenBg).safeDrawingPadding()) {
            when (val r = route) {
                Route.Home -> Home(ui, activeId)
                Route.Add -> Add()
                is Route.Splits -> {
                    val conn = conns.firstOrNull { it.id == r.connection }
                    if (conn != null) {
                        Splits(conn, active = activeId == conn.id)
                    } else {
                        LaunchedEffect(r) { route = Route.Home }
                    }
                }
                is Route.Screenshare -> {
                    val conn = conns.firstOrNull {
                        it.id == r.connection && ui is VpnUi.Connected && activeId == r.connection
                    }
                    if (conn != null) {
                        LaunchedEffect(conn.id) { refreshScreenshare() }
                        ScreenshareScreen(
                            connectionId = conn.id,
                            connectionName = conn.name,
                            list = screenshareList,
                            activeViewer = activeViewer?.info,
                            activeBridge = activeBridge,
                            hostState = hostState,
                            accessibilityEnabled = accessibilityEnabled,
                            allowRemoteControl = hostAllowRemoteControl,
                            shareAudio = hostShareAudio,
                            requireApproval = hostRequireApproval,
                            onAllowRemoteControlChange = { enabled ->
                                hostAllowRemoteControl = enabled
                                if (enabled) hostRequireApproval = true
                            },
                            onShareAudioChange = { hostShareAudio = it },
                            onRequireApprovalChange = { hostRequireApproval = it },
                            onOpenAccessibilitySettings = ::openAccessibilitySettings,
                            onStartSharing = ::startHostingScreen,
                            onStopSharing = { ScreenshareHostService.stop(this@MainActivity) },
                            onDismissHostError = { ScreenshareHostService.clearError() },
                            controller = screenshareController,
                            refreshing = screenshareRefreshing,
                            listError = screenshareListError,
                            onRefresh = ::refreshScreenshare,
                            onOpenTrust = { route = Route.ScreenshareTrust(conn.id, returnToScreenshare = true) },
                            onOpenViewer = { route = Route.ScreenshareViewer(conn.id) },
                            onDetachViewer = { PqpnVpnService.disconnectScreenshareViewer() },
                            onCopy = ::copy,
                            onOpenRdp = ::openRdpEndpoint,
                            onDisconnectBridge = { PqpnVpnService.disconnectScreenshareBridge() },
                            onStopSession = ::stopScreenshareSession,
                            onBack = { route = Route.Home },
                        )
                    } else {
                        LaunchedEffect(r, ui, activeId, conns) { route = Route.Home }
                    }
                }
                is Route.ScreenshareViewer -> {
                    val viewer = activeViewer
                    if (ui is VpnUi.Connected && activeId == r.connection && viewer != null) {
                        DisposableEffect(Unit) {
                            onDispose {
                                requestedOrientation = ActivityInfo.SCREEN_ORIENTATION_UNSPECIFIED
                            }
                        }
                        ScreenshareViewerScreen(
                            session = viewer,
                            onPasteClipboard = {
                                val text = readClipboardText()
                                if (text != null) {
                                    viewer.sendClipboardText(text)
                                    toast("Sent clipboard to remote host")
                                } else {
                                    toast("Clipboard is empty")
                                }
                            },
                            onRemoteClipboard = { text ->
                                if (lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED)) {
                                    copy("Remote clipboard", text, sensitive = true)
                                }
                            },
                            onSendFile = {
                                pickFileToSend.launch(arrayOf("*/*"))
                            },
                            onAcceptIncomingFile = { transferId ->
                                viewer.acceptPendingOffer(transferId, incomingTransferStagingDir().absolutePath)
                            },
                            onFileNotice = { msg -> toast(msg) },
                            onToggleOrientation = { isLandscape ->
                                requestedOrientation = if (isLandscape) {
                                    ActivityInfo.SCREEN_ORIENTATION_PORTRAIT
                                } else {
                                    ActivityInfo.SCREEN_ORIENTATION_SENSOR_LANDSCAPE
                                }
                            },
                            onDetach = {
                                PqpnVpnService.disconnectScreenshareViewer()
                                route = Route.Screenshare(r.connection)
                            },
                            onStopRemote = { sid ->
                                stopScreenshareSession(sid)
                                route = Route.Screenshare(r.connection)
                            },
                        )
                    } else {
                        val fallback = if (ui is VpnUi.Connected && activeId == r.connection) {
                            Route.Screenshare(r.connection)
                        } else {
                            Route.Home
                        }
                        LaunchedEffect(r, ui, activeId, viewer) { route = fallback }
                    }
                }
                is Route.ScreenshareTrust -> {
                    val conn = conns.firstOrNull { it.id == r.connection }
                    if (conn != null) {
                        val cfg = remember(conn.id, trustRevision) { screenshareStore.load(conn.id) }
                        ScreenshareTrustScreen(
                            connectionName = conn.name,
                            config = cfg,
                            onSelectMode = { mode ->
                                screenshareStore.saveMode(conn.id, mode)
                                trustRevision++
                            },
                            onAddSeal = { seal ->
                                screenshareStore.upsertFleetSeal(conn.id, seal)
                                trustRevision++
                            },
                            onRemoveSeal = { name ->
                                screenshareStore.removeFleetSeal(conn.id, name)
                                trustRevision++
                            },
                            onRemovePin = { host ->
                                screenshareStore.removePin(conn.id, host)
                                trustRevision++
                            },
                            onBack = {
                                route = if (r.returnToScreenshare && ui is VpnUi.Connected && activeId == conn.id) {
                                    Route.Screenshare(conn.id)
                                } else {
                                    Route.Home
                                }
                            },
                        )
                    } else {
                        LaunchedEffect(r, conns) { route = Route.Home }
                    }
                }
            }
        }
        pendingViewerApproval?.let { pending ->
            IncomingViewerApprovalDialog(
                pending = pending,
                onAllow = { ScreenshareHostService.resolvePendingApproval(pending.sessionId, true) },
                onDeny = { ScreenshareHostService.resolvePendingApproval(pending.sessionId, false) },
            )
        }
    }

    private fun refreshScreenshare() {
        val gen = ++screenshareRefreshGen
        screenshareRefreshing = true
        screenshareListError = null
        PqpnVpnService.refreshScreenshare { res ->
            runOnUiThread {
                if (gen == screenshareRefreshGen) {
                    screenshareRefreshing = false
                    screenshareListError = res.exceptionOrNull()?.let(::failureText)
                }
            }
        }
    }

    private fun stopScreenshareSession(sessionId: String) {
        PqpnVpnService.stopScreenshareSession(sessionId) { res ->
            runOnUiThread {
                res.onFailure { toast(failureText(it)) }
            }
        }
    }

    private fun openRdpEndpoint(listenAddr: String) {
        try {
            startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("rdp://$listenAddr")))
        } catch (_: ActivityNotFoundException) {
            copy("RDP address", listenAddr, sensitive = false)
            toast("No RDP viewer app installed; copied $listenAddr")
        }
    }

    private val pill = RoundedCornerShape(50)

    // Named steps for the number of parallel connections; the stored value stays the count.
    private val SHARD_PRESETS = listOf(1 to "Battery saver", 2 to "Balanced", 4 to "Fast", 8 to "Maximum")

    private fun presetName(shards: Int) = SHARD_PRESETS.firstOrNull { it.first == shards }?.second ?: "$shards connections"

    @Composable
    private fun chipColors() = FilterChipDefaults.filterChipColors(
        selectedContainerColor = MaterialTheme.colorScheme.primaryContainer,
        selectedLabelColor = MaterialTheme.colorScheme.onPrimaryContainer,
    )

    @Composable
    private fun chipBorder(selected: Boolean) = FilterChipDefaults.filterChipBorder(
        enabled = true,
        selected = selected,
        borderColor = MaterialTheme.colorScheme.outline,
        selectedBorderColor = Color.Transparent,
    )

    @Composable
    private fun Home(ui: VpnUi, activeId: String?) {
        val cs = MaterialTheme.colorScheme
        val activeConn = conns.firstOrNull { it.id == activeId }
        val traffic by PqpnVpnService.stats.collectAsState()
        val shares by PqpnVpnService.shares.collectAsState()
        val screenshareList by PqpnVpnService.screenshareList.collectAsState()
        val activeViewer by PqpnVpnService.activeViewer.collectAsState()
        val activeBridge by PqpnVpnService.activeScreenshare.collectAsState()
        val hostState by ScreenshareHostService.state.collectAsState()
        val accessibilityEnabled by PqpnInputAccessibilityService.isEnabled.collectAsState()
        var guidance by remember { mutableStateOf(false) }
        Column(Modifier.fillMaxSize().padding(horizontal = 20.dp)) {
            LazyColumn(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                item {
                    Column(Modifier.fillMaxWidth().padding(top = 24.dp, bottom = 12.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                        // Smaller on failure: the explanation must not push Connect off the screen.
                        Orb(ui, Modifier.size(if (ui is VpnUi.Failed) 120.dp else 200.dp))
                        Text(
                            when (ui) {
                                VpnUi.Disconnected -> "Not connected"
                                VpnUi.Connecting -> "Connecting..."
                                is VpnUi.Connected -> "Connected (${ui.ip})"
                                is VpnUi.Failed -> "Could not connect"
                                VpnUi.Unapproved -> "Not approved yet"
                            },
                            style = MaterialTheme.typography.headlineSmall,
                            color = if (ui is VpnUi.Failed) cs.error else cs.onBackground,
                            textAlign = TextAlign.Center,
                        )
                        if (ui is VpnUi.Failed || ui == VpnUi.Unapproved) {
                            Text(
                                if (ui is VpnUi.Failed) failureText(ui.message) else "The gateway does not let this device in yet. Connect again when the administrator has approved it.",
                                style = MaterialTheme.typography.bodyMedium,
                                color = cs.onSurfaceVariant,
                                textAlign = TextAlign.Center,
                                modifier = Modifier.padding(vertical = 8.dp),
                            )
                        }
                        if (ui !is VpnUi.Failed && ui != VpnUi.Unapproved) {
                            Text(
                                activeConn?.let { "${it.name}  \u00b7  ${it.split.name}" } ?: "Post-quantum VPN",
                                style = MaterialTheme.typography.bodyMedium,
                                color = cs.onSurfaceVariant,
                                modifier = Modifier.padding(top = 4.dp),
                            )
                        }
                        traffic?.takeIf { ui is VpnUi.Connected }?.let {
                            Text(
                                "\u2193 ${rate(it.rxRate)}   \u2191 ${rate(it.txRate)}",
                                style = MaterialTheme.typography.titleMedium,
                                color = cs.primary,
                                modifier = Modifier.padding(top = 12.dp),
                            )
                            Text(
                                "${bytes(it.rx)} received  \u00b7  ${bytes(it.tx)} sent  \u00b7  up ${duration(it.upMs)}",
                                style = MaterialTheme.typography.bodySmall,
                                color = cs.onSurfaceVariant,
                            )
                        }
                    }
                }
                if (ui is VpnUi.Connected && activeConn != null) {
                    if (hostState is HostShareState.Hosting) {
                        item { Heading("SHARING THIS SCREEN") }
                        item(key = "home-host-sharing") {
                            ShareThisScreenCard(
                                hostState = hostState,
                                accessibilityEnabled = accessibilityEnabled,
                                allowRemoteControl = hostAllowRemoteControl,
                                shareAudio = hostShareAudio,
                                requireApproval = hostRequireApproval,
                                onAllowRemoteControlChange = { hostAllowRemoteControl = it },
                                onShareAudioChange = { hostShareAudio = it },
                                onRequireApprovalChange = { hostRequireApproval = it },
                                onOpenAccessibilitySettings = ::openAccessibilitySettings,
                                onStartSharing = ::startHostingScreen,
                                onStopSharing = { ScreenshareHostService.stop(this@MainActivity) },
                                onDismissError = { ScreenshareHostService.clearError() },
                            )
                        }
                    }
                    activeViewer?.let { viewer ->
                        item { Heading("ACTIVE REMOTE GRAPHICS") }
                        item(key = "home-viewer-${viewer.info.sessionId}") {
                            ActiveScreenshareViewerCard(
                                info = viewer.info,
                                onOpenViewer = { route = Route.ScreenshareViewer(activeConn.id) },
                                onDetach = { PqpnVpnService.disconnectScreenshareViewer() },
                                onStopRemote = ::stopScreenshareSession,
                            )
                        }
                    }
                    activeBridge?.let { bridge ->
                        item { Heading("ACTIVE REMOTE GRAPHICS") }
                        item(key = "home-bridge-${bridge.sessionId}") {
                            ActiveScreenshareBridgeCard(
                                info = bridge,
                                onCopy = ::copy,
                                onOpenRdp = ::openRdpEndpoint,
                                onDisconnectBridge = { PqpnVpnService.disconnectScreenshareBridge() },
                                onStopRemote = ::stopScreenshareSession,
                            )
                        }
                    }
                    item { Heading("REMOTE GRAPHICS") }
                    item(key = "home-remote-graphics") {
                        RemoteGraphicsSummaryCard(
                            list = screenshareList,
                            onOpen = { route = Route.Screenshare(activeConn.id) },
                            onTrust = { route = Route.ScreenshareTrust(activeConn.id, returnToScreenshare = false) },
                        )
                    }
                }
                shares?.takeIf { ui is VpnUi.Connected && it.isNotEmpty() }?.let { found ->
                    item { Heading("SHARED WITH YOU") }
                    items(found) { ShareCard(it) }
                }
                item { Heading("CONNECTIONS") }
                items(conns, key = { it.id }) { c -> ConnectionCard(c, activeId, ui) }
            }
            FilledTonalButton(
                onClick = { route = Route.Add },
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier.fillMaxWidth().padding(vertical = 12.dp).height(52.dp),
            ) { Text("Add connection") }
            TextButton(onClick = { guidance = true }, modifier = Modifier.fillMaxWidth()) { Text("Always-on VPN and lockdown") }
        }
        if (guidance) {
            AlertDialog(
                onDismissRequest = { guidance = false },
                title = { Text("Always-on VPN and lockdown") },
                text = {
                    Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Text("Android can start PQPN by itself and keep it on. In the VPN settings, tap the gear next to PQPN:")
                        Text("\u2022 Always-on VPN starts the connection you used last at boot and after a drop.")
                        Text("\u2022 Block connections without VPN (lockdown) also stops all traffic while PQPN is not connected, including while it reconnects.")
                        Text("With lockdown on and the gateway unreachable you have no internet until you turn lockdown off or the gateway returns. Turn it off before forgetting the connection you used last.")
                    }
                },
                confirmButton = {
                    TextButton(onClick = { guidance = false; startActivity(Intent(android.provider.Settings.ACTION_VPN_SETTINGS)) }) { Text("Open VPN settings") }
                },
                dismissButton = { TextButton(onClick = { guidance = false }) { Text("Close") } },
            )
        }
    }

    @Composable
    private fun Heading(text: String) {
        Text(text, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(top = 8.dp, start = 4.dp))
    }

    private fun copy(label: String, text: String, sensitive: Boolean = false) {
        val clip = ClipData.newPlainText(label, text)
        if (sensitive && android.os.Build.VERSION.SDK_INT >= 33) {
            clip.description.extras = PersistableBundle().apply {
                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            }
        }
        getSystemService(ClipboardManager::class.java).setPrimaryClip(clip)
        // Newer versions of Android show what was copied themselves.
        if (android.os.Build.VERSION.SDK_INT < 33) toast("Copied")
    }

    private fun readClipboardText(): String? {
        val cm = getSystemService(ClipboardManager::class.java)
        val item = cm.primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0) ?: return null
        return item.coerceToText(this)?.toString()?.takeIf { it.isNotEmpty() }
    }

    private fun toast(text: String) = android.widget.Toast.makeText(this, text, android.widget.Toast.LENGTH_SHORT).show()

    /** A service another device shares. Its names come from that device. */
    @Composable
    private fun ShareCard(s: SharedService) {
        val cs = MaterialTheme.colorScheme
        Card(
            Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(20.dp),
            colors = CardDefaults.cardColors(containerColor = cs.surfaceVariant),
            border = BorderStroke(1.dp, cs.outlineVariant),
        ) {
            Column(Modifier.padding(start = 20.dp, end = 8.dp, top = 14.dp, bottom = 4.dp)) {
                Text(s.name, style = MaterialTheme.typography.titleMedium, color = cs.onSurface, maxLines = 2, overflow = TextOverflow.Ellipsis)
                Text(
                    "From ${s.owner}  \u00b7  ${timeLeft(s.expiresInSecs.toLong())}",
                    style = MaterialTheme.typography.bodySmall, color = cs.onSurfaceVariant, maxLines = 2, overflow = TextOverflow.Ellipsis,
                )
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(s.host, Modifier.weight(1f), style = MaterialTheme.typography.bodySmall, color = cs.onSurfaceVariant)
                    TextButton(onClick = { copy("Address", s.host) }) { Text("Copy") }
                    TextButton(onClick = {
                        try {
                            startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("http://${s.host}/")))
                        } catch (_: ActivityNotFoundException) {
                            toast("There is no browser to open this with")
                        }
                    }) { Text("Open") }
                }
            }
        }
    }

    @Composable
    private fun ConnectionCard(c: Connection, activeId: String?, ui: VpnUi) {
        val cs = MaterialTheme.colorScheme
        val running = (ui is VpnUi.Connecting || ui is VpnUi.Connected) && activeId != null
        val mine = running && activeId == c.id
        var menu by remember { mutableStateOf(false) }
        var renaming by remember { mutableStateOf(false) }
        var forgetting by remember { mutableStateOf(false) }
        var sharding by remember { mutableStateOf(false) }
        var routing by remember { mutableStateOf(false) }

        Card(
            Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(24.dp),
            colors = CardDefaults.cardColors(containerColor = cs.surfaceVariant),
            border = BorderStroke(if (mine) 1.5.dp else 1.dp, if (mine) cs.primary else cs.outlineVariant),
        ) {
            Column(Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Box(Modifier.size(10.dp).clip(CircleShape).background(if (mine) cs.primary else cs.outline))
                    Column(Modifier.weight(1f).padding(start = 12.dp)) {
                        Text(c.name, style = MaterialTheme.typography.titleMedium, color = cs.onSurface)
                        if (c.name != c.address) Text(c.address, style = MaterialTheme.typography.bodySmall, color = cs.onSurfaceVariant)
                    }
                    Box {
                        TextButton(onClick = { menu = true }) { Text("Manage") }
                        DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
                            DropdownMenuItem(text = { Text("Rename") }, onClick = { menu = false; renaming = true })
                            DropdownMenuItem(text = { Text("Split profiles") }, onClick = { menu = false; route = Route.Splits(c.id) })
                            DropdownMenuItem(text = { Text("Performance (${presetName(c.shards)})") }, onClick = { menu = false; sharding = true })
                            DropdownMenuItem(text = { Text("IPv4 exit node") }, onClick = { menu = false; routing = true })
                            DropdownMenuItem(text = { Text("Remote graphics trust") }, onClick = { menu = false; route = Route.ScreenshareTrust(c.id, returnToScreenshare = false) })
                            DropdownMenuItem(text = { Text("Forget") }, enabled = !mine, onClick = { menu = false; forgetting = true })
                        }
                    }
                }
                Text("IPv4: ${c.ipv4Exit.label}\nIPv6: gateway routes; may be blocked if unavailable", style = MaterialTheme.typography.bodySmall, color = cs.onSurfaceVariant)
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
                            shape = pill,
                            colors = chipColors(),
                            border = chipBorder(s.id == c.activeSplit),
                        )
                    }
                }
                c.unapprovedId?.let { id ->
                    Column {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text("Waiting for approval", Modifier.weight(1f), style = MaterialTheme.typography.titleMedium, color = cs.onSurface)
                            TextButton(onClick = { copy("Device ID", id) }) { Text("Copy ID") }
                        }
                        Text(
                            "The gateway administrator must approve this device before it can connect. They can compare its ID:",
                            style = MaterialTheme.typography.bodySmall, color = cs.onSurfaceVariant,
                        )
                        // Two equal lines are easier to compare than an arbitrary break.
                        Text(id.chunked(32).joinToString("\n"), Modifier.padding(top = 8.dp), style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace, color = cs.onSurface)
                    }
                }
                val action = { if (mine) PqpnVpnService.disconnect(this@MainActivity) else connect(c.id) }
                val label = if (mine) "Disconnect" else if (running) "Switch here" else "Connect"
                val mod = Modifier.fillMaxWidth().height(52.dp)
                if (mine) {
                    FilledTonalButton(onClick = action, shape = RoundedCornerShape(16.dp), modifier = mod) { Text(label) }
                } else {
                    Button(onClick = action, shape = RoundedCornerShape(16.dp), modifier = mod) { Text(label) }
                }
            }
        }

        if (renaming) {
            var field by remember { mutableStateOf(androidx.compose.ui.text.input.TextFieldValue(c.name, androidx.compose.ui.text.TextRange(0, c.name.length))) }
            val name = field.text
            AlertDialog(
                onDismissRequest = { renaming = false },
                title = { Text("Rename") },
                text = { OutlinedTextField(value = field, onValueChange = { field = it }, singleLine = true, shape = RoundedCornerShape(16.dp)) },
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
        if (routing) {
            AlertDialog(
                onDismissRequest = { routing = false },
                title = { Text("IPv4 exit node") },
                text = {
                    Column {
                        Text("An exit node sends IPv4 internet traffic through this gateway. More specific routes still apply.")
                        Text("IPv6 is separate: gateway IPv6 routes apply; Android may block IPv6 when the VPN has no IPv6 configuration.")
                        Ipv4ExitMode.entries.forEach { mode ->
                            Row(
                                Modifier.fillMaxWidth().selectable(selected = c.ipv4Exit == mode, onClick = {
                                    store.update(c.copy(ipv4Exit = mode))
                                    reload()
                                    routing = false
                                    if (mine) connect(c.id)
                                }),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                RadioButton(selected = c.ipv4Exit == mode, onClick = null)
                                Text(mode.label)
                            }
                        }
                    }
                },
                confirmButton = {},
                dismissButton = { TextButton(onClick = { routing = false }) { Text("Cancel") } },
            )
        }
        if (sharding) {
            AlertDialog(
                onDismissRequest = { sharding = false },
                title = { Text("Performance") },
                text = {
                    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                        Text("Faster presets open more parallel connections to the gateway. That can raise speed on a fast link, at some battery cost.")
                        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            SHARD_PRESETS.forEach { (n, name) ->
                                FilterChip(
                                    selected = n == c.shards,
                                    onClick = {
                                        store.update(c.copy(shards = n))
                                        reload()
                                        sharding = false
                                        // Takes effect now if this is the running connection.
                                        if (mine) connect(c.id)
                                    },
                                    label = { Text("$name ($n)") },
                                    shape = pill,
                                    colors = chipColors(),
                                    border = chipBorder(n == c.shards),
                                )
                            }
                        }
                    }
                },
                confirmButton = {},
                dismissButton = { TextButton(onClick = { sharding = false }) { Text("Cancel") } },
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
                        screenshareStore.removeConnection(c.id)
                        reload()
                        forgetting = false
                        if (conns.isEmpty()) route = Route.Add
                    }) { Text("Forget", color = cs.error) }
                },
                dismissButton = { TextButton(onClick = { forgetting = false }) { Text("Cancel") } },
            )
        }
    }

    @Composable
    private fun Add() {
        val cs = MaterialTheme.colorScheme
        Column(
            Modifier.fillMaxSize().padding(horizontal = 24.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp, Alignment.CenterVertically),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Orb(VpnUi.Disconnected, Modifier.size(140.dp))
            Text(if (conns.isEmpty()) "Welcome to PQPN" else "Add connection", style = MaterialTheme.typography.headlineLarge, color = cs.onBackground)
            Text(
                "Open an invite link from your administrator, scan its QR code, or paste it below.",
                color = cs.onSurfaceVariant,
                textAlign = TextAlign.Center,
            )
            OutlinedTextField(
                value = invite,
                onValueChange = { invite = it },
                label = { Text("pqpn://join?...") },
                // An invite with an embedded certificate is over 1 KB: keep Join on screen.
                maxLines = 3,
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier.fillMaxWidth(),
            )
            val scan = rememberLauncherForActivityResult(ScanContract()) { r ->
                r.contents?.let { invite = it }
            }
            val mod = Modifier.fillMaxWidth().height(52.dp)
            Button(onClick = {
                joinError = null
                runCatching { approval.review(invite) }
                    .onFailure { joinError = failureText(it) }
            }, enabled = invite.isNotBlank() && !joining, shape = RoundedCornerShape(16.dp), modifier = mod) {
                Text(if (joining) "Joining..." else "Review invitation")
            }
            FilledTonalButton(
                onClick = { scan.launch(ScanOptions().setDesiredBarcodeFormats(ScanOptions.QR_CODE).setBeepEnabled(false).setOrientationLocked(false)) },
                enabled = !joining,
                shape = RoundedCornerShape(16.dp),
                modifier = mod,
            ) { Text("Scan QR code") }
            joinError?.let { Text(it, color = cs.error, textAlign = TextAlign.Center) }
            if (conns.isNotEmpty()) TextButton(onClick = { route = Route.Home }) { Text("Cancel") }
        }
        approval.pending?.let { pending ->
            AlertDialog(
                onDismissRequest = approval::decline,
                title = { Text(if (pending.scope == null) "Review invitation" else "Confirm routing scope") },
                text = {
                    Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                        Text("Gateway endpoint: ${pending.details.endpoint}")
                        Text("Full gateway peer ID: ${pending.details.gatewayPeerId}")
                        val scope = pending.scope
                        if (scope == null) {
                            Text("This identity comes from the invitation and is unauthenticated. Verify it with your administrator using a trusted channel.")
                            Text(if (pending.loading) "Asking the gateway to prove its identity..." else "Next, the gateway must prove this identity and state its routes before your invitation is sent.")
                        } else {
                            Text("The gateway proved this identity. Routes it pushes to this phone:")
                            Text(scope.routes.joinToString("\n").ifEmpty { "(none)" })
                            if (scope.dnsServers.isNotEmpty()) Text("DNS: ${scope.dnsServers.joinToString(", ")}")
                            if (scope.defaultRoute) Text("This gateway routes ALL of this phone's traffic through itself.", color = MaterialTheme.colorScheme.error)
                        }
                    }
                },
                confirmButton = {
                    TextButton(onClick = approval::approve, enabled = !pending.loading) {
                        Text(
                            when {
                                pending.scope == null -> "Verify gateway"
                                pending.scope!!.defaultRoute -> "Route all traffic and join"
                                else -> "Join"
                            },
                        )
                    }
                },
                dismissButton = { TextButton(onClick = approval::decline) { Text("Decline") } },
            )
        }
    }

    @Composable
    private fun AppIcon(pkg: String) {
        val icon by produceState<ImageBitmap?>(null, pkg) {
            value = withContext(Dispatchers.IO) {
                runCatching { packageManager.getApplicationIcon(pkg).toBitmap(96, 96).asImageBitmap() }.getOrNull()
            }
        }
        val mod = Modifier.size(40.dp).clip(RoundedCornerShape(10.dp))
        icon?.let { Image(it, null, mod) } ?: Box(mod.background(MaterialTheme.colorScheme.outlineVariant))
    }

    @Composable
    private fun Splits(c: Connection, active: Boolean) {
        val cs = MaterialTheme.colorScheme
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

        Column(Modifier.fillMaxSize().padding(horizontal = 20.dp, vertical = 16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Column {
                Text("Split profiles", style = MaterialTheme.typography.headlineSmall, color = cs.onBackground)
                Text(c.name, style = MaterialTheme.typography.bodySmall, color = cs.onSurfaceVariant)
            }
            Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                c.splits.forEach { p ->
                    FilterChip(
                        selected = p.id == s.id,
                        onClick = { store.update(c.copy(activeSplit = p.id)); reload() },
                        label = { Text(p.name) },
                        shape = pill,
                        colors = chipColors(),
                        border = chipBorder(p.id == s.id),
                    )
                }
                AssistChip(
                    onClick = {
                        val p = SplitProfile(name = "Profile ${c.splits.size + 1}")
                        store.update(c.copy(splits = c.splits + p, activeSplit = p.id))
                        reload()
                    },
                    label = { Text("New profile") },
                    shape = pill,
                )
            }
            OutlinedTextField(
                value = s.name,
                onValueChange = { save(s.copy(name = it)) },
                label = { Text("Name") },
                singleLine = true,
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier.fillMaxWidth(),
            )
            Card(
                Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(20.dp),
                colors = CardDefaults.cardColors(containerColor = cs.surfaceVariant),
                border = BorderStroke(1.dp, cs.outlineVariant),
            ) {
                SplitMode.entries.forEach { m ->
                    Row(
                        Modifier.fillMaxWidth().selectable(s.mode == m, onClick = { save(s.copy(mode = m)) }).padding(horizontal = 16.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        RadioButton(selected = s.mode == m, onClick = null)
                        Text(m.label, Modifier.padding(start = 12.dp), color = cs.onSurface)
                    }
                }
            }
            if (s.mode != SplitMode.ALL) {
                OutlinedTextField(
                    value = query,
                    onValueChange = { query = it },
                    label = { Text("Search apps") },
                    singleLine = true,
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.fillMaxWidth(),
                )
                LazyColumn(Modifier.weight(1f)) {
                    items(apps.filter { it.first.contains(query, ignoreCase = true) }, key = { it.second }) { (label, pkg) ->
                        val on = pkg in s.packages
                        Row(
                            Modifier.fillMaxWidth().toggleable(on, onValueChange = {
                                save(s.copy(packages = if (it) s.packages + pkg else s.packages - pkg))
                            }).padding(vertical = 6.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            AppIcon(pkg)
                            Text(label, Modifier.weight(1f).padding(horizontal = 14.dp), color = cs.onSurface)
                            Checkbox(checked = on, onCheckedChange = null)
                        }
                    }
                }
            } else {
                Text("Every app uses the tunnel.", Modifier.weight(1f), color = cs.onSurfaceVariant)
            }
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                if (c.splits.size > 1) {
                    TextButton(onClick = {
                        val rest = c.splits.filter { it.id != s.id }
                        store.update(c.copy(splits = rest, activeSplit = rest.first().id))
                        reload()
                    }) { Text("Delete this profile", color = cs.error) }
                }
                Spacer(Modifier.weight(1f))
            }
            Button(onClick = done, shape = RoundedCornerShape(16.dp), modifier = Modifier.fillMaxWidth().height(52.dp)) { Text("Done") }
        }
    }
}
