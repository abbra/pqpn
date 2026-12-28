package li.vda.pqpn

import android.os.Build
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import uniffi.pqpn_android.ScreenshareAttachMode
import uniffi.pqpn_android.ScreenshareBridgeInfo
import uniffi.pqpn_android.ScreenshareClipboardPolicy
import uniffi.pqpn_android.ScreenshareFleetSeal
import uniffi.pqpn_android.ScreenshareHostInfo
import uniffi.pqpn_android.ScreenshareList
import uniffi.pqpn_android.ScreenshareRdpTransport
import uniffi.pqpn_android.ScreenshareSessionInfo
import uniffi.pqpn_android.ScreenshareTrustOutcome
import uniffi.pqpn_android.ScreenshareViewerInfo

private val PillShape = RoundedCornerShape(50)

internal fun shortPeerId(peerId: String): String =
    if (peerId.length > 12) peerId.take(12) else peerId

internal fun formatTrustOutcome(outcome: ScreenshareTrustOutcome): String = when (outcome) {
    is ScreenshareTrustOutcome.FleetSeal -> "Verified by fleet seal: ${outcome.sealName}"
    ScreenshareTrustOutcome.Pinned -> "Verified by pinned TOFU host key"
    is ScreenshareTrustOutcome.PinnedNew -> "Pinned new host key (TOFU)"
}

internal fun formatClipboardPolicy(policy: ScreenshareClipboardPolicy): String = when (policy) {
    ScreenshareClipboardPolicy.DISABLED -> "Clipboard off"
    ScreenshareClipboardPolicy.TO_HOST -> "Clipboard to host"
    ScreenshareClipboardPolicy.FROM_HOST -> "Clipboard from host"
    ScreenshareClipboardPolicy.BIDIRECTIONAL -> "Clipboard two-way"
}

@Composable
private fun screenshareChipColors() = FilterChipDefaults.filterChipColors(
    selectedContainerColor = MaterialTheme.colorScheme.primaryContainer,
    selectedLabelColor = MaterialTheme.colorScheme.onPrimaryContainer,
)

@Composable
private fun screenshareChipBorder(selected: Boolean) = FilterChipDefaults.filterChipBorder(
    enabled = true,
    selected = selected,
    borderColor = MaterialTheme.colorScheme.outline,
    selectedBorderColor = Color.Transparent,
)

@Composable
private fun SectionHeading(text: String) {
    Text(
        text,
        style = MaterialTheme.typography.labelMedium,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = Modifier.padding(top = 8.dp, start = 4.dp),
    )
}

/** Compact summary card shown on Home while the VPN is connected. */
@Composable
internal fun RemoteGraphicsSummaryCard(
    list: ScreenshareList?,
    onOpen: () -> Unit,
    onTrust: () -> Unit,
) {
    val cs = MaterialTheme.colorScheme
    val summary = when {
        list == null -> "Connect to remote desktops over end-to-end PQPN."
        list.hosts.isEmpty() && list.sessions.isEmpty() -> "No online screenshare hosts reported yet."
        else -> {
            val h = if (list.hosts.size == 1) "1 host online" else "${list.hosts.size} hosts online"
            val s = when (list.sessions.size) {
                0 -> "no active sessions"
                1 -> "1 session"
                else -> "${list.sessions.size} sessions"
            }
            "$h  \u00b7  $s"
        }
    }
    Card(
        Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(containerColor = cs.surfaceVariant),
        border = BorderStroke(1.dp, cs.outlineVariant),
    ) {
        Column(Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("Remote graphics", style = MaterialTheme.typography.titleMedium, color = cs.onSurface)
                    Text(summary, style = MaterialTheme.typography.bodySmall, color = cs.onSurfaceVariant)
                }
                TextButton(onClick = onTrust) { Text("Host trust") }
            }
            FilledTonalButton(
                onClick = onOpen,
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier.fillMaxWidth().height(48.dp),
            ) {
                Text("Open remote graphics")
            }
        }
    }
}

/** Active built-in `IronRDP` viewer session card shown on Home and Remote graphics. */
@Composable
internal fun ActiveScreenshareViewerCard(
    info: ScreenshareViewerInfo,
    onOpenViewer: () -> Unit,
    onDetach: () -> Unit,
    onStopRemote: (String) -> Unit,
) {
    val cs = MaterialTheme.colorScheme
    var confirmStop by remember { mutableStateOf(false) }
    val capsSummary = buildList {
        add("${info.width}\u00d7${info.height}")
        add(if (info.viewOnly) "View-only" else "Interactive")
        add(formatClipboardPolicy(info.clipboard))
        if (info.audio) add("Audio on")
    }.joinToString("  \u00b7  ")

    Card(
        Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        colors = CardDefaults.cardColors(containerColor = cs.surfaceVariant),
        border = BorderStroke(1.5.dp, cs.primary),
    ) {
        Column(Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text(
                "${info.hostName} (${info.profile})",
                style = MaterialTheme.typography.titleMedium,
                color = cs.onSurface,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                formatTrustOutcome(info.trustOutcome),
                style = MaterialTheme.typography.bodySmall,
                color = cs.primary,
            )
            Text(capsSummary, style = MaterialTheme.typography.bodySmall, color = cs.onSurfaceVariant)
            Button(
                onClick = onOpenViewer,
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier.fillMaxWidth().height(48.dp),
            ) {
                Text("Open viewer")
            }
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilledTonalButton(
                    onClick = onDetach,
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.weight(1f).height(44.dp),
                ) {
                    Text("Detach")
                }
                TextButton(
                    onClick = { confirmStop = true },
                    modifier = Modifier.height(44.dp),
                ) {
                    Text("Stop session", color = cs.error)
                }
            }
        }
    }

    if (confirmStop) {
        AlertDialog(
            onDismissRequest = { confirmStop = false },
            title = { Text("Stop remote session?") },
            text = { Text("This ends session ${info.sessionId} on ${info.hostName} and closes its desktop.") },
            confirmButton = {
                TextButton(onClick = {
                    confirmStop = false
                    onStopRemote(info.sessionId)
                }) { Text("Stop session", color = cs.error) }
            },
            dismissButton = { TextButton(onClick = { confirmStop = false }) { Text("Cancel") } },
        )
    }
}

/** Active local `127.0.0.1:<port>` E2E loopback bridge card. */
@Composable
internal fun ActiveScreenshareBridgeCard(
    info: ScreenshareBridgeInfo,
    onCopy: (label: String, text: String, sensitive: Boolean) -> Unit,
    onOpenRdp: (String) -> Unit,
    onDisconnectBridge: () -> Unit,
    onStopRemote: (String) -> Unit,
) {
    val cs = MaterialTheme.colorScheme
    var confirmStop by remember { mutableStateOf(false) }
    val transportLabel = when (info.rdpTransport) {
        ScreenshareRdpTransport.PlainInE2e -> "Plain-in-E2E"
        is ScreenshareRdpTransport.RdpTls -> "RDP-TLS"
    }
    val capsSummary = buildList {
        add(if (info.viewOnly) "View-only" else "Interactive")
        add(formatClipboardPolicy(info.clipboard))
        if (info.audio) add("Audio on")
        add(transportLabel)
    }.joinToString("  \u00b7  ")

    Card(
        Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        colors = CardDefaults.cardColors(containerColor = cs.surfaceVariant),
        border = BorderStroke(1.5.dp, cs.primary),
    ) {
        Column(Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text(
                "${info.hostName} (${info.profile})",
                style = MaterialTheme.typography.titleMedium,
                color = cs.onSurface,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                formatTrustOutcome(info.trustOutcome),
                style = MaterialTheme.typography.bodySmall,
                color = cs.primary,
            )
            Text(capsSummary, style = MaterialTheme.typography.bodySmall, color = cs.onSurfaceVariant)
            Text(
                "Local RDP endpoint (E2E PQPN encrypted)",
                style = MaterialTheme.typography.labelMedium,
                color = cs.onSurfaceVariant,
            )
            Text(
                info.listenAddr,
                style = MaterialTheme.typography.titleMedium,
                fontFamily = FontFamily.Monospace,
                color = cs.onSurface,
            )
            when (val transport = info.rdpTransport) {
                ScreenshareRdpTransport.PlainInE2e -> {
                    Text(
                        "Connect your RDP client to ${info.listenAddr} without NLA/TLS (protected by nested PQPN E2E).",
                        style = MaterialTheme.typography.bodySmall,
                        color = cs.onSurfaceVariant,
                    )
                }

                is ScreenshareRdpTransport.RdpTls -> {
                    transport.username?.let { user ->
                        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                            Text("User: $user", Modifier.weight(1f), style = MaterialTheme.typography.bodySmall, color = cs.onSurface)
                            TextButton(onClick = { onCopy("RDP username", user, false) }) { Text("Copy user") }
                        }
                    }
                    transport.secret?.let { secret ->
                        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                            Text("Ephemeral session password", Modifier.weight(1f), style = MaterialTheme.typography.bodySmall, color = cs.onSurface)
                            TextButton(onClick = { onCopy("RDP password", secret, true) }) { Text("Copy password") }
                        }
                    }
                    transport.certSha256?.let { sha ->
                        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                                Text("Pinned RDP TLS SHA-256", Modifier.weight(1f), style = MaterialTheme.typography.bodySmall, color = cs.onSurfaceVariant)
                                TextButton(onClick = { onCopy("RDP TLS SHA-256", sha, false) }) { Text("Copy") }
                            }
                            Text(
                                sha.chunked(32).joinToString("\n"),
                                style = MaterialTheme.typography.bodySmall,
                                fontFamily = FontFamily.Monospace,
                                color = cs.onSurface,
                            )
                        }
                    }
                }
            }
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    onClick = { onOpenRdp(info.listenAddr) },
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.weight(1f).height(48.dp),
                ) {
                    Text("Open RDP")
                }
                OutlinedButton(
                    onClick = { onCopy("RDP address", info.listenAddr, false) },
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.height(48.dp),
                ) {
                    Text("Copy")
                }
            }
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilledTonalButton(
                    onClick = onDisconnectBridge,
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.weight(1f).height(44.dp),
                ) {
                    Text("Detach bridge")
                }
                TextButton(
                    onClick = { confirmStop = true },
                    modifier = Modifier.height(44.dp),
                ) {
                    Text("Stop session", color = cs.error)
                }
            }
        }
    }

    if (confirmStop) {
        AlertDialog(
            onDismissRequest = { confirmStop = false },
            title = { Text("Stop remote session?") },
            text = { Text("This ends session ${info.sessionId} on ${info.hostName} and closes its desktop.") },
            confirmButton = {
                TextButton(onClick = {
                    confirmStop = false
                    onStopRemote(info.sessionId)
                }) { Text("Stop session", color = cs.error) }
            },
            dismissButton = { TextButton(onClick = { confirmStop = false }) { Text("Cancel") } },
        )
    }
}

/** Card for sharing this Android device's screen as a `pqpn screenshare host`. */
@Composable
internal fun ShareThisScreenCard(
    hostState: HostShareState,
    accessibilityEnabled: Boolean,
    allowRemoteControl: Boolean,
    shareAudio: Boolean,
    requireApproval: Boolean,
    onAllowRemoteControlChange: (Boolean) -> Unit,
    onShareAudioChange: (Boolean) -> Unit,
    onRequireApprovalChange: (Boolean) -> Unit,
    onOpenAccessibilitySettings: () -> Unit,
    onStartSharing: () -> Unit,
    onStopSharing: () -> Unit,
    onDismissError: () -> Unit,
) {
    val cs = MaterialTheme.colorScheme
    val isHosting = hostState is HostShareState.Hosting
    val isStarting = hostState is HostShareState.Starting
    Card(
        Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(containerColor = cs.surfaceVariant),
        border = BorderStroke(if (isHosting) 1.5.dp else 1.dp, if (isHosting) cs.primary else cs.outlineVariant),
    ) {
        Column(Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("Share this screen", style = MaterialTheme.typography.titleMedium, color = cs.onSurface)
                    val subtitle = when (hostState) {
                        HostShareState.Stopped -> "Expose this Android display over nested E2E PQPN."
                        HostShareState.Starting -> "Registering device as a screenshare host..."
                        is HostShareState.Hosting -> buildString {
                            append("Host ${hostState.shortId}  \u00b7  ${hostState.width}\u00d7${hostState.height}")
                            append(if (hostState.viewOnly) "  \u00b7  View-only" else "  \u00b7  Remote control")
                            if (hostState.audio) append("  \u00b7  Audio")
                        }
                        is HostShareState.Failed -> "Could not start screen sharing."
                    }
                    Text(
                        subtitle,
                        style = MaterialTheme.typography.bodySmall,
                        color = if (isHosting) cs.primary else cs.onSurfaceVariant,
                    )
                }
            }

            if (hostState is HostShareState.Hosting) {
                val viewerText = hostState.activeViewerLabel?.let { lbl ->
                    val peer = hostState.activeViewerPeerId?.let(::shortPeerId) ?: ""
                    "Active viewer: $lbl ($peer)"
                } ?: "Waiting for an authorized PQPN viewer to connect (profile: ${hostState.profileName})."
                Text(viewerText, style = MaterialTheme.typography.bodySmall, color = cs.onSurface)
                FilledTonalButton(
                    onClick = onStopSharing,
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.fillMaxWidth().height(48.dp),
                ) {
                    Text("Stop sharing", color = cs.error)
                }
            } else {
                if (hostState is HostShareState.Failed) {
                    Text(hostState.message, style = MaterialTheme.typography.bodySmall, color = cs.error)
                    TextButton(onClick = onDismissError) { Text("Dismiss") }
                }

                val approvalLocked = allowRemoteControl
                val effectiveApproval = requireApproval || approvalLocked
                Row(
                    Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    FilterChip(
                        selected = effectiveApproval,
                        onClick = { onRequireApprovalChange(!requireApproval) },
                        enabled = !isStarting && !approvalLocked,
                        label = { Text("Ask to approve") },
                        shape = PillShape,
                        colors = screenshareChipColors(),
                        border = screenshareChipBorder(effectiveApproval),
                    )
                    FilterChip(
                        selected = allowRemoteControl,
                        onClick = { onAllowRemoteControlChange(!allowRemoteControl) },
                        enabled = !isStarting,
                        label = { Text("Remote control") },
                        shape = PillShape,
                        colors = screenshareChipColors(),
                        border = screenshareChipBorder(allowRemoteControl),
                    )
                    if (Build.VERSION.SDK_INT >= 29) {
                        FilterChip(
                            selected = shareAudio,
                            onClick = { onShareAudioChange(!shareAudio) },
                            enabled = !isStarting,
                            label = { Text("App audio") },
                            shape = PillShape,
                            colors = screenshareChipColors(),
                            border = screenshareChipBorder(shareAudio),
                        )
                    }
                }

                Button(
                    onClick = onStartSharing,
                    enabled = !isStarting,
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.fillMaxWidth().height(48.dp),
                ) {
                    Text(if (isStarting) "Starting..." else "Start sharing screen")
                }

                if (allowRemoteControl && !accessibilityEnabled) {
                    Text(
                        "Remote touch and navigation require enabling \"PQPN Remote Control\" in Android Accessibility settings. Without it, sessions stay view-only.",
                        style = MaterialTheme.typography.bodySmall,
                        color = cs.onSurfaceVariant,
                    )
                    OutlinedButton(
                        onClick = onOpenAccessibilitySettings,
                        shape = RoundedCornerShape(16.dp),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text("Open Accessibility settings")
                    }
                } else if (allowRemoteControl) {
                    Text(
                        "PQPN Remote Control accessibility service is active.",
                        style = MaterialTheme.typography.bodySmall,
                        color = cs.primary,
                    )
                }
            }
        }
    }
}

/** Fail-closed consent dialog shown when a remote PQPN viewer requests this Android screen. */
@Composable
internal fun IncomingViewerApprovalDialog(
    pending: PendingViewerApproval,
    onAllow: () -> Unit,
    onDeny: () -> Unit,
) {
    val cs = MaterialTheme.colorScheme
    AlertDialog(
        onDismissRequest = onDeny,
        title = { Text("Allow remote viewer?") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("Viewer `${pending.viewerLabel}` wants to view this Android screen.")
                Text(
                    "Verify the viewer's ML-DSA peer ID before allowing access:",
                    style = MaterialTheme.typography.bodySmall,
                    color = cs.onSurfaceVariant,
                )
                Text(
                    pending.viewerPeerId.chunked(32).joinToString("\n"),
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = FontFamily.Monospace,
                    color = cs.onSurface,
                )
            }
        },
        confirmButton = { TextButton(onClick = onAllow) { Text("Allow") } },
        dismissButton = { TextButton(onClick = onDeny) { Text("Deny", color = cs.error) } },
    )
}

/** Dedicated Remote Graphics screen: active viewer/bridge, this-device hosting, sessions, online hosts, and TOFU dialog. */
@Composable
internal fun ScreenshareScreen(
    connectionId: String,
    connectionName: String,
    list: ScreenshareList?,
    activeViewer: ScreenshareViewerInfo?,
    activeBridge: ScreenshareBridgeInfo?,
    hostState: HostShareState,
    accessibilityEnabled: Boolean,
    allowRemoteControl: Boolean,
    shareAudio: Boolean,
    requireApproval: Boolean,
    onAllowRemoteControlChange: (Boolean) -> Unit,
    onShareAudioChange: (Boolean) -> Unit,
    onRequireApprovalChange: (Boolean) -> Unit,
    onOpenAccessibilitySettings: () -> Unit,
    onStartSharing: () -> Unit,
    onStopSharing: () -> Unit,
    onDismissHostError: () -> Unit,
    controller: ScreenshareController,
    refreshing: Boolean,
    listError: String?,
    onRefresh: () -> Unit,
    onOpenTrust: () -> Unit,
    onOpenViewer: () -> Unit,
    onDetachViewer: () -> Unit,
    onCopy: (label: String, text: String, sensitive: Boolean) -> Unit,
    onOpenRdp: (String) -> Unit,
    onDisconnectBridge: () -> Unit,
    onStopSession: (String) -> Unit,
    onBack: () -> Unit,
) {
    val cs = MaterialTheme.colorScheme
    Column(Modifier.fillMaxSize().padding(horizontal = 20.dp, vertical = 16.dp)) {
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text("Remote graphics", style = MaterialTheme.typography.headlineSmall, color = cs.onBackground)
                Text(connectionName, style = MaterialTheme.typography.bodySmall, color = cs.onSurfaceVariant)
            }
            TextButton(onClick = onOpenTrust) { Text("Trust") }
            TextButton(onClick = onRefresh, enabled = !refreshing) {
                Text(if (refreshing) "..." else "Refresh")
            }
        }

        if (controller.connecting) {
            Text(
                "Connecting to remote desktop over end-to-end PQPN...",
                style = MaterialTheme.typography.bodySmall,
                color = cs.primary,
                modifier = Modifier.padding(top = 8.dp),
            )
        }
        (controller.error ?: listError)?.let { err ->
            Card(
                Modifier.fillMaxWidth().padding(top = 10.dp),
                shape = RoundedCornerShape(16.dp),
                colors = CardDefaults.cardColors(containerColor = cs.surfaceVariant),
                border = BorderStroke(1.dp, cs.error),
            ) {
                Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(err, style = MaterialTheme.typography.bodySmall, color = cs.error)
                    if (controller.error != null) {
                        TextButton(onClick = controller::clearError) { Text("Dismiss") }
                    }
                }
            }
        }

        LazyColumn(
            Modifier.weight(1f).padding(top = 12.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            activeViewer?.let { viewer ->
                item { SectionHeading("ACTIVE VIEWER") }
                item(key = "viewer-${viewer.sessionId}") {
                    ActiveScreenshareViewerCard(
                        info = viewer,
                        onOpenViewer = onOpenViewer,
                        onDetach = onDetachViewer,
                        onStopRemote = onStopSession,
                    )
                }
            }

            activeBridge?.let { bridge ->
                item { SectionHeading("ACTIVE BRIDGE") }
                item(key = "bridge-${bridge.sessionId}") {
                    ActiveScreenshareBridgeCard(
                        info = bridge,
                        onCopy = onCopy,
                        onOpenRdp = onOpenRdp,
                        onDisconnectBridge = onDisconnectBridge,
                        onStopRemote = onStopSession,
                    )
                }
            }

            item { SectionHeading("THIS DEVICE") }
            item(key = "host-this-device") {
                ShareThisScreenCard(
                    hostState = hostState,
                    accessibilityEnabled = accessibilityEnabled,
                    allowRemoteControl = allowRemoteControl,
                    shareAudio = shareAudio,
                    requireApproval = requireApproval,
                    onAllowRemoteControlChange = onAllowRemoteControlChange,
                    onShareAudioChange = onShareAudioChange,
                    onRequireApprovalChange = onRequireApprovalChange,
                    onOpenAccessibilitySettings = onOpenAccessibilitySettings,
                    onStartSharing = onStartSharing,
                    onStopSharing = onStopSharing,
                    onDismissError = onDismissHostError,
                )
            }

            val sessions = list?.sessions.orEmpty().distinctBy { it.sessionId }
            if (sessions.isNotEmpty()) {
                item { SectionHeading("SESSIONS") }
                items(sessions, key = { it.sessionId }) { session ->
                    SessionCard(
                        session = session,
                        busy = controller.connecting,
                        onAttach = { mode ->
                            controller.request(
                                connectionId,
                                ScreenshareAction.Attach(
                                    sessionId = session.sessionId,
                                    hostName = session.hostName.ifBlank { session.hostPeerId },
                                    hostPeerId = session.hostPeerId,
                                    profile = session.profile,
                                    mode = mode,
                                ),
                            )
                        },
                        onStop = { onStopSession(session.sessionId) },
                    )
                }
            }

            item { SectionHeading("ONLINE HOSTS") }
            val hosts = list?.hosts.orEmpty().distinctBy { it.peerId }
            if (hosts.isEmpty()) {
                item {
                    Text(
                        if (list == null) "Loading screenshare hosts..." else "No online screenshare hosts are authorized for this device.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = cs.onSurfaceVariant,
                        modifier = Modifier.padding(horizontal = 4.dp, vertical = 8.dp),
                    )
                }
            } else {
                items(hosts, key = { it.peerId }) { host ->
                    HostCard(
                        host = host,
                        busy = controller.connecting,
                        onConnect = { profile, viewOnly ->
                            controller.request(
                                connectionId,
                                ScreenshareAction.Start(
                                    hostName = host.name.ifBlank { host.peerId },
                                    hostPeerId = host.peerId,
                                    profile = profile,
                                    viewOnly = viewOnly,
                                ),
                            )
                        },
                    )
                }
            }
        }

        FilledTonalButton(
            onClick = onBack,
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier.fillMaxWidth().padding(top = 12.dp).height(52.dp),
        ) {
            Text("Done")
        }
    }

    controller.pendingTofu?.let { pending ->
        TofuConfirmationDialog(
            pending = pending,
            onApprove = controller::approveTofu,
            onDecline = controller::declineTofu,
        )
    }
}

@Composable
private fun HostCard(
    host: ScreenshareHostInfo,
    busy: Boolean,
    onConnect: (profile: String, viewOnly: Boolean) -> Unit,
) {
    val cs = MaterialTheme.colorScheme
    var selectedProfile by remember(host.peerId, host.profiles) {
        mutableStateOf(host.profiles.firstOrNull()?.name ?: "desktop")
    }
    var viewOnly by remember(host.peerId) { mutableStateOf(false) }

    Card(
        Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(containerColor = cs.surfaceVariant),
        border = BorderStroke(1.dp, cs.outlineVariant),
    ) {
        Column(Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text(host.name.ifBlank { shortPeerId(host.peerId) }, style = MaterialTheme.typography.titleMedium, color = cs.onSurface)
            val platform = listOf(host.os, host.arch).filter { it.isNotBlank() }.joinToString("/")
            val details = buildList {
                add(shortPeerId(host.peerId))
                if (platform.isNotBlank()) add(platform)
                add("sessions ${host.activeSessions}/${host.maxSessions}")
            }.joinToString("  \u00b7  ")
            Text(details, style = MaterialTheme.typography.bodySmall, color = cs.onSurfaceVariant)

            if (host.profiles.isNotEmpty()) {
                Row(
                    Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    host.profiles.forEach { profile ->
                        FilterChip(
                            selected = selectedProfile == profile.name,
                            onClick = { selectedProfile = profile.name },
                            label = { Text(profile.name) },
                            shape = PillShape,
                            colors = screenshareChipColors(),
                            border = screenshareChipBorder(selectedProfile == profile.name),
                        )
                    }
                }
            }

            Row(
                Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                FilterChip(
                    selected = viewOnly,
                    onClick = { viewOnly = !viewOnly },
                    label = { Text("View-only") },
                    shape = PillShape,
                    colors = screenshareChipColors(),
                    border = screenshareChipBorder(viewOnly),
                )
                Spacer(Modifier.weight(1f))
                Button(
                    onClick = { onConnect(selectedProfile, viewOnly) },
                    enabled = !busy && host.profiles.isNotEmpty(),
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.height(44.dp),
                ) {
                    Text("Connect")
                }
            }
        }
    }
}

@Composable
private fun SessionCard(
    session: ScreenshareSessionInfo,
    busy: Boolean,
    onAttach: (ScreenshareAttachMode) -> Unit,
    onStop: () -> Unit,
) {
    val cs = MaterialTheme.colorScheme
    var confirmStop by remember { mutableStateOf(false) }
    val statusLine = buildList {
        add(session.state.ifBlank { "active" })
        if (session.viewOnly) add("view-only")
        if (session.shadowViewers > 0u) add("${session.shadowViewers} shadow")
    }.joinToString("  \u00b7  ")

    Card(
        Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(containerColor = cs.surfaceVariant),
        border = BorderStroke(1.dp, cs.outlineVariant),
    ) {
        Column(Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text(
                "${session.hostName.ifBlank { shortPeerId(session.hostPeerId) }} (${session.profile})",
                style = MaterialTheme.typography.titleMedium,
                color = cs.onSurface,
            )
            Text(
                "${session.sessionId}  \u00b7  $statusLine",
                style = MaterialTheme.typography.bodySmall,
                color = cs.onSurfaceVariant,
            )
            Row(
                Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                if (session.state.equals("detached", ignoreCase = true)) {
                    Button(
                        onClick = { onAttach(ScreenshareAttachMode.Reattach(viewOnly = session.viewOnly)) },
                        enabled = !busy,
                        shape = RoundedCornerShape(16.dp),
                    ) { Text("Reattach") }
                } else {
                    FilledTonalButton(
                        onClick = { onAttach(ScreenshareAttachMode.Takeover(viewOnly = session.viewOnly)) },
                        enabled = !busy,
                        shape = RoundedCornerShape(16.dp),
                    ) { Text("Take over") }
                    OutlinedButton(
                        onClick = { onAttach(ScreenshareAttachMode.Shadow) },
                        enabled = !busy,
                        shape = RoundedCornerShape(16.dp),
                    ) { Text("Shadow") }
                }
                TextButton(onClick = { confirmStop = true }, enabled = !busy) {
                    Text("Stop", color = cs.error)
                }
            }
        }
    }

    if (confirmStop) {
        AlertDialog(
            onDismissRequest = { confirmStop = false },
            title = { Text("Stop session ${session.sessionId}?") },
            text = { Text("This terminates the remote session on ${session.hostName.ifBlank { shortPeerId(session.hostPeerId) }}.") },
            confirmButton = {
                TextButton(onClick = {
                    confirmStop = false
                    onStop()
                }) { Text("Stop", color = cs.error) }
            },
            dismissButton = { TextButton(onClick = { confirmStop = false }) { Text("Cancel") } },
        )
    }
}

@Composable
private fun TofuConfirmationDialog(
    pending: ScreenshareController.PendingTofu,
    onApprove: () -> Unit,
    onDecline: () -> Unit,
) {
    val cs = MaterialTheme.colorScheme
    AlertDialog(
        onDismissRequest = onDecline,
        title = { Text("Trust screenshare host?") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("First connection to `${pending.action.hostName}` (${pending.action.profile}).")
                Text(
                    "Verify the host's ML-DSA peer ID before pinning it. Future connections will fail closed if this identity changes:",
                    style = MaterialTheme.typography.bodySmall,
                    color = cs.onSurfaceVariant,
                )
                Text(
                    pending.action.hostPeerId.chunked(32).joinToString("\n"),
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = FontFamily.Monospace,
                    color = cs.onSurface,
                )
            }
        },
        confirmButton = {
            TextButton(onClick = onApprove) { Text("Trust and pin") }
        },
        dismissButton = {
            TextButton(onClick = onDecline) { Text("Cancel") }
        },
    )
}

/** Host identity trust management screen (trust mode, shared `kuipa` fleet seals, TOFU pins). */
@Composable
internal fun ScreenshareTrustScreen(
    connectionName: String,
    config: ScreenshareTrustConfig,
    onSelectMode: (ScreenshareTrustModePref) -> Unit,
    onAddSeal: (ScreenshareFleetSeal) -> Unit,
    onRemoveSeal: (String) -> Unit,
    onRemovePin: (String) -> Unit,
    onBack: () -> Unit,
) {
    val cs = MaterialTheme.colorScheme
    var addingSeal by remember { mutableStateOf(false) }

    Column(Modifier.fillMaxSize().padding(horizontal = 20.dp, vertical = 16.dp)) {
        Text("Host identity trust", style = MaterialTheme.typography.headlineSmall, color = cs.onBackground)
        Text(connectionName, style = MaterialTheme.typography.bodySmall, color = cs.onSurfaceVariant)

        LazyColumn(
            Modifier.weight(1f).padding(top = 12.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            item { SectionHeading("VERIFICATION MODE") }
            item {
                Card(
                    Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(20.dp),
                    colors = CardDefaults.cardColors(containerColor = cs.surfaceVariant),
                    border = BorderStroke(1.dp, cs.outlineVariant),
                ) {
                    Column {
                        ScreenshareTrustModePref.entries.forEach { mode ->
                            Row(
                                Modifier.fillMaxWidth()
                                    .selectable(selected = config.mode == mode, onClick = { onSelectMode(mode) })
                                    .padding(horizontal = 16.dp, vertical = 12.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                RadioButton(selected = config.mode == mode, onClick = null)
                                Column(Modifier.padding(start = 12.dp)) {
                                    Text(mode.label, style = MaterialTheme.typography.titleMedium, color = cs.onSurface)
                                    Text(mode.description, style = MaterialTheme.typography.bodySmall, color = cs.onSurfaceVariant)
                                }
                            }
                        }
                    }
                }
            }

            item {
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    SectionHeading("TRUSTED KUIPA FLEET SEALS")
                    Spacer(Modifier.weight(1f))
                    TextButton(onClick = { addingSeal = true }) { Text("Add seal") }
                }
            }
            if (config.fleetSeals.isEmpty()) {
                item {
                    Text(
                        "No fleet seals configured.",
                        style = MaterialTheme.typography.bodySmall,
                        color = cs.onSurfaceVariant,
                        modifier = Modifier.padding(horizontal = 4.dp),
                    )
                }
            } else {
                items(config.fleetSeals, key = { it.name.lowercase() }) { seal ->
                    Card(
                        Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(20.dp),
                        colors = CardDefaults.cardColors(containerColor = cs.surfaceVariant),
                        border = BorderStroke(1.dp, cs.outlineVariant),
                    ) {
                        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                                Text(seal.name, Modifier.weight(1f), style = MaterialTheme.typography.titleMedium, color = cs.onSurface)
                                TextButton(onClick = { onRemoveSeal(seal.name) }) {
                                    Text("Remove", color = cs.error)
                                }
                            }
                            Text(
                                "Seal ID: ${seal.sealId}",
                                style = MaterialTheme.typography.bodySmall,
                                fontFamily = FontFamily.Monospace,
                                color = cs.onSurfaceVariant,
                            )
                            Text(
                                "Key: ${shortPeerId(seal.pubkeyOrPeerId)}",
                                style = MaterialTheme.typography.bodySmall,
                                fontFamily = FontFamily.Monospace,
                                color = cs.onSurfaceVariant,
                            )
                        }
                    }
                }
            }

            item { SectionHeading("PINNED TOFU HOSTS") }
            if (config.pinnedHosts.isEmpty()) {
                item {
                    Text(
                        "No hosts pinned yet.",
                        style = MaterialTheme.typography.bodySmall,
                        color = cs.onSurfaceVariant,
                        modifier = Modifier.padding(horizontal = 4.dp),
                    )
                }
            } else {
                items(config.pinnedHosts, key = { it.hostName.lowercase() }) { pin ->
                    Card(
                        Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(20.dp),
                        colors = CardDefaults.cardColors(containerColor = cs.surfaceVariant),
                        border = BorderStroke(1.dp, cs.outlineVariant),
                    ) {
                        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                                Text(pin.hostName, Modifier.weight(1f), style = MaterialTheme.typography.titleMedium, color = cs.onSurface)
                                TextButton(onClick = { onRemovePin(pin.hostName) }) {
                                    Text("Forget", color = cs.error)
                                }
                            }
                            Text(
                                pin.hostPeerId.chunked(32).joinToString("\n"),
                                style = MaterialTheme.typography.bodySmall,
                                fontFamily = FontFamily.Monospace,
                                color = cs.onSurfaceVariant,
                            )
                        }
                    }
                }
            }
        }

        Button(
            onClick = onBack,
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier.fillMaxWidth().padding(top = 12.dp).height(52.dp),
        ) {
            Text("Done")
        }
    }

    if (addingSeal) {
        AddFleetSealDialog(
            onDismiss = { addingSeal = false },
            onSave = { seal ->
                addingSeal = false
                onAddSeal(seal)
            },
        )
    }
}

@Composable
private fun AddFleetSealDialog(
    onDismiss: () -> Unit,
    onSave: (ScreenshareFleetSeal) -> Unit,
) {
    val cs = MaterialTheme.colorScheme
    var name by remember { mutableStateOf("") }
    var sealId by remember { mutableStateOf("") }
    var key by remember { mutableStateOf("") }
    var validationError by remember { mutableStateOf<String?>(null) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Add trusted kuipa fleet seal") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it; validationError = null },
                    label = { Text("Name (e.g. corp-hosts)") },
                    singleLine = true,
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = sealId,
                    onValueChange = { sealId = it; validationError = null },
                    label = { Text("32-hex kuipa Seal ID") },
                    singleLine = true,
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = key,
                    onValueChange = { key = it; validationError = null },
                    label = { Text("64-hex Peer ID or base64 public key") },
                    maxLines = 3,
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.fillMaxWidth(),
                )
                validationError?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = cs.error) }
            }
        },
        confirmButton = {
            TextButton(onClick = {
                val (seal, err) = validateFleetSeal(name, sealId, key)
                if (seal != null) onSave(seal) else validationError = err
            }) { Text("Save") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}
