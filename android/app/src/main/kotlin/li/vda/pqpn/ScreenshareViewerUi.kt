package li.vda.pqpn

import android.content.res.Configuration
import android.graphics.SurfaceTexture
import android.view.Surface
import android.view.TextureView
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.focusable
import androidx.compose.foundation.gestures.detectDragGestures
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.FilterQuality
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.input.key.KeyEventType
import androidx.compose.ui.input.key.onPreviewKeyEvent
import androidx.compose.ui.input.key.type
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import uniffi.pqpn_android.ScreenshareClipboardPolicy
import uniffi.pqpn_android.ScreenshareFileTransferPolicy
import uniffi.pqpn_android.ScreenshareMouseButton
import kotlin.math.roundToInt

private val ViewerBg = Color(0xFF0A1014)
private val ViewerChromeBg = Color(0xFF10181E)
private val ViewerDockBg = Color(0xFF141E25)
private val ViewerTextPrimary = Color(0xFFE6EEF2)
private val ViewerTextMuted = Color(0xFF9DB0BA)
private val ViewerAccent = Color(0xFF5EEAD4)
private val ViewerAccentBg = Color(0xFF0F3D38)
private val ViewerBtnBg = Color(0xFF1A262E)
private val ViewerBtnBorder = Color(0xFF2B3C47)
private val ViewerDanger = Color(0xFFFF8A80)
private val ViewerDangerBg = Color(0xFF3A1B1E)

/**
 * Fullscreen built-in native `IronRDP` remote desktop viewer inside PQPN Android.
 *
 * Adapts automatically between:
 * - **Portrait:** top session bar + centered desktop + thumb-reachable bottom icon dock.
 * - **Landscape:** full-height edge-to-edge desktop canvas + compact right vertical icon rail.
 */
@Composable
internal fun ScreenshareViewerScreen(
    session: ActiveViewerSession,
    onPasteClipboard: () -> Unit,
    onRemoteClipboard: (String) -> Unit,
    onSendFile: () -> Unit,
    onAcceptIncomingFile: (transferId: UInt) -> Unit,
    onFileNotice: (String) -> Unit,
    onToggleOrientation: (isCurrentlyLandscape: Boolean) -> Unit,
    onDetach: () -> Unit,
    onStopRemote: (String) -> Unit,
) {
    val info = session.info
    val dims by session.frames.dimensions.collectAsState()
    val renderMode by session.frames.renderMode.collectAsState()
    val frameVersion by session.frames.frameVersion.collectAsState()
    val pendingOffers by session.pendingOffers.collectAsState()
    val fileProgressLabel by session.transferProgress.collectAsState()
    val config = LocalConfiguration.current
    val isLandscape = config.orientation == Configuration.ORIENTATION_LANDSCAPE

    var showKeyboard by remember(info.sessionId) { mutableStateOf(false) }
    var rightClickNext by remember(info.sessionId) { mutableStateOf(false) }
    var muted by remember(info.sessionId) { mutableStateOf(session.audio.muted) }
    var showBadge by remember(info.sessionId) { mutableStateOf(true) }
    var confirmStop by remember(info.sessionId) { mutableStateOf(false) }
    var typedText by remember(info.sessionId) { mutableStateOf("") }
    val sentTextRef = remember(info.sessionId) { arrayOf("") }
    val keyboardFocus = remember { FocusRequester() }

    LaunchedEffect(session) {
        session.remoteClipboard.collect { text -> onRemoteClipboard(text) }
    }
    LaunchedEffect(session) {
        session.fileNotices.collect { msg -> onFileNotice(msg) }
    }
    LaunchedEffect(showKeyboard, info.sessionId, info.viewOnly) {
        if (!showKeyboard) {
            sentTextRef[0] = ""
            typedText = ""
            if (!info.viewOnly) {
                runCatching { keyboardFocus.requestFocus() }
            }
        }
    }

    val canSendClipboard = info.clipboard == ScreenshareClipboardPolicy.TO_HOST ||
        info.clipboard == ScreenshareClipboardPolicy.BIDIRECTIONAL
    val canSendFile = info.fileTransfer == ScreenshareFileTransferPolicy.TO_HOST ||
        info.fileTransfer == ScreenshareFileTransferPolicy.BIDIRECTIONAL
    val codecBadge = when (renderMode) {
        VideoRenderMode.RGBA -> "RGBA"
        VideoRenderMode.H264 -> "H.264"
    }
    val statusLine = "${dims.first}\u00d7${dims.second}  \u00b7  $codecBadge  \u00b7  ${if (info.viewOnly) "View-only" else "Interactive"}"

    fun sendKeyTap(scancode: UByte, extended: Boolean = false, shift: Boolean = false) {
        if (info.viewOnly) return
        if (shift) session.sendKey(SCANCODE_LSHIFT, false, true)
        session.sendKey(scancode, extended, true)
        session.sendKey(scancode, extended, false)
        if (shift) session.sendKey(SCANCODE_LSHIFT, false, false)
    }

    fun resetSoftInputBuffer() {
        sentTextRef[0] = ""
        typedText = ""
    }

    val rootMod = Modifier
        .fillMaxSize()
        .background(ViewerBg)
        .focusRequester(keyboardFocus)
        .focusable()
        .onPreviewKeyEvent { keyEvent ->
            if (info.viewOnly || showKeyboard) return@onPreviewKeyEvent false
            val mapped = androidKeyCodeToRdpScancode(keyEvent.nativeKeyEvent.keyCode) ?: return@onPreviewKeyEvent false
            when (keyEvent.type) {
                KeyEventType.KeyDown -> {
                    session.sendKey(mapped.first, mapped.second, true)
                    true
                }
                KeyEventType.KeyUp -> {
                    session.sendKey(mapped.first, mapped.second, false)
                    true
                }
                else -> false
            }
        }

    if (isLandscape) {
        Row(rootMod) {
            Column(Modifier.weight(1f).fillMaxHeight()) {
                Box(Modifier.weight(1f).fillMaxWidth()) {
                    ViewerDesktopCanvas(
                        session = session,
                        dims = dims,
                        renderMode = renderMode,
                        frameVersion = frameVersion,
                        viewOnly = info.viewOnly,
                        rightClickNext = rightClickNext,
                        onClearRightClick = { rightClickNext = false },
                        onPointerInteract = ::resetSoftInputBuffer,
                        modifier = Modifier.fillMaxSize(),
                    )
                    // Subtle tappable status pill in bottom-start so GNOME's top bar is never covered.
                    if (showBadge && !showKeyboard) {
                        Surface(
                            onClick = { showBadge = false },
                            color = Color(0x9910181E),
                            shape = RoundedCornerShape(10.dp),
                            border = BorderStroke(1.dp, Color(0x33FFFFFF)),
                            modifier = Modifier
                                .align(Alignment.BottomStart)
                                .padding(8.dp),
                        ) {
                            Text(
                                "${info.profile}  \u00b7  ${dims.first}\u00d7${dims.second}  \u00b7  $codecBadge",
                                style = MaterialTheme.typography.labelSmall,
                                color = ViewerTextPrimary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                            )
                        }
                    }
                }
                if (showKeyboard && !info.viewOnly) {
                    SoftKeyboardBar(
                        typedText = typedText,
                        sentTextRef = sentTextRef,
                        onTypedTextChange = { typedText = it },
                        onSendChar = { ch ->
                            charToRdpKeyStroke(ch)?.let { ks ->
                                sendKeyTap(ks.scancode, ks.extended, ks.shift)
                            }
                        },
                        onBackspace = { sendKeyTap(0x0Eu) },
                        onReturn = {
                            sendKeyTap(0x1Cu)
                            sentTextRef[0] = ""
                            typedText = ""
                        },
                    )
                }
            }

            // Compact right vertical thumb rail so every control fits in landscape without scrolling.
            Column(
                Modifier
                    .width(48.dp)
                    .fillMaxHeight()
                    .background(ViewerChromeBg)
                    .verticalScroll(rememberScrollState())
                    .padding(vertical = 6.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(5.dp),
            ) {
                ViewerIconButton(
                    icon = ScreenshareIcons.RotateScreen,
                    contentDescription = "Rotate screen",
                    compact = true,
                    onClick = { onToggleOrientation(true) },
                )
                ViewerIconButton(
                    icon = ScreenshareIcons.Detach,
                    contentDescription = "Detach",
                    tint = ViewerAccent,
                    compact = true,
                    onClick = onDetach,
                )
                ViewerIconButton(
                    icon = ScreenshareIcons.StopSession,
                    contentDescription = "Stop session",
                    tint = ViewerDanger,
                    containerColor = ViewerDangerBg,
                    compact = true,
                    onClick = { confirmStop = true },
                )
                HorizontalDivider(
                    modifier = Modifier.padding(horizontal = 8.dp, vertical = 1.dp),
                    color = ViewerBtnBorder,
                )
                if (!info.viewOnly) {
                    ViewerIconButton(
                        icon = ScreenshareIcons.Keyboard,
                        contentDescription = "Keyboard",
                        selected = showKeyboard,
                        compact = true,
                        onClick = { showKeyboard = !showKeyboard },
                    )
                    ViewerIconButton(
                        icon = ScreenshareIcons.RightClick,
                        contentDescription = "Right-click",
                        selected = rightClickNext,
                        compact = true,
                        onClick = { rightClickNext = !rightClickNext },
                    )
                    ViewerIconButton(
                        icon = ScreenshareIcons.SuperKey,
                        contentDescription = "Super",
                        compact = true,
                        onClick = { sendKeyTap(0x5Bu, extended = true) },
                    )
                    ViewerIconButton(
                        icon = ScreenshareIcons.Escape,
                        contentDescription = "Escape",
                        compact = true,
                        onClick = { sendKeyTap(0x01u) },
                    )
                    ViewerIconButton(
                        icon = ScreenshareIcons.Return,
                        contentDescription = "Return",
                        compact = true,
                        onClick = {
                            sendKeyTap(0x1Cu)
                            sentTextRef[0] = ""
                            typedText = ""
                        },
                    )
                }
                if (info.audio) {
                    ViewerIconButton(
                        icon = if (muted) ScreenshareIcons.VolumeOff else ScreenshareIcons.VolumeOn,
                        contentDescription = if (muted) "Muted" else "Sound",
                        selected = !muted,
                        compact = true,
                        onClick = {
                            muted = !muted
                            session.audio.muted = muted
                        },
                    )
                }
                if (canSendClipboard) {
                    ViewerIconButton(
                        icon = ScreenshareIcons.ClipboardSend,
                        contentDescription = "Send clipboard",
                        compact = true,
                        onClick = onPasteClipboard,
                    )
                }
                if (canSendFile) {
                    ViewerIconButton(
                        icon = ScreenshareIcons.FileUpload,
                        contentDescription = "Send file",
                        compact = true,
                        onClick = onSendFile,
                    )
                }
            }
        }
    } else {
        Column(rootMod) {
            // Compact portrait header bar with session info and Rotate / Detach / Stop icons.
            Row(
                Modifier
                    .fillMaxWidth()
                    .background(ViewerChromeBg)
                    .padding(horizontal = 12.dp, vertical = 8.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Column(Modifier.weight(1f)) {
                    Text(
                        "${info.hostName} (${info.profile})",
                        style = MaterialTheme.typography.titleSmall,
                        color = ViewerTextPrimary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Text(
                        statusLine,
                        style = MaterialTheme.typography.bodySmall,
                        color = ViewerTextMuted,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                ViewerIconButton(
                    icon = ScreenshareIcons.RotateScreen,
                    contentDescription = "Rotate screen",
                    onClick = { onToggleOrientation(false) },
                )
                ViewerIconButton(
                    icon = ScreenshareIcons.Detach,
                    contentDescription = "Detach",
                    tint = ViewerAccent,
                    onClick = onDetach,
                )
                ViewerIconButton(
                    icon = ScreenshareIcons.StopSession,
                    contentDescription = "Stop session",
                    tint = ViewerDanger,
                    containerColor = ViewerDangerBg,
                    onClick = { confirmStop = true },
                )
            }

            // Centered remote desktop viewport.
            ViewerDesktopCanvas(
                session = session,
                dims = dims,
                renderMode = renderMode,
                frameVersion = frameVersion,
                viewOnly = info.viewOnly,
                rightClickNext = rightClickNext,
                onClearRightClick = { rightClickNext = false },
                onPointerInteract = ::resetSoftInputBuffer,
                modifier = Modifier.weight(1f).fillMaxWidth(),
            )

            // Thumb-reachable bottom icon dock in portrait.
            Row(
                Modifier
                    .fillMaxWidth()
                    .background(ViewerDockBg)
                    .horizontalScroll(rememberScrollState())
                    .padding(horizontal = 12.dp, vertical = 8.dp),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                if (!info.viewOnly) {
                    ViewerIconButton(
                        icon = ScreenshareIcons.Keyboard,
                        contentDescription = "Keyboard",
                        selected = showKeyboard,
                        onClick = { showKeyboard = !showKeyboard },
                    )
                    ViewerIconButton(
                        icon = ScreenshareIcons.RightClick,
                        contentDescription = "Right-click",
                        selected = rightClickNext,
                        onClick = { rightClickNext = !rightClickNext },
                    )
                    ViewerIconButton(
                        icon = ScreenshareIcons.SuperKey,
                        contentDescription = "Super",
                        onClick = { sendKeyTap(0x5Bu, extended = true) },
                    )
                    ViewerIconButton(
                        icon = ScreenshareIcons.Escape,
                        contentDescription = "Escape",
                        onClick = { sendKeyTap(0x01u) },
                    )
                    ViewerIconButton(
                        icon = ScreenshareIcons.Return,
                        contentDescription = "Return",
                        onClick = {
                            sendKeyTap(0x1Cu)
                            sentTextRef[0] = ""
                            typedText = ""
                        },
                    )
                }
                if (info.audio) {
                    ViewerIconButton(
                        icon = if (muted) ScreenshareIcons.VolumeOff else ScreenshareIcons.VolumeOn,
                        contentDescription = if (muted) "Muted" else "Sound",
                        selected = !muted,
                        onClick = {
                            muted = !muted
                            session.audio.muted = muted
                        },
                    )
                }
                if (canSendClipboard) {
                    ViewerIconButton(
                        icon = ScreenshareIcons.ClipboardSend,
                        contentDescription = "Send clipboard",
                        onClick = onPasteClipboard,
                    )
                }
                if (canSendFile) {
                    ViewerIconButton(
                        icon = ScreenshareIcons.FileUpload,
                        contentDescription = "Send file",
                        onClick = onSendFile,
                    )
                }
                fileProgressLabel?.let { label ->
                    Text(
                        label,
                        style = MaterialTheme.typography.labelSmall,
                        color = ViewerAccent,
                        maxLines = 1,
                    )
                }
            }

            if (showKeyboard && !info.viewOnly) {
                SoftKeyboardBar(
                    typedText = typedText,
                    sentTextRef = sentTextRef,
                    onTypedTextChange = { typedText = it },
                    onSendChar = { ch ->
                        charToRdpKeyStroke(ch)?.let { ks ->
                            sendKeyTap(ks.scancode, ks.extended, ks.shift)
                        }
                    },
                    onBackspace = { sendKeyTap(0x0Eu) },
                    onReturn = {
                        sendKeyTap(0x1Cu)
                        sentTextRef[0] = ""
                        typedText = ""
                    },
                )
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
                }) { Text("Stop session", color = MaterialTheme.colorScheme.error) }
            },
            dismissButton = { TextButton(onClick = { confirmStop = false }) { Text("Cancel") } },
        )
    }

    pendingOffers.firstOrNull()?.let { offer ->
        val extra = if (pendingOffers.size > 1) " (+${pendingOffers.size - 1} more queued)" else ""
        AlertDialog(
            onDismissRequest = {
                session.rejectPendingOffer(offer.transferId, "declined by user")
            },
            title = { Text("Incoming file from ${info.hostName}$extra") },
            text = { Text("Save \"${offer.name}\" (${offer.sizeBytes} bytes) to Downloads?") },
            confirmButton = {
                TextButton(onClick = {
                    onAcceptIncomingFile(offer.transferId)
                }) { Text("Save") }
            },
            dismissButton = {
                TextButton(onClick = {
                    session.rejectPendingOffer(offer.transferId, "declined by user")
                }) { Text("Decline") }
            },
        )
    }
}

@Composable
private fun ViewerIconButton(
    icon: ImageVector,
    contentDescription: String,
    selected: Boolean = false,
    tint: Color = ViewerTextPrimary,
    containerColor: Color = ViewerBtnBg,
    compact: Boolean = false,
    onClick: () -> Unit,
) {
    val bg = if (selected) ViewerAccentBg else containerColor
    val fg = if (selected) ViewerAccent else tint
    val border = if (selected) ViewerAccent else ViewerBtnBorder
    Surface(
        onClick = onClick,
        shape = RoundedCornerShape(if (compact) 10.dp else 12.dp),
        color = bg,
        border = BorderStroke(1.dp, border),
        modifier = Modifier.size(if (compact) 34.dp else 42.dp),
    ) {
        Box(contentAlignment = Alignment.Center) {
            Icon(
                imageVector = icon,
                contentDescription = contentDescription,
                tint = fg,
                modifier = Modifier.size(if (compact) 18.dp else 22.dp),
            )
        }
    }
}

@Composable
private fun SoftKeyboardBar(
    typedText: String,
    sentTextRef: Array<String>,
    onTypedTextChange: (String) -> Unit,
    onSendChar: (Char) -> Unit,
    onBackspace: () -> Unit,
    onReturn: () -> Unit,
) {
    Row(
        Modifier
            .fillMaxWidth()
            .background(ViewerChromeBg)
            .padding(horizontal = 10.dp, vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        OutlinedTextField(
            value = typedText,
            onValueChange = { next ->
                // Filter to mappable characters before diffing so unmappable Unicode
                // characters never desync sentTextRef and cause Backspace to erase
                // unrelated remote characters.
                val mappable = buildString(next.length) {
                    for (ch in next) {
                        if (charToRdpKeyStroke(ch) != null) append(ch)
                    }
                }
                val (deletes, inserts) = diffTypedText(sentTextRef[0], mappable)
                repeat(deletes) { onBackspace() }
                for (ch in inserts) onSendChar(ch)
                val updated = if (mappable.length > 64 && mappable.endsWith(' ')) "" else mappable
                sentTextRef[0] = updated
                onTypedTextChange(updated)
            },
            placeholder = { Text("Type text to send...", color = ViewerTextMuted) },
            singleLine = true,
            shape = RoundedCornerShape(14.dp),
            colors = OutlinedTextFieldDefaults.colors(
                focusedTextColor = ViewerTextPrimary,
                unfocusedTextColor = ViewerTextPrimary,
                cursorColor = ViewerAccent,
                focusedBorderColor = ViewerAccent,
                unfocusedBorderColor = ViewerBtnBorder,
            ),
            keyboardOptions = KeyboardOptions(
                keyboardType = KeyboardType.Ascii,
                autoCorrectEnabled = false,
                imeAction = ImeAction.Send,
            ),
            keyboardActions = KeyboardActions(onSend = { onReturn() }),
            modifier = Modifier.weight(1f),
        )
        ViewerIconButton(
            icon = ScreenshareIcons.Backspace,
            contentDescription = "Backspace",
            onClick = {
                onBackspace()
                if (sentTextRef[0].isNotEmpty()) {
                    val trimmed = sentTextRef[0].dropLast(1)
                    sentTextRef[0] = trimmed
                    onTypedTextChange(trimmed)
                }
            },
        )
        ViewerIconButton(
            icon = ScreenshareIcons.Return,
            contentDescription = "Send return",
            tint = ViewerAccent,
            containerColor = ViewerAccentBg,
            onClick = onReturn,
        )
    }
}

@Composable
private fun ViewerDesktopCanvas(
    session: ActiveViewerSession,
    dims: Pair<Int, Int>,
    renderMode: VideoRenderMode,
    frameVersion: Long,
    viewOnly: Boolean,
    rightClickNext: Boolean,
    onClearRightClick: () -> Unit,
    onPointerInteract: () -> Unit,
    modifier: Modifier = Modifier,
) {
    BoxWithConstraints(
        modifier.background(Color.Black),
        contentAlignment = Alignment.Center,
    ) {
        val density = LocalDensity.current
        val viewW = with(density) { maxWidth.toPx() }
        val viewH = with(density) { maxHeight.toPx() }
        val fit = computeAspectFit(viewW, viewH, dims.first, dims.second)

        val inputMod = if (viewOnly) {
            Modifier.fillMaxSize()
        } else {
            Modifier
                .fillMaxSize()
                .pointerInput(dims, viewW, viewH, rightClickNext) {
                    detectTapGestures { offset ->
                        val pt = mapViewToRemote(offset.x, offset.y, viewW, viewH, dims.first, dims.second)
                            ?: return@detectTapGestures
                        onPointerInteract()
                        val btn = if (rightClickNext) ScreenshareMouseButton.RIGHT else ScreenshareMouseButton.LEFT
                        session.sendMouseMove(pt.first.toUShort(), pt.second.toUShort())
                        session.sendMouseButton(btn, true)
                        session.sendMouseButton(btn, false)
                        if (rightClickNext) onClearRightClick()
                    }
                }
                .pointerInput(dims, viewW, viewH) {
                    detectDragGestures(
                        onDragStart = { offset ->
                            val pt = mapViewToRemote(offset.x, offset.y, viewW, viewH, dims.first, dims.second)
                                ?: return@detectDragGestures
                            onPointerInteract()
                            session.sendMouseMove(pt.first.toUShort(), pt.second.toUShort())
                            session.sendMouseButton(ScreenshareMouseButton.LEFT, true)
                        },
                        onDragEnd = {
                            session.sendMouseButton(ScreenshareMouseButton.LEFT, false)
                        },
                        onDragCancel = {
                            session.sendMouseButton(ScreenshareMouseButton.LEFT, false)
                        },
                        onDrag = { change, _ ->
                            val pt = mapViewToRemote(
                                change.position.x,
                                change.position.y,
                                viewW,
                                viewH,
                                dims.first,
                                dims.second,
                            ) ?: return@detectDragGestures
                            session.sendMouseMove(pt.first.toUShort(), pt.second.toUShort())
                        },
                    )
                }
        }

        Box(inputMod) {
            when (renderMode) {
                VideoRenderMode.RGBA -> {
                    Canvas(Modifier.fillMaxSize()) {
                        @Suppress("UNUSED_VARIABLE")
                        val rev = frameVersion
                        val dst = computeAspectFit(size.width, size.height, dims.first, dims.second)
                        if (dst.width > 0f && dst.height > 0f) {
                            session.frames.withBitmap { bmp ->
                                drawImage(
                                    image = bmp.asImageBitmap(),
                                    dstOffset = IntOffset(dst.left.roundToInt(), dst.top.roundToInt()),
                                    dstSize = IntSize(dst.width.roundToInt(), dst.height.roundToInt()),
                                    filterQuality = FilterQuality.Medium,
                                )
                            }
                        }
                    }
                }

                VideoRenderMode.H264 -> {
                    val widthDp = with(density) { fit.width.toDp() }
                    val heightDp = with(density) { fit.height.toDp() }
                    val leftPx = fit.left.roundToInt()
                    val topPx = fit.top.roundToInt()
                    key(session) {
                        val surfaceRef = remember { arrayOf<Surface?>(null) }
                        DisposableEffect(session) {
                            onDispose {
                                surfaceRef[0]?.let { s ->
                                    session.frames.detachSurface(s)
                                    s.release()
                                    surfaceRef[0] = null
                                }
                            }
                        }
                        AndroidView(
                            modifier = Modifier
                                .offset { IntOffset(leftPx, topPx) }
                                .size(widthDp, heightDp),
                            factory = { ctx ->
                                TextureView(ctx).apply {
                                    isOpaque = true
                                    surfaceTextureListener = object : TextureView.SurfaceTextureListener {
                                        override fun onSurfaceTextureAvailable(st: SurfaceTexture, w: Int, h: Int) {
                                            surfaceRef[0]?.let { old ->
                                                session.frames.detachSurface(old)
                                                old.release()
                                            }
                                            val s = Surface(st)
                                            surfaceRef[0] = s
                                            session.frames.attachSurface(s)
                                        }
                                        override fun onSurfaceTextureSizeChanged(st: SurfaceTexture, w: Int, h: Int) {}
                                        override fun onSurfaceTextureDestroyed(st: SurfaceTexture): Boolean {
                                            surfaceRef[0]?.let { old ->
                                                session.frames.detachSurface(old)
                                                old.release()
                                                surfaceRef[0] = null
                                            }
                                            return true
                                        }
                                        override fun onSurfaceTextureUpdated(st: SurfaceTexture) {}
                                    }
                                }
                            },
                        )
                    }
                }
            }

            if (frameVersion == 0L) {
                Text(
                    "Waiting for remote display...",
                    style = MaterialTheme.typography.bodyMedium,
                    color = ViewerTextMuted,
                    modifier = Modifier.align(Alignment.Center),
                )
            }
        }
    }
}
