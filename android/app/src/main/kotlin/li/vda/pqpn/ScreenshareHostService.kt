package li.vda.pqpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.graphics.drawable.Icon
import android.hardware.display.DisplayManager
import android.media.projection.MediaProjection
import android.media.projection.MediaProjectionManager
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.util.DisplayMetrics
import android.util.Log
import android.view.Display
import android.view.WindowManager
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import uniffi.pqpn_android.ScreenshareAudioCodec
import uniffi.pqpn_android.ScreenshareClipboardPolicy
import uniffi.pqpn_android.ScreenshareHost
import uniffi.pqpn_android.ScreenshareHostAccess
import uniffi.pqpn_android.ScreenshareHostConfig
import uniffi.pqpn_android.ScreenshareHostInputEvent
import uniffi.pqpn_android.ScreenshareHostListener
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

internal sealed interface HostShareState {
    data object Stopped : HostShareState
    data object Starting : HostShareState
    data class Hosting(
        val hostPeerId: String,
        val shortId: String,
        val profileName: String,
        val width: Int,
        val height: Int,
        val viewOnly: Boolean,
        val audio: Boolean,
        val activeViewerLabel: String? = null,
        val activeViewerPeerId: String? = null,
    ) : HostShareState

    data class Failed(val message: String) : HostShareState
}

internal data class PendingViewerApproval(
    val sessionId: String,
    val viewerLabel: String,
    val viewerPeerId: String,
)

/**
 * Dedicated `mediaProjection` foreground service that captures the Android
 * display with `MediaProjection` + `MediaCodec` H.264 (and optional API 29+
 * app audio), registers this device as a `pqpn screenshare host`, prompts the
 * user for incoming viewers, and routes optional remote input to
 * [PqpnInputAccessibilityService].
 */
class ScreenshareHostService : Service() {
    private val mainHandler = Handler(Looper.getMainLooper())
    private val stateLock = Any()

    private var projection: MediaProjection? = null
    private var projectionCallback: MediaProjection.Callback? = null
    private var screenCapturer: AndroidScreenCapturer? = null
    private var audioCapturer: AndroidAudioCapturer? = null
    private var rustHost: ScreenshareHost? = null
    private var interpreter: HostInputInterpreter? = null
    private var startWorker: Thread? = null
    private var activeViewer: Pair<String, String>? = null
    private var displayListener: DisplayManager.DisplayListener? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        self = this
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                teardownAndStop(HostShareState.Stopped)
                return START_NOT_STICKY
            }

            ACTION_APPROVE_VIEWER, ACTION_DENY_VIEWER -> {
                val sid = intent.getStringExtra(EXTRA_SESSION_ID)
                if (!sid.isNullOrEmpty()) {
                    resolvePendingApproval(sid, intent.action == ACTION_APPROVE_VIEWER)
                }
                return START_NOT_STICKY
            }
        }

        val resultCode = intent?.getIntExtra(EXTRA_RESULT_CODE, 0) ?: 0
        val resultData: Intent? = if (Build.VERSION.SDK_INT >= 33) {
            intent?.getParcelableExtra(EXTRA_RESULT_DATA, Intent::class.java)
        } else {
            @Suppress("DEPRECATION")
            intent?.getParcelableExtra(EXTRA_RESULT_DATA)
        }
        val allowRemoteControl = intent?.getBooleanExtra(EXTRA_ALLOW_CONTROL, false) ?: false
        val shareAudio = intent?.getBooleanExtra(EXTRA_SHARE_AUDIO, false) ?: false
        val requireApproval = intent?.getBooleanExtra(EXTRA_REQUIRE_APPROVAL, true) ?: true

        // Android 14+ requires entering foreground with FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION
        // before calling MediaProjectionManager.getMediaProjection().
        try {
            startForegroundMediaProjection("Starting screen share...")
        } catch (e: Exception) {
            Log.e("pqpn-ss-host", "startForeground failed", e)
            teardownAndStop(HostShareState.Failed(e.message ?: "Could not start screen sharing foreground service."))
            return START_NOT_STICKY
        }

        if (resultData == null) {
            teardownAndStop(HostShareState.Failed("Screen capture permission was not granted."))
            return START_NOT_STICKY
        }

        val effectiveViewOnly = !allowRemoteControl || !PqpnInputAccessibilityService.isEnabled.value
        // Fail closed: while AllowAnyGatewayViewer is active with no local peer
        // allowlist UI, remote control always requires explicit per-viewer approval.
        val effectiveRequireApproval = requireApproval || !effectiveViewOnly
        val canRecordAudio = shareAudio && Build.VERSION.SDK_INT >= 29 &&
            checkSelfPermission(android.Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED

        stateFlow.value = HostShareState.Starting

        val (displayW, displayH, densityDpi) = readDisplayMetrics()
        val (captureW, captureH) = computeHostCaptureSize(displayW, displayH, maxEdge = 1024)

        val mpMgr = getSystemService(MediaProjectionManager::class.java)
        val mp = try {
            mpMgr.getMediaProjection(resultCode, resultData)
        } catch (e: Exception) {
            Log.e("pqpn-ss-host", "getMediaProjection failed", e)
            teardownAndStop(HostShareState.Failed(e.message ?: "Could not start screen capture."))
            return START_NOT_STICKY
        }
        if (mp == null) {
            teardownAndStop(HostShareState.Failed("Screen capture permission was cancelled."))
            return START_NOT_STICKY
        }

        val mpCb = object : MediaProjection.Callback() {
            override fun onStop() {
                val isCurrent = synchronized(stateLock) { projection === mp }
                if (isCurrent) teardownAndStop(HostShareState.Stopped)
            }

            override fun onCapturedContentResize(width: Int, height: Int) {
                synchronized(stateLock) {
                    if (projection === mp) {
                        interpreter?.updateDisplaySize(width, height)
                    }
                }
            }
        }
        mp.registerCallback(mpCb, mainHandler)

        val dm = getSystemService(DisplayManager::class.java)
        val dispListener = object : DisplayManager.DisplayListener {
            override fun onDisplayAdded(displayId: Int) {}
            override fun onDisplayRemoved(displayId: Int) {}
            override fun onDisplayChanged(displayId: Int) {
                if (displayId != Display.DEFAULT_DISPLAY) return
                val (newW, newH, _) = readDisplayMetrics()
                synchronized(stateLock) {
                    if (projection === mp) {
                        interpreter?.updateDisplaySize(newW, newH)
                    }
                }
            }
        }
        dm.registerDisplayListener(dispListener, mainHandler)

        synchronized(stateLock) {
            cleanupLocked()
            projection = mp
            projectionCallback = mpCb
            displayListener = dispListener
            interpreter = HostInputInterpreter(captureW, captureH, displayW, displayH)
        }

        val t = Thread(
            {
                startHostPipeline(
                    mp = mp,
                    captureW = captureW,
                    captureH = captureH,
                    densityDpi = densityDpi,
                    viewOnly = effectiveViewOnly,
                    audio = canRecordAudio,
                    requireApproval = effectiveRequireApproval,
                )
            },
            "pqpn-ss-host-start",
        ).apply {
            isDaemon = true
            start()
        }
        synchronized(stateLock) { startWorker = t }
        return START_NOT_STICKY
    }

    private fun startHostPipeline(
        mp: MediaProjection,
        captureW: Int,
        captureH: Int,
        densityDpi: Int,
        viewOnly: Boolean,
        audio: Boolean,
        requireApproval: Boolean,
    ) {
        val cfg = ScreenshareHostConfig(
            profileName = "android",
            width = captureW.toUShort(),
            height = captureH.toUShort(),
            viewOnly = viewOnly,
            audio = audio,
            clipboard = ScreenshareClipboardPolicy.DISABLED,
            access = ScreenshareHostAccess.AllowAnyGatewayViewer,
            requireApproval = requireApproval,
        )

        val listener = object : ScreenshareHostListener {
            override fun onApproveViewer(
                sessionId: String,
                viewerLabel: String,
                viewerPeerId: String,
            ): Boolean {
                val isCurrent = synchronized(stateLock) { projection === mp }
                if (!isCurrent) return false
                return awaitUserApproval(sessionId, viewerLabel, viewerPeerId)
            }

            override fun onSessionStarted(
                sessionId: String,
                viewerLabel: String,
                viewerPeerId: String,
                viewOnly: Boolean,
                width: UShort,
                height: UShort,
            ) {
                val capturer = synchronized(stateLock) {
                    if (projection !== mp) return
                    activeViewer = viewerLabel to viewerPeerId
                    screenCapturer
                }
                capturer?.requestSyncFrame()
                val cur = stateFlow.value
                if (cur is HostShareState.Hosting) {
                    stateFlow.value = cur.copy(
                        activeViewerLabel = viewerLabel,
                        activeViewerPeerId = viewerPeerId,
                    )
                    updateNotification("Sharing screen with $viewerLabel")
                }
            }

            override fun onSessionEnded(sessionId: String) {
                synchronized(stateLock) {
                    if (projection !== mp) return
                    activeViewer = null
                }
                val cur = stateFlow.value
                if (cur is HostShareState.Hosting) {
                    stateFlow.value = cur.copy(
                        activeViewerLabel = null,
                        activeViewerPeerId = null,
                    )
                    updateNotification("Ready for viewers (${cur.shortId})")
                }
            }

            override fun onInput(event: ScreenshareHostInputEvent) {
                if (viewOnly || !PqpnInputAccessibilityService.isEnabled.value) return
                val interp = synchronized(stateLock) {
                    if (projection !== mp) null else interpreter
                } ?: return
                val action = interp.onEvent(event) ?: return
                PqpnInputAccessibilityService.perform(action)
            }

            override fun onClipboardText(text: String) {}

            override fun onStopped(reason: String) {
                val isCurrent = synchronized(stateLock) { projection === mp }
                if (!isCurrent) return
                if (stateFlow.value !is HostShareState.Stopped) {
                    val next = if (reason == "stopped") HostShareState.Stopped else HostShareState.Failed(reason)
                    mainHandler.post {
                        val stillCurrent = synchronized(stateLock) { projection === mp }
                        if (stillCurrent) teardownAndStop(next)
                    }
                }
            }
        }

        val startedHost = PqpnVpnService.startScreenshareHostBlocking(cfg, listener)
        val host = startedHost.getOrElse { err ->
            Log.e("pqpn-ss-host", "host registration failed", err)
            mainHandler.post {
                val isCurrent = synchronized(stateLock) { projection === mp }
                if (isCurrent) teardownAndStop(HostShareState.Failed(failureText(err)))
            }
            return
        }

        val screenCap = AndroidScreenCapturer(
            projection = mp,
            width = captureW,
            height = captureH,
            densityDpi = densityDpi,
            onH264Frame = { w, h, au ->
                host.pushH264Frame(w.toUShort(), h.toUShort(), au)
            },
        )
        val audioCap = if (audio) {
            AndroidAudioCapturer(mp) { sr, ch, pcm ->
                host.pushAudio(ScreenshareAudioCodec.PCM, sr.toUInt(), ch.toUShort(), pcm)
            }
        } else {
            null
        }

        try {
            screenCap.start()
            val audioStarted = audioCap?.start() == true
            var earlyViewer: Pair<String, String>? = null
            val stale = synchronized(stateLock) {
                if (projection !== mp) {
                    true
                } else {
                    rustHost = host
                    screenCapturer = screenCap
                    audioCapturer = if (audioStarted) audioCap else null
                    earlyViewer = activeViewer
                    false
                }
            }
            if (stale) {
                screenCap.stop()
                audioCap?.stop()
                runCatching { host.stop() }
                runCatching { host.close() }
                return
            }

            if (earlyViewer != null) {
                screenCap.requestSyncFrame()
            }
            val shortId = host.shortId()
            stateFlow.value = HostShareState.Hosting(
                hostPeerId = host.hostPeerId(),
                shortId = shortId,
                profileName = "android",
                width = captureW,
                height = captureH,
                viewOnly = viewOnly,
                audio = audioStarted,
                activeViewerLabel = earlyViewer?.first,
                activeViewerPeerId = earlyViewer?.second,
            )
            val statusText = earlyViewer?.let { "Sharing screen with ${it.first}" }
                ?: "Ready for viewers ($shortId)"
            updateNotification(statusText)
            PqpnVpnService.refreshScreenshare {}
        } catch (e: Exception) {
            Log.e("pqpn-ss-host", "capture startup failed", e)
            screenCap.stop()
            audioCap?.stop()
            runCatching { host.stop() }
            runCatching { host.close() }
            val msg = e.message?.takeIf { it.isNotBlank() } ?: "Video encoder failed (${e.javaClass.simpleName})"
            mainHandler.post {
                val isCurrent = synchronized(stateLock) { projection === mp }
                if (isCurrent) teardownAndStop(HostShareState.Failed(msg))
            }
        }
    }

    private fun awaitUserApproval(
        sessionId: String,
        viewerLabel: String,
        viewerPeerId: String,
    ): Boolean {
        val latch = CountDownLatch(1)
        val approved = AtomicBoolean(false)
        val acceptedSlot = synchronized(approvalLock) {
            // Fail closed if another approval prompt is already in flight so a
            // concurrent viewer can never swap the dialog underneath a user tap.
            if (activeApprovalLatch != null) {
                false
            } else {
                activeApprovalLatch = latch
                activeApprovalResult = approved
                approvalFlow.value = PendingViewerApproval(sessionId, viewerLabel, viewerPeerId)
                true
            }
        }
        if (!acceptedSlot) return false

        showApprovalNotification(sessionId, viewerLabel, viewerPeerId)
        val completed = try {
            // Strictly under Rust's 18 s consent timeout and gateway's 20 s RPC timeout.
            runCatching { latch.await(17, TimeUnit.SECONDS) }.getOrDefault(false)
        } finally {
            cancelApprovalNotification()
            synchronized(approvalLock) {
                if (activeApprovalLatch === latch) {
                    activeApprovalLatch = null
                    activeApprovalResult = null
                    approvalFlow.value = null
                }
            }
        }
        return completed && approved.get()
    }

    private fun readDisplayMetrics(): Triple<Int, Int, Int> {
        val dm = getSystemService(DisplayManager::class.java)
        val display = dm.getDisplay(Display.DEFAULT_DISPLAY)
        val displayCtx = if (display != null) createDisplayContext(display) else this
        val wm = displayCtx.getSystemService(WindowManager::class.java)
        return if (Build.VERSION.SDK_INT >= 30) {
            val bounds = wm.maximumWindowMetrics.bounds
            val dpi = displayCtx.resources.configuration.densityDpi
            Triple(bounds.width(), bounds.height(), dpi)
        } else {
            val metrics = DisplayMetrics()
            @Suppress("DEPRECATION")
            wm.defaultDisplay.getRealMetrics(metrics)
            Triple(metrics.widthPixels, metrics.heightPixels, metrics.densityDpi)
        }
    }

    private fun cleanupLocked() {
        cancelPendingApproval()
        cancelApprovalNotification()
        PqpnInputAccessibilityService.clearPending()
        activeViewer = null
        displayListener?.let { listener ->
            runCatching { getSystemService(DisplayManager::class.java).unregisterDisplayListener(listener) }
        }
        displayListener = null
        screenCapturer?.stop()
        screenCapturer = null
        audioCapturer?.stop()
        audioCapturer = null
        val oldHost = rustHost
        rustHost = null
        if (oldHost != null) {
            Thread({
                runCatching { oldHost.stop() }
                runCatching { oldHost.close() }
            }, "pqpn-ss-host-stop").apply { isDaemon = true }.start()
        }
        val oldMp = projection
        val oldCb = projectionCallback
        projection = null
        projectionCallback = null
        if (oldMp != null) {
            if (oldCb != null) runCatching { oldMp.unregisterCallback(oldCb) }
            runCatching { oldMp.stop() }
        }
        interpreter = null
    }

    private fun teardownAndStop(nextState: HostShareState) {
        synchronized(stateLock) {
            cleanupLocked()
        }
        stateFlow.value = nextState
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
        PqpnVpnService.refreshScreenshare {}
    }

    override fun onDestroy() {
        synchronized(stateLock) { cleanupLocked() }
        if (stateFlow.value !is HostShareState.Failed) {
            stateFlow.value = HostShareState.Stopped
        }
        if (self === this) self = null
        super.onDestroy()
    }

    private fun startForegroundMediaProjection(text: String) {
        val notif = buildNotification(text)
        if (Build.VERSION.SDK_INT >= 29) {
            startForeground(NOTIFICATION_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION)
        } else {
            startForeground(NOTIFICATION_ID, notif)
        }
    }

    private fun updateNotification(text: String) {
        getSystemService(NotificationManager::class.java).notify(NOTIFICATION_ID, buildNotification(text))
    }

    private fun showApprovalNotification(sessionId: String, viewerLabel: String, viewerPeerId: String) {
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
            NotificationChannel(APPROVAL_CHANNEL_ID, "Viewer approval requests", NotificationManager.IMPORTANCE_HIGH),
        )
        val open = PendingIntent.getActivity(
            this,
            12,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val allow = PendingIntent.getService(
            this,
            13,
            Intent(this, ScreenshareHostService::class.java)
                .setAction(ACTION_APPROVE_VIEWER)
                .putExtra(EXTRA_SESSION_ID, sessionId),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val deny = PendingIntent.getService(
            this,
            14,
            Intent(this, ScreenshareHostService::class.java)
                .setAction(ACTION_DENY_VIEWER)
                .putExtra(EXTRA_SESSION_ID, sessionId),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val shortPeer = viewerPeerId.take(12)
        val notif = Notification.Builder(this, APPROVAL_CHANNEL_ID)
            .setContentTitle("Allow remote viewer?")
            .setContentText("$viewerLabel ($shortPeer\u2026) wants to view this screen.")
            .setSmallIcon(R.drawable.ic_stat_pqpn)
            .setContentIntent(open)
            .setAutoCancel(true)
            .addAction(
                Notification.Action.Builder(
                    Icon.createWithResource(this, android.R.drawable.ic_menu_send),
                    "Allow",
                    allow,
                ).build(),
            )
            .addAction(
                Notification.Action.Builder(
                    Icon.createWithResource(this, android.R.drawable.ic_menu_close_clear_cancel),
                    "Deny",
                    deny,
                ).build(),
            )
            .build()
        runCatching { nm.notify(APPROVAL_NOTIFICATION_ID, notif) }
    }

    private fun cancelApprovalNotification() {
        runCatching { getSystemService(NotificationManager::class.java).cancel(APPROVAL_NOTIFICATION_ID) }
    }

    private fun buildNotification(text: String): Notification {
        getSystemService(NotificationManager::class.java).createNotificationChannel(
            NotificationChannel(CHANNEL_ID, "Screen sharing", NotificationManager.IMPORTANCE_LOW),
        )
        val open = PendingIntent.getActivity(
            this,
            10,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE,
        )
        val stop = PendingIntent.getService(
            this,
            11,
            Intent(this, ScreenshareHostService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE,
        )
        return Notification.Builder(this, CHANNEL_ID)
            .setContentTitle("PQPN — Sharing screen")
            .setContentText(text)
            .setSmallIcon(R.drawable.ic_stat_pqpn)
            .setContentIntent(open)
            .addAction(
                Notification.Action.Builder(
                    Icon.createWithResource(this, android.R.drawable.ic_menu_close_clear_cancel),
                    "Stop sharing",
                    stop,
                ).build(),
            )
            .setOngoing(true)
            .build()
    }

    companion object {
        private const val ACTION_STOP = "li.vda.pqpn.HOST_STOP"
        private const val ACTION_APPROVE_VIEWER = "li.vda.pqpn.HOST_APPROVE_VIEWER"
        private const val ACTION_DENY_VIEWER = "li.vda.pqpn.HOST_DENY_VIEWER"
        private const val EXTRA_SESSION_ID = "session_id"
        private const val EXTRA_RESULT_CODE = "result_code"
        private const val EXTRA_RESULT_DATA = "result_data"
        private const val EXTRA_ALLOW_CONTROL = "allow_control"
        private const val EXTRA_SHARE_AUDIO = "share_audio"
        private const val EXTRA_REQUIRE_APPROVAL = "require_approval"
        private const val CHANNEL_ID = "screenshare_host"
        private const val APPROVAL_CHANNEL_ID = "screenshare_approval"
        private const val NOTIFICATION_ID = 2
        private const val APPROVAL_NOTIFICATION_ID = 3

        @Volatile private var self: ScreenshareHostService? = null
        private val approvalLock = Any()
        private var activeApprovalLatch: CountDownLatch? = null
        private var activeApprovalResult: AtomicBoolean? = null

        private val stateFlow = MutableStateFlow<HostShareState>(HostShareState.Stopped)
        internal val state: StateFlow<HostShareState> = stateFlow

        private val approvalFlow = MutableStateFlow<PendingViewerApproval?>(null)
        internal val pendingApproval: StateFlow<PendingViewerApproval?> = approvalFlow

        internal fun isAcceptingRemoteInput(): Boolean {
            val s = stateFlow.value
            return s is HostShareState.Hosting && !s.viewOnly
        }

        fun start(
            context: Context,
            resultCode: Int,
            resultData: Intent,
            allowRemoteControl: Boolean,
            shareAudio: Boolean,
            requireApproval: Boolean,
        ) {
            val intent = Intent(context, ScreenshareHostService::class.java).apply {
                putExtra(EXTRA_RESULT_CODE, resultCode)
                putExtra(EXTRA_RESULT_DATA, resultData)
                putExtra(EXTRA_ALLOW_CONTROL, allowRemoteControl)
                putExtra(EXTRA_SHARE_AUDIO, shareAudio)
                putExtra(EXTRA_REQUIRE_APPROVAL, requireApproval)
            }
            context.startForegroundService(intent)
        }

        fun stop(context: Context) {
            cancelPendingApproval()
            val running = self
            if (running != null) {
                // Direct main-thread teardown avoids background startService()
                // restrictions on API 26+/31+ when called during VPN disconnect.
                running.mainHandler.post { running.teardownAndStop(HostShareState.Stopped) }
            } else {
                runCatching { context.stopService(Intent(context, ScreenshareHostService::class.java)) }
                stateFlow.value = HostShareState.Stopped
            }
        }

        fun stopIfRunning(context: Context) {
            if (self != null || stateFlow.value !is HostShareState.Stopped) {
                stop(context)
            }
        }

        fun clearError() {
            if (stateFlow.value is HostShareState.Failed) {
                stateFlow.value = HostShareState.Stopped
            }
        }

        fun resolvePendingApproval(sessionId: String, allow: Boolean) {
            synchronized(approvalLock) {
                if (approvalFlow.value?.sessionId != sessionId) return
                activeApprovalResult?.set(allow)
                activeApprovalLatch?.countDown()
                activeApprovalLatch = null
                activeApprovalResult = null
                approvalFlow.value = null
            }
            self?.cancelApprovalNotification()
        }

        fun cancelPendingApproval() {
            synchronized(approvalLock) {
                activeApprovalResult?.set(false)
                activeApprovalLatch?.countDown()
                activeApprovalLatch = null
                activeApprovalResult = null
                approvalFlow.value = null
            }
            self?.cancelApprovalNotification()
        }
    }
}
