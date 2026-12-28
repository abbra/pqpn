package li.vda.pqpn

import android.accessibilityservice.AccessibilityService
import android.accessibilityservice.GestureDescription
import android.graphics.Path
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow

/**
 * Optional, user-enabled Android [AccessibilityService] that injects remote
 * pointer taps, drags, scroll swipes, navigation keys (Back/Home/Recents),
 * and text edits while PQPN screen sharing is active with remote control enabled.
 *
 * Disabled by default; requires explicit manual enablement in Android Settings.
 */
class PqpnInputAccessibilityService : AccessibilityService() {
    private val mainHandler = Handler(Looper.getMainLooper())

    override fun onServiceConnected() {
        super.onServiceConnected()
        instance = this
        enabledState.value = true
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        // Gesture/action injection only; we never monitor or log UI events.
    }

    override fun onInterrupt() {}

    override fun onUnbind(intent: android.content.Intent?): Boolean {
        if (instance === this) {
            mainHandler.removeCallbacksAndMessages(null)
            instance = null
            enabledState.value = false
        }
        return super.onUnbind(intent)
    }

    override fun onDestroy() {
        if (instance === this) {
            mainHandler.removeCallbacksAndMessages(null)
            instance = null
            enabledState.value = false
        }
        super.onDestroy()
    }

    internal fun dispatch(action: HostGestureAction) {
        mainHandler.post {
            if (!ScreenshareHostService.isAcceptingRemoteInput()) return@post
            when (action) {
                is HostGestureAction.Tap -> dispatchStroke(action.x, action.y, action.x, action.y, 45L)
                is HostGestureAction.LongPress -> dispatchStroke(action.x, action.y, action.x, action.y, 550L)
                is HostGestureAction.Drag -> dispatchStroke(action.x1, action.y1, action.x2, action.y2, 180L)
                HostGestureAction.GlobalBack -> performGlobalAction(GLOBAL_ACTION_BACK)
                HostGestureAction.GlobalHome -> performGlobalAction(GLOBAL_ACTION_HOME)
                HostGestureAction.GlobalRecents -> performGlobalAction(GLOBAL_ACTION_RECENTS)
                is HostGestureAction.TypeChar -> editFocusedText { cur -> cur + action.ch }
                HostGestureAction.Backspace -> editFocusedText { cur -> if (cur.isNotEmpty()) cur.dropLast(1) else cur }
                HostGestureAction.Enter -> editFocusedText { cur -> cur + '\n' }
            }
        }
    }

    internal fun clearPendingDispatches() {
        mainHandler.removeCallbacksAndMessages(null)
    }

    private fun dispatchStroke(x1: Float, y1: Float, x2: Float, y2: Float, durationMs: Long) {
        val path = Path().apply {
            moveTo(x1, y1)
            if (x1 != x2 || y1 != y2) lineTo(x2, y2)
        }
        val gesture = GestureDescription.Builder()
            .addStroke(GestureDescription.StrokeDescription(path, 0L, durationMs))
            .build()
        runCatching { dispatchGesture(gesture, null, null) }
    }

    private fun editFocusedText(transform: (String) -> String) {
        val focused = findFocus(AccessibilityNodeInfo.FOCUS_INPUT) ?: return
        try {
            // Never read or overwrite masked password fields over ACTION_SET_TEXT.
            if (!focused.isEditable || focused.isPassword) return
            val showingHint = Build.VERSION.SDK_INT >= 26 && focused.isShowingHintText
            val existing = if (showingHint) "" else focused.text?.toString().orEmpty()
            val args = Bundle().apply {
                putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, transform(existing))
            }
            focused.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, args)
        } finally {
            if (Build.VERSION.SDK_INT < 33) {
                @Suppress("DEPRECATION")
                focused.recycle()
            }
        }
    }

    companion object {
        @Volatile
        private var instance: PqpnInputAccessibilityService? = null

        private val enabledState = MutableStateFlow(false)
        val isEnabled: StateFlow<Boolean> = enabledState

        internal fun perform(action: HostGestureAction): Boolean {
            val svc = instance ?: return false
            svc.dispatch(action)
            return true
        }

        internal fun clearPending() {
            instance?.clearPendingDispatches()
        }
    }
}
