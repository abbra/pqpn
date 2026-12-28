package li.vda.pqpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import uniffi.pqpn_android.ScreenshareHostInputEvent
import uniffi.pqpn_android.ScreenshareMouseButton

class ScreenshareHostInputTest {
    @Test
    fun computeHostCaptureSizeAlignsTo16AndPreservesOrientation() {
        val (pw, ph) = computeHostCaptureSize(1080, 2340, maxEdge = 1280)
        assertEquals(0, pw % 16)
        assertEquals(0, ph % 16)
        assertEquals(true, ph > pw)
        assertEquals(1280, ph)

        val (lw, lh) = computeHostCaptureSize(2340, 1080, maxEdge = 1280)
        assertEquals(0, lw % 16)
        assertEquals(0, lh % 16)
        assertEquals(true, lw > lh)
        assertEquals(1280, lw)
    }

    @Test
    fun interpreterMapsTapDragRightClickWheelAndNavigationKeys() {
        val interp = HostInputInterpreter(
            captureW = 592,
            captureH = 1280,
            initialDisplayW = 1080,
            initialDisplayH = 2340,
        )

        // Small press+release becomes Tap
        assertNull(interp.onEvent(ScreenshareHostInputEvent.MouseButton(ScreenshareMouseButton.LEFT, true, 296u, 640u)))
        val tap = interp.onEvent(ScreenshareHostInputEvent.MouseButton(ScreenshareMouseButton.LEFT, false, 297u, 641u))
        assertEquals(true, tap is HostGestureAction.Tap)

        // Updating display size rescales subsequent taps.
        interp.updateDisplaySize(2340, 1080)
        assertNull(interp.onEvent(ScreenshareHostInputEvent.MouseButton(ScreenshareMouseButton.LEFT, true, 296u, 640u)))
        val rotatedTap = interp.onEvent(ScreenshareHostInputEvent.MouseButton(ScreenshareMouseButton.LEFT, false, 296u, 640u))
        assertEquals(true, rotatedTap is HostGestureAction.Tap && rotatedTap.x > 1000f && rotatedTap.y < 700f)
        interp.updateDisplaySize(1080, 2340)

        // Large press+move+release becomes Drag
        assertNull(interp.onEvent(ScreenshareHostInputEvent.MouseButton(ScreenshareMouseButton.LEFT, true, 100u, 200u)))
        assertNull(interp.onEvent(ScreenshareHostInputEvent.MouseMove(100u, 800u)))
        val drag = interp.onEvent(ScreenshareHostInputEvent.MouseButton(ScreenshareMouseButton.LEFT, false, 100u, 800u))
        assertEquals(true, drag is HostGestureAction.Drag)

        // Right-click release becomes LongPress
        val lp = interp.onEvent(ScreenshareHostInputEvent.MouseButton(ScreenshareMouseButton.RIGHT, false, 200u, 300u))
        assertEquals(true, lp is HostGestureAction.LongPress)

        // Wheel becomes Drag scroll
        val scroll = interp.onEvent(ScreenshareHostInputEvent.Wheel(false, -1, 200u, 600u))
        assertEquals(true, scroll is HostGestureAction.Drag)

        // Navigation + shifted typing keys
        assertEquals(HostGestureAction.GlobalBack, interp.onEvent(ScreenshareHostInputEvent.Key(0x01u, false, true)))
        assertEquals(HostGestureAction.GlobalHome, interp.onEvent(ScreenshareHostInputEvent.Key(0x5Bu, true, true)))
        assertEquals(HostGestureAction.Backspace, interp.onEvent(ScreenshareHostInputEvent.Key(0x0Eu, false, true)))
        assertEquals(HostGestureAction.Enter, interp.onEvent(ScreenshareHostInputEvent.Key(0x1Cu, false, true)))
        assertNull(interp.onEvent(ScreenshareHostInputEvent.Key(0x2Au, false, true))) // Shift down
        assertEquals(HostGestureAction.TypeChar('A'), interp.onEvent(ScreenshareHostInputEvent.Key(0x1Eu, false, true)))
        assertNull(interp.onEvent(ScreenshareHostInputEvent.Key(0x2Au, false, false))) // Shift up
        assertEquals(HostGestureAction.TypeChar('a'), interp.onEvent(ScreenshareHostInputEvent.Key(0x1Eu, false, true)))
    }
}
