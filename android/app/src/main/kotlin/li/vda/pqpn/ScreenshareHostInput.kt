package li.vda.pqpn

import uniffi.pqpn_android.ScreenshareHostInputEvent
import uniffi.pqpn_android.ScreenshareMouseButton
import kotlin.math.hypot
import kotlin.math.roundToInt

/**
 * Compute 16-pixel-aligned `MediaCodec` H.264 capture dimensions for an Android
 * display while preserving portrait or landscape aspect ratio.
 */
internal fun computeHostCaptureSize(
    displayW: Int,
    displayH: Int,
    maxEdge: Int = 1280,
): Pair<Int, Int> {
    val w = displayW.coerceAtLeast(320)
    val h = displayH.coerceAtLeast(320)
    val longest = maxOf(w, h)
    val scale = if (longest > maxEdge) maxEdge.toFloat() / longest.toFloat() else 1f
    val cw = (((w * scale).roundToInt() / 16) * 16).coerceIn(320, 1920)
    val ch = (((h * scale).roundToInt() / 16) * 16).coerceIn(240, 1920)
    return cw to ch
}

/** Map capture-space coordinates `(x, y)` into physical Android display coordinates. */
internal fun scaleRemoteToDisplay(
    x: Int,
    y: Int,
    captureW: Int,
    captureH: Int,
    displayW: Int,
    displayH: Int,
): Pair<Float, Float> {
    val cw = captureW.coerceAtLeast(1)
    val ch = captureH.coerceAtLeast(1)
    val dw = displayW.coerceAtLeast(1)
    val dh = displayH.coerceAtLeast(1)
    val dx = (x.coerceIn(0, cw - 1).toFloat() / cw.toFloat()) * dw.toFloat()
    val dy = (y.coerceIn(0, ch - 1).toFloat() / ch.toFloat()) * dh.toFloat()
    return dx.coerceIn(0f, (dw - 1).toFloat()) to dy.coerceIn(0f, (dh - 1).toFloat())
}

/** High-level Android accessibility action derived from incoming RDP input. */
internal sealed interface HostGestureAction {
    data class Tap(val x: Float, val y: Float) : HostGestureAction
    data class LongPress(val x: Float, val y: Float) : HostGestureAction
    data class Drag(val x1: Float, val y1: Float, val x2: Float, val y2: Float) : HostGestureAction
    data object GlobalBack : HostGestureAction
    data object GlobalHome : HostGestureAction
    data object GlobalRecents : HostGestureAction
    data class TypeChar(val ch: Char) : HostGestureAction
    data object Backspace : HostGestureAction
    data object Enter : HostGestureAction
}

private val SCANCODE_TO_PAIR: Map<Int, Pair<Char, Char>> = mapOf(
    0x02 to ('1' to '!'),
    0x03 to ('2' to '@'),
    0x04 to ('3' to '#'),
    0x05 to ('4' to '$'),
    0x06 to ('5' to '%'),
    0x07 to ('6' to '^'),
    0x08 to ('7' to '&'),
    0x09 to ('8' to '*'),
    0x0A to ('9' to '('),
    0x0B to ('0' to ')'),
    0x0C to ('-' to '_'),
    0x0D to ('=' to '+'),
    0x10 to ('q' to 'Q'),
    0x11 to ('w' to 'W'),
    0x12 to ('e' to 'E'),
    0x13 to ('r' to 'R'),
    0x14 to ('t' to 'T'),
    0x15 to ('y' to 'Y'),
    0x16 to ('u' to 'U'),
    0x17 to ('i' to 'I'),
    0x18 to ('o' to 'O'),
    0x19 to ('p' to 'P'),
    0x1A to ('[' to '{'),
    0x1B to (']' to '}'),
    0x1E to ('a' to 'A'),
    0x1F to ('s' to 'S'),
    0x20 to ('d' to 'D'),
    0x21 to ('f' to 'F'),
    0x22 to ('g' to 'G'),
    0x23 to ('h' to 'H'),
    0x24 to ('j' to 'J'),
    0x25 to ('k' to 'K'),
    0x26 to ('l' to 'L'),
    0x27 to (';' to ':'),
    0x28 to ('\'' to '"'),
    0x29 to ('`' to '~'),
    0x2B to ('\\' to '|'),
    0x2C to ('z' to 'Z'),
    0x2D to ('x' to 'X'),
    0x2E to ('c' to 'C'),
    0x2F to ('v' to 'V'),
    0x30 to ('b' to 'B'),
    0x31 to ('n' to 'N'),
    0x32 to ('m' to 'M'),
    0x33 to (',' to '<'),
    0x34 to ('.' to '>'),
    0x35 to ('/' to '?'),
    0x39 to (' ' to ' '),
)

/**
 * Pure JVM-testable interpreter translating incoming RDP pointer/wheel/key
 * events into Android accessibility gestures and navigation actions.
 */
internal class HostInputInterpreter(
    private val captureW: Int,
    private val captureH: Int,
    initialDisplayW: Int,
    initialDisplayH: Int,
) {
    @Volatile private var displayW: Int = initialDisplayW.coerceAtLeast(1)
    @Volatile private var displayH: Int = initialDisplayH.coerceAtLeast(1)
    private var leftDownAt: Pair<Float, Float>? = null
    private var shiftDown = false

    fun updateDisplaySize(newDisplayW: Int, newDisplayH: Int) {
        if (newDisplayW > 0 && newDisplayH > 0) {
            displayW = newDisplayW
            displayH = newDisplayH
        }
    }

    fun onEvent(event: ScreenshareHostInputEvent): HostGestureAction? {
        val dw = displayW
        val dh = displayH
        return when (event) {
        is ScreenshareHostInputEvent.MouseMove -> null

        is ScreenshareHostInputEvent.MouseButton -> {
            val pt = scaleRemoteToDisplay(
                event.x.toInt(),
                event.y.toInt(),
                captureW,
                captureH,
                dw,
                dh,
            )
            when (event.button) {
                ScreenshareMouseButton.LEFT -> {
                    if (event.pressed) {
                        leftDownAt = pt
                        null
                    } else {
                        val start = leftDownAt
                        leftDownAt = null
                        if (start == null) {
                            null
                        } else if (hypot((pt.first - start.first).toDouble(), (pt.second - start.second).toDouble()) < 18.0) {
                            HostGestureAction.Tap(pt.first, pt.second)
                        } else {
                            HostGestureAction.Drag(start.first, start.second, pt.first, pt.second)
                        }
                    }
                }

                ScreenshareMouseButton.RIGHT -> {
                    if (!event.pressed) HostGestureAction.LongPress(pt.first, pt.second) else null
                }

                ScreenshareMouseButton.MIDDLE -> {
                    if (!event.pressed) HostGestureAction.GlobalBack else null
                }

                ScreenshareMouseButton.X1, ScreenshareMouseButton.X2 -> null
            }
        }

        is ScreenshareHostInputEvent.Wheel -> {
            val pt = scaleRemoteToDisplay(
                event.x.toInt(),
                event.y.toInt(),
                captureW,
                captureH,
                dw,
                dh,
            )
            val delta = if (event.steps > 0) 240f else -240f
            if (event.horizontal) {
                val x2 = (pt.first + delta).coerceIn(0f, (dw - 1).toFloat())
                HostGestureAction.Drag(pt.first, pt.second, x2, pt.second)
            } else {
                val y2 = (pt.second + delta).coerceIn(0f, (dh - 1).toFloat())
                HostGestureAction.Drag(pt.first, pt.second, pt.first, y2)
            }
        }

        is ScreenshareHostInputEvent.Key -> {
            val code = event.scancode.toInt() and 0xFF
            if (code == 0x2A || code == 0x36) {
                shiftDown = event.pressed
                return null
            }
            if (!event.pressed) return null
            when {
                code == 0x01 && !event.extended -> HostGestureAction.GlobalBack // Esc
                (code == 0x5B || code == 0x5C) && event.extended -> HostGestureAction.GlobalHome // Super
                code == 0x3C && !event.extended -> HostGestureAction.GlobalRecents // F2
                code == 0x0E && !event.extended -> HostGestureAction.Backspace
                code == 0x1C -> HostGestureAction.Enter
                !event.extended -> SCANCODE_TO_PAIR[code]?.let { (lo, hi) ->
                    HostGestureAction.TypeChar(if (shiftDown) hi else lo)
                }
                else -> null
            }
        }
    }
    }
}
