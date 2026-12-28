package li.vda.pqpn

import kotlin.math.roundToInt

/** Aspect-fitted destination rectangle inside the Android view canvas. */
internal data class AspectFitRect(
    val left: Float,
    val top: Float,
    val width: Float,
    val height: Float,
)

/** Compute letterboxed/pillarboxed destination rect for a remote desktop inside a view. */
internal fun computeAspectFit(
    viewW: Float,
    viewH: Float,
    remoteW: Int,
    remoteH: Int,
): AspectFitRect {
    if (viewW <= 0f || viewH <= 0f || remoteW <= 0 || remoteH <= 0) {
        return AspectFitRect(0f, 0f, 0f, 0f)
    }
    val scale = minOf(viewW / remoteW.toFloat(), viewH / remoteH.toFloat())
    val drawW = remoteW * scale
    val drawH = remoteH * scale
    return AspectFitRect(
        left = (viewW - drawW) / 2f,
        top = (viewH - drawH) / 2f,
        width = drawW,
        height = drawH,
    )
}

/** Map a touch point in view coordinates into clamped remote desktop pixels `(0 until remoteW, 0 until remoteH)`. */
internal fun mapViewToRemote(
    x: Float,
    y: Float,
    viewW: Float,
    viewH: Float,
    remoteW: Int,
    remoteH: Int,
): Pair<Int, Int>? {
    val rect = computeAspectFit(viewW, viewH, remoteW, remoteH)
    if (rect.width <= 0f || rect.height <= 0f) return null
    val nx = ((x - rect.left) / rect.width).coerceIn(0f, 1f)
    val ny = ((y - rect.top) / rect.height).coerceIn(0f, 1f)
    val rx = (nx * (remoteW - 1)).roundToInt().coerceIn(0, remoteW - 1)
    val ry = (ny * (remoteH - 1)).roundToInt().coerceIn(0, remoteH - 1)
    return rx to ry
}

/** Clamp requested dynamic resize dimensions to even mobile-friendly bounds. */
internal fun clampResizeDims(width: Int, height: Int): Pair<Int, Int> {
    val w = (width.coerceIn(320, 1920)) and 1.inv()
    val h = (height.coerceIn(240, 1200)) and 1.inv()
    return w to h
}

/** Convert tightly packed RGBA8888 bytes into Android `Bitmap.setPixels` ARGB_8888 ints. */
internal fun rgbaBytesToArgbInts(rgba: ByteArray, pixelCount: Int, out: IntArray) {
    val count = minOf(pixelCount, minOf(rgba.size / 4, out.size))
    var src = 0
    for (i in 0 until count) {
        val r = rgba[src].toInt() and 0xFF
        val g = rgba[src + 1].toInt() and 0xFF
        val b = rgba[src + 2].toInt() and 0xFF
        val a = rgba[src + 3].toInt() and 0xFF
        out[i] = (a shl 24) or (r shl 16) or (g shl 8) or b
        src += 4
    }
}

/** Return true if an Annex-B H.264 access unit contains a NAL unit of [targetType]. */
internal fun containsH264NalType(nalData: ByteArray, targetType: Int): Boolean {
    val n = nalData.size
    var i = 0
    while (i + 3 < n) {
        val headerIdx = when {
            nalData[i] == 0.toByte() && nalData[i + 1] == 0.toByte() && nalData[i + 2] == 1.toByte() -> i + 3
            i + 4 < n && nalData[i] == 0.toByte() && nalData[i + 1] == 0.toByte() &&
                nalData[i + 2] == 0.toByte() && nalData[i + 3] == 1.toByte() -> i + 4
            else -> -1
        }
        if (headerIdx in 0 until n) {
            val nalType = nalData[headerIdx].toInt() and 0x1F
            if (nalType == targetType) return true
            i = headerIdx + 1
        } else {
            i++
        }
    }
    return false
}

/** Return true if an Annex-B H.264 access unit contains an SPS (7) NAL unit. */
internal fun containsH264Sps(nalData: ByteArray): Boolean = containsH264NalType(nalData, 7)

/** Return true if an Annex-B H.264 access unit contains an IDR slice (5) NAL unit. */
internal fun containsH264Idr(nalData: ByteArray): Boolean = containsH264NalType(nalData, 5)

/** Return true if an Annex-B H.264 access unit contains an SPS (7) or IDR slice (5). */
internal fun containsH264Keyframe(nalData: ByteArray): Boolean =
    containsH264Sps(nalData) || containsH264Idr(nalData)

/**
 * Compute minimal `(backspaceCount, appendedText)` needed to transform [previous]
 * into [next] when typing through an Android IME / `OutlinedTextField`.
 */
internal fun diffTypedText(previous: String, next: String): Pair<Int, String> {
    val minLen = minOf(previous.length, next.length)
    var prefix = 0
    while (prefix < minLen && previous[prefix] == next[prefix]) {
        prefix++
    }
    return (previous.length - prefix) to next.substring(prefix)
}

/** An AT Set-1 scancode keystroke (optionally wrapped in Left Shift `0x2A`). */
internal data class RdpKeyStroke(
    val scancode: UByte,
    val extended: Boolean = false,
    val shift: Boolean = false,
)

internal const val SCANCODE_LSHIFT: UByte = 0x2Au

private val CHAR_MAP: Map<Char, RdpKeyStroke> = buildMap {
    fun putPair(unshifted: Char, shifted: Char, code: Int) {
        put(unshifted, RdpKeyStroke(code.toUByte(), false, false))
        put(shifted, RdpKeyStroke(code.toUByte(), false, true))
    }
    putPair('1', '!', 0x02)
    putPair('2', '@', 0x03)
    putPair('3', '#', 0x04)
    putPair('4', '$', 0x05)
    putPair('5', '%', 0x06)
    putPair('6', '^', 0x07)
    putPair('7', '&', 0x08)
    putPair('8', '*', 0x09)
    putPair('9', '(', 0x0A)
    putPair('0', ')', 0x0B)
    putPair('-', '_', 0x0C)
    putPair('=', '+', 0x0D)
    putPair('q', 'Q', 0x10)
    putPair('w', 'W', 0x11)
    putPair('e', 'E', 0x12)
    putPair('r', 'R', 0x13)
    putPair('t', 'T', 0x14)
    putPair('y', 'Y', 0x15)
    putPair('u', 'U', 0x16)
    putPair('i', 'I', 0x17)
    putPair('o', 'O', 0x18)
    putPair('p', 'P', 0x19)
    putPair('[', '{', 0x1A)
    putPair(']', '}', 0x1B)
    putPair('a', 'A', 0x1E)
    putPair('s', 'S', 0x1F)
    putPair('d', 'D', 0x20)
    putPair('f', 'F', 0x21)
    putPair('g', 'G', 0x22)
    putPair('h', 'H', 0x23)
    putPair('j', 'J', 0x24)
    putPair('k', 'K', 0x25)
    putPair('l', 'L', 0x26)
    putPair(';', ':', 0x27)
    putPair('\'', '"', 0x28)
    putPair('`', '~', 0x29)
    putPair('\\', '|', 0x2B)
    putPair('z', 'Z', 0x2C)
    putPair('x', 'X', 0x2D)
    putPair('c', 'C', 0x2E)
    putPair('v', 'V', 0x2F)
    putPair('b', 'B', 0x30)
    putPair('n', 'N', 0x31)
    putPair('m', 'M', 0x32)
    putPair(',', '<', 0x33)
    putPair('.', '>', 0x34)
    putPair('/', '?', 0x35)
    put(' ', RdpKeyStroke(0x39u))
    put('\t', RdpKeyStroke(0x0Fu))
    put('\n', RdpKeyStroke(0x1Cu))
}

/** Map a US-QWERTY character typed via Android soft keyboard to an AT Set-1 keystroke. */
internal fun charToRdpKeyStroke(ch: Char): RdpKeyStroke? = CHAR_MAP[ch]

private fun sc(code: Int, extended: Boolean = false): Pair<UByte, Boolean> = code.toUByte() to extended

/** Map an Android `KeyEvent.KEYCODE_*` constant to an AT Set-1 `(scancode, extended)` pair. */
internal fun androidKeyCodeToRdpScancode(keyCode: Int): Pair<UByte, Boolean>? = when (keyCode) {
    // Digits 0..9 (KEYCODE_0 = 7 .. KEYCODE_9 = 16)
    7 -> sc(0x0B)
    in 8..16 -> sc(keyCode - 6)
    // D-pad / arrows
    19 -> sc(0x48, true) // DPAD_UP
    20 -> sc(0x50, true) // DPAD_DOWN
    21 -> sc(0x4B, true) // DPAD_LEFT
    22 -> sc(0x4D, true) // DPAD_RIGHT
    // Letters A..Z (KEYCODE_A = 29 .. KEYCODE_Z = 54)
    29 -> sc(0x1E) // A
    30 -> sc(0x30) // B
    31 -> sc(0x2E) // C
    32 -> sc(0x20) // D
    33 -> sc(0x12) // E
    34 -> sc(0x21) // F
    35 -> sc(0x22) // G
    36 -> sc(0x23) // H
    37 -> sc(0x17) // I
    38 -> sc(0x24) // J
    39 -> sc(0x25) // K
    40 -> sc(0x26) // L
    41 -> sc(0x32) // M
    42 -> sc(0x31) // N
    43 -> sc(0x18) // O
    44 -> sc(0x19) // P
    45 -> sc(0x10) // Q
    46 -> sc(0x13) // R
    47 -> sc(0x1F) // S
    48 -> sc(0x14) // T
    49 -> sc(0x16) // U
    50 -> sc(0x2F) // V
    51 -> sc(0x11) // W
    52 -> sc(0x2D) // X
    53 -> sc(0x15) // Y
    54 -> sc(0x2C) // Z
    55 -> sc(0x33) // COMMA
    56 -> sc(0x34) // PERIOD
    57 -> sc(0x38) // ALT_LEFT
    58 -> sc(0x38, true) // ALT_RIGHT
    59 -> sc(0x2A) // SHIFT_LEFT
    60 -> sc(0x36) // SHIFT_RIGHT
    61 -> sc(0x0F) // TAB
    62 -> sc(0x39) // SPACE
    66 -> sc(0x1C) // ENTER
    67 -> sc(0x0E) // DEL (Backspace)
    68 -> sc(0x29) // GRAVE
    69 -> sc(0x0C) // MINUS
    70 -> sc(0x0D) // EQUALS
    71 -> sc(0x1A) // LEFT_BRACKET
    72 -> sc(0x1B) // RIGHT_BRACKET
    73 -> sc(0x2B) // BACKSLASH
    74 -> sc(0x27) // SEMICOLON
    75 -> sc(0x28) // APOSTROPHE
    76 -> sc(0x35) // SLASH
    92 -> sc(0x49, true) // PAGE_UP
    93 -> sc(0x51, true) // PAGE_DOWN
    111 -> sc(0x01) // ESCAPE
    112 -> sc(0x53, true) // FORWARD_DEL
    113 -> sc(0x1D) // CTRL_LEFT
    114 -> sc(0x1D, true) // CTRL_RIGHT
    115 -> sc(0x3A) // CAPS_LOCK
    117 -> sc(0x5B, true) // META_LEFT (Super)
    118 -> sc(0x5C, true) // META_RIGHT
    122 -> sc(0x47, true) // MOVE_HOME
    123 -> sc(0x4F, true) // MOVE_END
    124 -> sc(0x52, true) // INSERT
    in 131..140 -> sc(0x3B + (keyCode - 131)) // F1..F10
    141 -> sc(0x57) // F11
    142 -> sc(0x58) // F12
    else -> null
}
