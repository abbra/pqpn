package li.vda.pqpn

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.withTransform
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

private val Amber = Color(0xFFF5B942)

private val Dark = darkColorScheme(
    primary = Color(0xFF5EEAD4),
    onPrimary = Color(0xFF00201B),
    primaryContainer = Color(0xFF0F3D38),
    onPrimaryContainer = Color(0xFFB8F5EA),
    secondaryContainer = Color(0xFF1B2B34),
    onSecondaryContainer = Color(0xFFD5E4EB),
    background = Color(0xFF0A1014),
    onBackground = Color(0xFFE6EEF2),
    surface = Color(0xFF0A1014),
    onSurface = Color(0xFFE6EEF2),
    surfaceVariant = Color(0xFF141E25),
    onSurfaceVariant = Color(0xFF9DB0BA),
    // Menus and dialogs; unset, Material falls back to its lavender-tinted baseline.
    surfaceContainerLowest = Color(0xFF070C0F),
    surfaceContainerLow = Color(0xFF10181E),
    surfaceContainer = Color(0xFF141E25),
    surfaceContainerHigh = Color(0xFF1A262E),
    surfaceContainerHighest = Color(0xFF213039),
    outline = Color(0xFF2B3D48),
    outlineVariant = Color(0xFF1E2D36),
    error = Color(0xFFFF8A80),
)

private val Light = lightColorScheme(
    primary = Color(0xFF0F766E),
    onPrimary = Color.White,
    primaryContainer = Color(0xFFD3F4EE),
    onPrimaryContainer = Color(0xFF00403A),
    secondaryContainer = Color(0xFFE3ECF0),
    onSecondaryContainer = Color(0xFF14262E),
    background = Color(0xFFF5F9FA),
    onBackground = Color(0xFF0E1A1F),
    surface = Color(0xFFF5F9FA),
    onSurface = Color(0xFF0E1A1F),
    surfaceVariant = Color(0xFFFFFFFF),
    onSurfaceVariant = Color(0xFF52646D),
    surfaceContainerLowest = Color(0xFFFFFFFF),
    surfaceContainerLow = Color(0xFFF0F5F7),
    surfaceContainer = Color(0xFFEBF2F4),
    surfaceContainerHigh = Color(0xFFE6EEF1),
    surfaceContainerHighest = Color(0xFFE0E9ED),
    outline = Color(0xFFC3D2D8),
    outlineVariant = Color(0xFFDCE6EA),
    error = Color(0xFFBA1A1A),
)

private val Type = Typography(
    headlineLarge = TextStyle(fontSize = 32.sp, fontWeight = FontWeight.Light, letterSpacing = (-0.5).sp),
    headlineSmall = TextStyle(fontSize = 22.sp, fontWeight = FontWeight.Medium),
    titleMedium = TextStyle(fontSize = 17.sp, fontWeight = FontWeight.SemiBold),
    labelMedium = TextStyle(fontSize = 12.sp, fontWeight = FontWeight.Medium, letterSpacing = 1.2.sp),
)

@Composable
fun PqpnTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = if (isSystemInDarkTheme()) Dark else Light,
        typography = Type,
        content = content,
    )
}

/** 1536 -> "1.5 KB"; binary units, as Android's own data-usage screen. */
fun bytes(n: Long): String {
    var v = n.toDouble()
    var i = 0
    while (v >= 1024 && i < 4) {
        v /= 1024
        i++
    }
    return if (i == 0) "$n B" else "%.1f %s".format(v, arrayOf("B", "KB", "MB", "GB", "TB")[i])
}

/** 3725000 ms -> "1:02:05"; under an hour "2:05". */
fun duration(ms: Long): String {
    val s = ms / 1000
    return if (s >= 3600) "%d:%02d:%02d".format(s / 3600, s / 60 % 60, s % 60) else "%d:%02d".format(s / 60, s % 60)
}

/** 61 -> "2 minutes left", rounded up as in the desktop editors. */
fun timeLeft(secs: Long): String = ((secs + 59) / 60).let { if (it == 1L) "1 minute left" else "$it minutes left" }

fun rate(bytesPerSec: Long): String = bytes(bytesPerSec) + "/s"

/**
 * The status emblem: the Q mark on a glowing disc. Teal when
 * connected, amber with a pulse while connecting, red on failure, grey when idle.
 * The pulse only animates while connecting, so an idle screen draws no frames.
 */
@Composable
fun Orb(state: VpnUi, modifier: Modifier = Modifier) {
    val cs = MaterialTheme.colorScheme
    val target = when (state) {
        is VpnUi.Connected -> cs.primary
        VpnUi.Connecting, VpnUi.Unapproved -> Amber
        is VpnUi.Failed -> cs.error
        VpnUi.Disconnected -> cs.onSurfaceVariant
    }
    val color by animateColorAsState(target, tween(400), label = "orb")
    val pulse = if (state == VpnUi.Connecting) {
        rememberInfiniteTransition(label = "pulse")
            .animateFloat(0f, 1f, infiniteRepeatable(tween(1600, easing = LinearEasing), RepeatMode.Restart), label = "p").value
    } else {
        0f
    }
    val ticked = state is VpnUi.Connected

    Canvas(modifier) {
        val c = center
        val r = size.minDimension / 2
        drawCircle(
            Brush.radialGradient(listOf(color.copy(alpha = if (ticked) 0.32f else 0.12f), Color.Transparent), c, r),
            r,
        )
        if (state == VpnUi.Connecting) {
            drawCircle(color.copy(alpha = (1 - pulse) * 0.55f), r * (0.55f + 0.45f * pulse), style = Stroke(2.dp.toPx()))
        }
        drawCircle(color.copy(alpha = if (ticked) 0.20f else 0.12f), r * 0.62f)

        // The Q mark, in the launcher icon's 108-unit grid, centred on the disc.
        val k = r * 1.1f / 65f
        withTransform({
            translate(c.x - 55.75f * k, c.y - 53.75f * k)
            scale(k, k, Offset.Zero)
        }) {
            drawCircle(color, 24f, Offset(51f, 51f), style = Stroke(7.5f))
            drawCircle(color.copy(alpha = 0.6f), 13.5f, Offset(53.5f, 48.5f), style = Stroke(4.5f))
            drawCircle(color, 5f, Offset(56f, 46.5f))
            val tail = Path().apply {
                moveTo(68f, 68f)
                cubicTo(72.5f, 73.5f, 77f, 79.5f, 84.5f, 80.5f)
            }
            drawPath(tail, color, style = Stroke(7.5f, cap = StrokeCap.Round))
        }
    }
}
