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
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Fill
import androidx.compose.ui.graphics.drawscope.Stroke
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

/**
 * The status emblem: a shield in a glowing disc. Teal and ticked when
 * connected, amber with a pulse while connecting, red on failure, grey when idle.
 * The pulse only animates while connecting, so an idle screen draws no frames.
 */
@Composable
fun Orb(state: VpnUi, modifier: Modifier = Modifier) {
    val cs = MaterialTheme.colorScheme
    val target = when (state) {
        is VpnUi.Connected -> cs.primary
        VpnUi.Connecting -> Amber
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
    val bg = cs.background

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
        val core = r * 0.56f
        drawCircle(color.copy(alpha = 0.16f), core)
        drawCircle(color, core, style = Stroke(2.dp.toPx()))

        val s = core * 0.8f
        val shield = Path().apply {
            moveTo(c.x, c.y - s * 0.8f)
            lineTo(c.x + s * 0.62f, c.y - s * 0.5f)
            lineTo(c.x + s * 0.62f, c.y + s * 0.05f)
            cubicTo(c.x + s * 0.62f, c.y + s * 0.45f, c.x + s * 0.28f, c.y + s * 0.72f, c.x, c.y + s * 0.88f)
            cubicTo(c.x - s * 0.28f, c.y + s * 0.72f, c.x - s * 0.62f, c.y + s * 0.45f, c.x - s * 0.62f, c.y + s * 0.05f)
            lineTo(c.x - s * 0.62f, c.y - s * 0.5f)
            close()
        }
        if (ticked) {
            drawPath(shield, color, style = Fill)
            val tick = Path().apply {
                moveTo(c.x - s * 0.28f, c.y + s * 0.04f)
                lineTo(c.x - s * 0.06f, c.y + s * 0.26f)
                lineTo(c.x + s * 0.3f, c.y - s * 0.18f)
            }
            drawPath(tick, bg, style = Stroke(2.5.dp.toPx(), cap = StrokeCap.Round, join = StrokeJoin.Round))
        } else {
            drawPath(shield, color, style = Stroke(2.dp.toPx(), join = StrokeJoin.Round))
        }
    }
}
