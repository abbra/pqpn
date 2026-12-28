package li.vda.pqpn

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.path
import androidx.compose.ui.unit.dp

/**
 * Lightweight 24dp Material-style vector icons for the built-in `IronRDP`
 * viewer controls (zero extra icon-pack APK overhead).
 */
internal object ScreenshareIcons {
    private fun icon(name: String, build: ImageVector.Builder.() -> Unit): ImageVector =
        ImageVector.Builder(
            name = name,
            defaultWidth = 24.dp,
            defaultHeight = 24.dp,
            viewportWidth = 24f,
            viewportHeight = 24f,
        ).apply(build).build()

    private val fill = SolidColor(Color.White)

    val Keyboard: ImageVector by lazy {
        icon("Keyboard") {
            path(
                stroke = fill,
                strokeLineWidth = 1.9f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round,
            ) {
                // Outer keyboard body
                moveTo(3f, 6.5f)
                horizontalLineTo(21f)
                quadTo(22f, 6.5f, 22f, 7.5f)
                verticalLineTo(16.5f)
                quadTo(22f, 17.5f, 21f, 17.5f)
                horizontalLineTo(3f)
                quadTo(2f, 17.5f, 2f, 16.5f)
                verticalLineTo(7.5f)
                quadTo(2f, 6.5f, 3f, 6.5f)
                close()
                // Key dots row 1
                moveTo(6f, 10f); horizontalLineTo(7.2f)
                moveTo(9.8f, 10f); horizontalLineTo(11f)
                moveTo(13.6f, 10f); horizontalLineTo(14.8f)
                moveTo(17.4f, 10f); horizontalLineTo(18.6f)
                // Space bar row 2
                moveTo(7.5f, 14f); horizontalLineTo(16.5f)
            }
        }
    }

    val RightClick: ImageVector by lazy {
        icon("RightClick") {
            path(
                stroke = fill,
                strokeLineWidth = 1.9f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round,
            ) {
                // Mouse body
                moveTo(12f, 3f)
                curveTo(8.5f, 3f, 6f, 5.5f, 6f, 9f)
                verticalLineTo(15f)
                curveTo(6f, 18.5f, 8.5f, 21f, 12f, 21f)
                curveTo(15.5f, 21f, 18f, 18.5f, 18f, 15f)
                verticalLineTo(9f)
                curveTo(18f, 5.5f, 15.5f, 3f, 12f, 3f)
                close()
                // Divider lines
                moveTo(12f, 3f); verticalLineTo(10.5f)
                moveTo(6f, 10.5f); horizontalLineTo(18f)
            }
            // Filled right mouse button quadrant
            path(fill = fill) {
                moveTo(12.8f, 3.8f)
                curveTo(15.4f, 4.1f, 17.2f, 6.2f, 17.2f, 9f)
                verticalLineTo(9.8f)
                horizontalLineTo(12.8f)
                close()
            }
        }
    }

    val SuperKey: ImageVector by lazy {
        icon("SuperKey") {
            path(fill = fill) {
                // 4-tile grid (GNOME Activities / Super)
                moveTo(4f, 4f); horizontalLineTo(10.5f); verticalLineTo(10.5f); horizontalLineTo(4f); close()
                moveTo(13.5f, 4f); horizontalLineTo(20f); verticalLineTo(10.5f); horizontalLineTo(13.5f); close()
                moveTo(4f, 13.5f); horizontalLineTo(10.5f); verticalLineTo(20f); horizontalLineTo(4f); close()
                moveTo(13.5f, 13.5f); horizontalLineTo(20f); verticalLineTo(20f); horizontalLineTo(13.5f); close()
            }
        }
    }

    val Escape: ImageVector by lazy {
        icon("Escape") {
            path(
                stroke = fill,
                strokeLineWidth = 1.9f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round,
            ) {
                // Broken circle + diagonal-out arrow (ISO 9995 Escape symbol)
                moveTo(12.5f, 5f)
                horizontalLineTo(17.5f)
                quadTo(19.5f, 5f, 19.5f, 7f)
                verticalLineTo(17f)
                quadTo(19.5f, 19f, 17.5f, 19f)
                horizontalLineTo(7.5f)
                quadTo(5.5f, 19f, 5.5f, 17f)
                verticalLineTo(12.5f)
                // Arrow pointing up-left out of the box
                moveTo(13f, 13f); lineTo(5f, 5f)
                moveTo(5f, 10f); verticalLineTo(5f); horizontalLineTo(10f)
            }
        }
    }

    val Return: ImageVector by lazy {
        icon("Return") {
            path(
                stroke = fill,
                strokeLineWidth = 2.1f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round,
            ) {
                // Classic keyboard return arrow (↵)
                moveTo(19f, 7f)
                verticalLineTo(13f)
                horizontalLineTo(5.5f)
                moveTo(9.5f, 9f)
                lineTo(5f, 13f)
                lineTo(9.5f, 17f)
            }
        }
    }

    val Backspace: ImageVector by lazy {
        icon("Backspace") {
            path(
                stroke = fill,
                strokeLineWidth = 1.9f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round,
            ) {
                // Backspace pentagon outline (⌫)
                moveTo(9f, 6f)
                horizontalLineTo(20f)
                quadTo(21.5f, 6f, 21.5f, 7.5f)
                verticalLineTo(16.5f)
                quadTo(21.5f, 18f, 20f, 18f)
                horizontalLineTo(9f)
                lineTo(3f, 12f)
                close()
                // Cross inside
                moveTo(12f, 9.5f); lineTo(17f, 14.5f)
                moveTo(17f, 9.5f); lineTo(12f, 14.5f)
            }
        }
    }

    val VolumeOn: ImageVector by lazy {
        icon("VolumeOn") {
            path(
                stroke = fill,
                strokeLineWidth = 1.9f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round,
            ) {
                moveTo(4f, 9.5f); horizontalLineTo(8f); lineTo(13f, 5.5f); verticalLineTo(18.5f); lineTo(8f, 14.5f); horizontalLineTo(4f); close()
                moveTo(16.5f, 9f); curveTo(18f, 10.5f, 18f, 13.5f, 16.5f, 15f)
                moveTo(19f, 6.5f); curveTo(21.5f, 9.5f, 21.5f, 14.5f, 19f, 17.5f)
            }
        }
    }

    val VolumeOff: ImageVector by lazy {
        icon("VolumeOff") {
            path(
                stroke = fill,
                strokeLineWidth = 1.9f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round,
            ) {
                moveTo(4f, 9.5f); horizontalLineTo(8f); lineTo(13f, 5.5f); verticalLineTo(18.5f); lineTo(8f, 14.5f); horizontalLineTo(4f); close()
                moveTo(16.5f, 9.5f); lineTo(21f, 14.5f)
                moveTo(21f, 9.5f); lineTo(16.5f, 14.5f)
            }
        }
    }

    val ClipboardSend: ImageVector by lazy {
        icon("ClipboardSend") {
            path(
                stroke = fill,
                strokeLineWidth = 1.9f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round,
            ) {
                // Clipboard outline
                moveTo(9f, 4f); horizontalLineTo(15f); verticalLineTo(6.5f); horizontalLineTo(9f); close()
                moveTo(9f, 5.5f); horizontalLineTo(6f); quadTo(4.5f, 5.5f, 4.5f, 7f); verticalLineTo(19f); quadTo(4.5f, 20.5f, 6f, 20.5f); horizontalLineTo(18f); quadTo(19.5f, 20.5f, 19.5f, 19f); verticalLineTo(7f); quadTo(19.5f, 5.5f, 18f, 5.5f); horizontalLineTo(15f)
                // Send up-arrow inside clipboard
                moveTo(12f, 16.5f); verticalLineTo(10.5f)
                moveTo(9.2f, 13f); lineTo(12f, 10f); lineTo(14.8f, 13f)
            }
        }
    }

    val FileUpload: ImageVector by lazy {
        icon("FileUpload") {
            path(
                stroke = fill,
                strokeLineWidth = 1.9f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round,
            ) {
                // Up-arrow + bottom tray
                moveTo(12f, 15.5f); verticalLineTo(4.5f)
                moveTo(7.5f, 9f); lineTo(12f, 4.5f); lineTo(16.5f, 9f)
                moveTo(4.5f, 15.5f); verticalLineTo(18f); quadTo(4.5f, 19.5f, 6f, 19.5f)
                horizontalLineTo(18f); quadTo(19.5f, 19.5f, 19.5f, 18f); verticalLineTo(15.5f)
            }
        }
    }

    val RotateScreen: ImageVector by lazy {
        icon("RotateScreen") {
            path(
                stroke = fill,
                strokeLineWidth = 1.9f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round,
            ) {
                // Tilted phone rectangle + rotation arc
                moveTo(7.5f, 4.5f); lineTo(19.5f, 16.5f); lineTo(16.5f, 19.5f); lineTo(4.5f, 7.5f); close()
                moveTo(15f, 4.5f); curveTo(18.5f, 5.3f, 20.5f, 8f, 20.5f, 11.5f)
                moveTo(17.5f, 3.2f); lineTo(14.5f, 4.4f); lineTo(16.2f, 7.1f)
            }
        }
    }

    val Detach: ImageVector by lazy {
        icon("Detach") {
            path(
                stroke = fill,
                strokeLineWidth = 2.0f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round,
            ) {
                // Exit / detach from session without stopping it
                moveTo(10f, 5f); horizontalLineTo(6f); quadTo(4.5f, 5f, 4.5f, 6.5f); verticalLineTo(17.5f); quadTo(4.5f, 19f, 6f, 19f); horizontalLineTo(10f)
                moveTo(10f, 12f); horizontalLineTo(20f)
                moveTo(16.5f, 8.5f); lineTo(20f, 12f); lineTo(16.5f, 15.5f)
            }
        }
    }

    val StopSession: ImageVector by lazy {
        icon("StopSession") {
            path(
                stroke = fill,
                strokeLineWidth = 2.0f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round,
            ) {
                // Power / terminate session symbol
                moveTo(12f, 3.5f); verticalLineTo(11f)
                moveTo(7.2f, 6.7f)
                curveTo(4.7f, 8.6f, 4f, 12.1f, 5.5f, 15.1f)
                curveTo(7f, 18.2f, 10.6f, 19.8f, 13.9f, 18.8f)
                curveTo(17.4f, 17.8f, 19.5f, 14.3f, 18.8f, 10.7f)
                curveTo(18.4f, 9f, 17.6f, 7.6f, 16.8f, 6.7f)
            }
        }
    }
}
