package li.vda.pqpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ScreenshareInputTest {
    @Test
    fun aspectFitCentersLandscapeRemoteInsidePortraitView() {
        val rect = computeAspectFit(viewW = 1080f, viewH = 1920f, remoteW = 1280, remoteH = 720)
        assertEquals(0f, rect.left, 0.01f)
        assertEquals(1080f, rect.width, 0.01f)
        assertEquals(607.5f, rect.height, 0.01f)
        assertEquals((1920f - 607.5f) / 2f, rect.top, 0.01f)
    }

    @Test
    fun mapViewToRemoteClampsLetterboxAndMapsCorners() {
        // 1080x1920 portrait view hosting 1280x720 desktop => top = 656.25, bottom = 1263.75
        assertEquals(0 to 0, mapViewToRemote(0f, 100f, 1080f, 1920f, 1280, 720))
        assertEquals(1279 to 719, mapViewToRemote(1080f, 1800f, 1080f, 1920f, 1280, 720))
        val center = mapViewToRemote(540f, 960f, 1080f, 1920f, 1280, 720)
        assertEquals(640 to 360, center)
        assertNull(mapViewToRemote(10f, 10f, 0f, 1920f, 1280, 720))
    }

    @Test
    fun clampResizeDimsProducesEvenBoundedDimensions() {
        assertEquals(320 to 240, clampResizeDims(101, 55))
        assertEquals(1920 to 1200, clampResizeDims(4095, 2161))
        assertEquals(1280 to 720, clampResizeDims(1281, 721))
    }

    @Test
    fun rgbaBytesToArgbIntsConvertsPixelOrder() {
        val rgba = byteArrayOf(
            0x11, 0x22, 0x33, 0xFF.toByte(),
            0xAA.toByte(), 0xBB.toByte(), 0xCC.toByte(), 0x80.toByte(),
        )
        val out = IntArray(2)
        rgbaBytesToArgbInts(rgba, 2, out)
        assertEquals(0xFF112233.toInt(), out[0])
        assertEquals(0x80AABBCC.toInt(), out[1])
    }

    @Test
    fun containsH264KeyframeDetectsSpsAndIdrInAnnexB() {
        // 4-byte start code + SPS (NAL 7)
        val sps = byteArrayOf(0, 0, 0, 1, 0x67, 0x42)
        assertTrue(containsH264Sps(sps))
        assertFalse(containsH264Idr(sps))
        assertTrue(containsH264Keyframe(sps))
        // 3-byte start code + IDR (NAL 5)
        val idr = byteArrayOf(0, 0, 1, 0x65, 0x88.toByte())
        assertFalse(containsH264Sps(idr))
        assertTrue(containsH264Idr(idr))
        assertTrue(containsH264Keyframe(idr))
        // Non-IDR P-slice (NAL 1) only
        assertFalse(containsH264Keyframe(byteArrayOf(0, 0, 0, 1, 0x41, 0x9A.toByte())))
    }

    @Test
    fun charAndAndroidKeyMappingsProduceSet1Scancodes() {
        assertEquals(RdpKeyStroke(0x1Eu, extended = false, shift = false), charToRdpKeyStroke('a'))
        assertEquals(RdpKeyStroke(0x1Eu, extended = false, shift = true), charToRdpKeyStroke('A'))
        assertEquals(RdpKeyStroke(0x03u, extended = false, shift = true), charToRdpKeyStroke('@'))
        assertEquals(0x1Cu.toUByte() to false, androidKeyCodeToRdpScancode(66)) // ENTER
        assertEquals(0x5Bu.toUByte() to true, androidKeyCodeToRdpScancode(117)) // META_LEFT
        assertEquals(0x48u.toUByte() to true, androidKeyCodeToRdpScancode(19)) // DPAD_UP
        assertNull(androidKeyCodeToRdpScancode(9999))
    }

    @Test
    fun diffTypedTextHandlesAppendDeleteAndImeReplacement() {
        assertEquals(0 to "uname", diffTypedText("", "uname"))
        assertEquals(0 to " -a", diffTypedText("uname", "uname -a"))
        assertEquals(2 to "", diffTypedText("uname", "una"))
        // IME composing replacement ("unam" -> "uname")
        assertEquals(0 to "e", diffTypedText("unam", "uname"))
        // IME mid-word correction ("teh" -> "the")
        assertEquals(2 to "he", diffTypedText("teh", "the"))
        assertEquals(0 to "", diffTypedText("same", "same"))
    }
}
