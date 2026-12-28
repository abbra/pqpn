package li.vda.pqpn

import android.annotation.SuppressLint
import android.hardware.display.DisplayManager
import android.hardware.display.VirtualDisplay
import android.media.AudioAttributes
import android.media.AudioFormat
import android.media.AudioPlaybackCaptureConfiguration
import android.media.AudioRecord
import android.media.MediaCodec
import android.media.MediaCodecInfo
import android.media.MediaFormat
import android.media.projection.MediaProjection
import android.os.Build
import android.os.Bundle
import android.util.Log
import android.view.Surface
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Hardware/software `MediaCodec` (`video/avc`) screen encoder backed by an
 * Android `MediaProjection` [VirtualDisplay].
 *
 * Caches Annex-B SPS/PPS codec config NALs and prepends them to every IDR
 * keyframe so newly connected remote viewers decode immediately.
 */
internal class AndroidScreenCapturer(
    private val projection: MediaProjection,
    val width: Int,
    val height: Int,
    private val densityDpi: Int,
    private val onH264Frame: (width: Int, height: Int, annexB: ByteArray) -> Unit,
) {
    private val running = AtomicBoolean(false)
    @Volatile private var encoder: MediaCodec? = null
    @Volatile private var inputSurface: Surface? = null
    @Volatile private var virtualDisplay: VirtualDisplay? = null
    @Volatile private var drainThread: Thread? = null
    @Volatile private var codecConfig: ByteArray? = null

    fun start() {
        if (!running.compareAndSet(false, true)) return
        var codec: MediaCodec? = null
        var surface: Surface? = null
        var vd: VirtualDisplay? = null
        try {
            val enc = MediaCodec.createEncoderByType(MediaFormat.MIMETYPE_VIDEO_AVC)
            codec = enc
            val fmt = MediaFormat.createVideoFormat(MediaFormat.MIMETYPE_VIDEO_AVC, width, height).apply {
                setInteger(MediaFormat.KEY_COLOR_FORMAT, MediaCodecInfo.CodecCapabilities.COLOR_FormatSurface)
                setInteger(MediaFormat.KEY_BIT_RATE, 2_500_000)
                setInteger(MediaFormat.KEY_FRAME_RATE, 20)
                setInteger(MediaFormat.KEY_I_FRAME_INTERVAL, 1)
            }
            enc.configure(fmt, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE)
            val surf = enc.createInputSurface()
            surface = surf
            enc.start()

            val display = projection.createVirtualDisplay(
                "pqpn-screenshare",
                width,
                height,
                densityDpi.coerceIn(120, 640),
                DisplayManager.VIRTUAL_DISPLAY_FLAG_AUTO_MIRROR,
                surf,
                null,
                null,
            )
            vd = display
            encoder = enc
            inputSurface = surf
            virtualDisplay = display

            val t = Thread({ drainLoop(enc, surf) }, "pqpn-host-h264").apply {
                isDaemon = true
                start()
            }
            drainThread = t
        } catch (e: Exception) {
            runCatching { vd?.release() }
            runCatching { codec?.stop() }
            runCatching { codec?.release() }
            runCatching { surface?.release() }
            encoder = null
            inputSurface = null
            virtualDisplay = null
            running.set(false)
            throw e
        }
    }

    /** Ask the H.264 encoder to emit an IDR keyframe immediately for a new viewer. */
    fun requestSyncFrame() {
        if (!running.get()) return
        val codec = encoder ?: return
        runCatching {
            val params = Bundle().apply {
                putInt(MediaCodec.PARAMETER_KEY_REQUEST_SYNC_FRAME, 0)
            }
            codec.setParameters(params)
        }
    }

    fun stop() {
        if (!running.compareAndSet(true, false)) return
        // Release the VirtualDisplay and signal the drain thread; drainLoop
        // owns MediaCodec/Surface teardown in its finally block so native
        // buffers are never released concurrently with dequeueOutputBuffer().
        runCatching { virtualDisplay?.release() }
        virtualDisplay = null
        drainThread?.interrupt()
        drainThread = null
        codecConfig = null
    }

    private fun drainLoop(codec: MediaCodec, surface: Surface) {
        val info = MediaCodec.BufferInfo()
        try {
            while (running.get()) {
                val idx = try {
                    codec.dequeueOutputBuffer(info, 25_000)
                } catch (e: Exception) {
                    if (running.get()) Log.w("pqpn-ss-host", "H.264 encoder dequeue failed", e)
                    break
                }
                if (idx < 0) continue
                try {
                    val buf = codec.getOutputBuffer(idx)
                    if (buf != null && info.size > 0) {
                        buf.position(info.offset)
                        buf.limit(info.offset + info.size)
                        val chunk = ByteArray(info.size)
                        buf.get(chunk)
                        val isConfig = (info.flags and MediaCodec.BUFFER_FLAG_CODEC_CONFIG) != 0
                        val isKey = (info.flags and MediaCodec.BUFFER_FLAG_KEY_FRAME) != 0
                        if (isConfig) {
                            codecConfig = chunk
                        } else if (isKey) {
                            val csd = codecConfig
                            val payload = if (csd != null && !startsWithSps(chunk)) csd + chunk else chunk
                            onH264Frame(width, height, payload)
                        } else {
                            onH264Frame(width, height, chunk)
                        }
                    }
                } finally {
                    runCatching { codec.releaseOutputBuffer(idx, false) }
                }
            }
        } finally {
            if (encoder === codec) encoder = null
            if (inputSurface === surface) inputSurface = null
            runCatching { codec.stop() }
            runCatching { codec.release() }
            runCatching { surface.release() }
        }
    }

    private fun startsWithSps(data: ByteArray): Boolean {
        if (data.size < 5) return false
        val headerIdx = when {
            data[0] == 0.toByte() && data[1] == 0.toByte() && data[2] == 1.toByte() -> 3
            data[0] == 0.toByte() && data[1] == 0.toByte() && data[2] == 0.toByte() && data[3] == 1.toByte() -> 4
            else -> return false
        }
        return (data[headerIdx].toInt() and 0x1F) == 7
    }
}

/**
 * Optional Android 10+ (API 29+) internal playback audio capturer backed by the
 * same [MediaProjection] token. Streams 48 kHz stereo 16-bit PCM frames.
 */
internal class AndroidAudioCapturer(
    private val projection: MediaProjection,
    private val onPcmChunk: (sampleRate: Int, channels: Int, pcm: ByteArray) -> Unit,
) {
    private val running = AtomicBoolean(false)
    @Volatile private var recorder: AudioRecord? = null
    @Volatile private var readThread: Thread? = null

    @SuppressLint("MissingPermission")
    fun start(): Boolean {
        if (Build.VERSION.SDK_INT < 29) return false
        if (!running.compareAndSet(false, true)) return true
        val sampleRate = 48_000
        val channels = 2
        val minBuf = AudioRecord.getMinBufferSize(
            sampleRate,
            AudioFormat.CHANNEL_IN_STEREO,
            AudioFormat.ENCODING_PCM_16BIT,
        ).coerceAtLeast(sampleRate / 25 * channels * 2)

        var created: AudioRecord? = null
        return runCatching {
            val playbackCfg = AudioPlaybackCaptureConfiguration.Builder(projection)
                .addMatchingUsage(AudioAttributes.USAGE_MEDIA)
                .addMatchingUsage(AudioAttributes.USAGE_GAME)
                .addMatchingUsage(AudioAttributes.USAGE_UNKNOWN)
                .build()
            val fmt = AudioFormat.Builder()
                .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                .setSampleRate(sampleRate)
                .setChannelMask(AudioFormat.CHANNEL_IN_STEREO)
                .build()
            val ar = AudioRecord.Builder()
                .setAudioFormat(fmt)
                .setBufferSizeInBytes(minBuf * 2)
                .setAudioPlaybackCaptureConfig(playbackCfg)
                .build()
            created = ar
            if (ar.state != AudioRecord.STATE_INITIALIZED) {
                error("AudioRecord failed to initialize")
            }
            ar.startRecording()
            recorder = ar
            readThread = Thread({ readLoop(ar, sampleRate, channels) }, "pqpn-host-audio").apply {
                isDaemon = true
                start()
            }
            true
        }.onFailure {
            runCatching { created?.stop() }
            runCatching { created?.release() }
            recorder = null
            running.set(false)
            Log.w("pqpn-ss-host", "AudioPlaybackCapture unavailable", it)
        }.getOrDefault(false)
    }

    fun stop() {
        if (!running.compareAndSet(true, false)) return
        // Stopping AudioRecord unblocks readLoop(), which owns ar.release() in
        // its finally block so native AudioRecord isn't freed mid-read.
        runCatching { recorder?.stop() }
        readThread?.interrupt()
        readThread = null
    }

    private fun readLoop(ar: AudioRecord, sampleRate: Int, channels: Int) {
        // 20 ms chunks at 48 kHz stereo 16-bit PCM = 3840 bytes.
        val buf = ByteArray(3840)
        try {
            while (running.get()) {
                val n = runCatching { ar.read(buf, 0, buf.size) }.getOrDefault(-1)
                if (n > 0) {
                    onPcmChunk(sampleRate, channels, buf.copyOf(n))
                } else if (n < 0) {
                    break
                }
            }
        } finally {
            if (recorder === ar) recorder = null
            runCatching { ar.stop() }
            runCatching { ar.release() }
        }
    }
}
