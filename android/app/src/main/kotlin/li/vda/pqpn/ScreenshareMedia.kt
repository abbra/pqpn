package li.vda.pqpn

import android.graphics.Bitmap
import android.media.AudioAttributes
import android.media.AudioFormat
import android.media.AudioTrack
import android.media.MediaCodec
import android.media.MediaFormat
import android.os.Build
import android.util.Log
import android.view.Surface
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import uniffi.pqpn_android.ScreenshareAudioCodec
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.Executors

internal enum class VideoRenderMode {
    RGBA,
    H264,
}

private const val MAX_FRAME_EDGE = 4096

/**
 * Thread-safe RGBA framebuffer + Android `MediaCodec` H.264 `Surface` decoder
 * for the built-in Android `IronRDP` viewer.
 */
internal class ScreenshareFrameStore(initialWidth: Int, initialHeight: Int) {
    private val lock = Any()
    private val replayExec = Executors.newSingleThreadExecutor { r ->
        Thread(r, "pqpn-ss-h264-replay").apply { isDaemon = true }
    }
    private var bitmap: Bitmap = Bitmap.createBitmap(
        initialWidth.coerceIn(1, MAX_FRAME_EDGE),
        initialHeight.coerceIn(1, MAX_FRAME_EDGE),
        Bitmap.Config.ARGB_8888,
    )
    private var scratchPixels = IntArray(0)
    private var surface: Surface? = null
    private var decoder: MediaCodec? = null
    private var decoderWidth = 0
    private var decoderHeight = 0
    private var ptsUs = 0L
    private val pendingH264 = ArrayDeque<Triple<Int, Int, ByteArray>>()
    private var lastCodecConfig: Triple<Int, Int, ByteArray>? = null
    private var lastIdrFrame: Triple<Int, Int, ByteArray>? = null
    private var closed = false

    private val _dimensions = MutableStateFlow(bitmap.width to bitmap.height)
    val dimensions: StateFlow<Pair<Int, Int>> = _dimensions

    private val _renderMode = MutableStateFlow(VideoRenderMode.RGBA)
    val renderMode: StateFlow<VideoRenderMode> = _renderMode

    private val _frameVersion = MutableStateFlow(0L)
    val frameVersion: StateFlow<Long> = _frameVersion

    fun onResize(width: Int, height: Int) {
        val w = width.coerceIn(1, MAX_FRAME_EDGE)
        val h = height.coerceIn(1, MAX_FRAME_EDGE)
        synchronized(lock) {
            if (closed) return
            if (bitmap.width != w || bitmap.height != h) {
                // Do not call old.recycle(): Compose's RenderThread may still
                // rasterize a queued display list referencing the prior Bitmap.
                bitmap = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888)
            }
            if (decoder != null && (decoderWidth != w || decoderHeight != h)) {
                releaseDecoderLocked()
            }
            _dimensions.value = w to h
            _frameVersion.value = _frameVersion.value + 1
        }
    }

    fun onRgbaRect(x: Int, y: Int, width: Int, height: Int, rgba: ByteArray) {
        if (width <= 0 || height <= 0 || width > MAX_FRAME_EDGE || height > MAX_FRAME_EDGE) return
        val requiredBytes = width.toLong() * height.toLong() * 4L
        if (requiredBytes > rgba.size.toLong()) return
        synchronized(lock) {
            if (closed) return
            val bw = bitmap.width
            val bh = bitmap.height
            if (x < 0 || y < 0 || x >= bw || y >= bh) return
            val clipW = minOf(width, bw - x)
            val clipH = minOf(height, bh - y)
            if (clipW <= 0 || clipH <= 0) return

            val needed = width * height
            if (scratchPixels.size < needed) {
                scratchPixels = IntArray(needed)
            }
            rgbaBytesToArgbInts(rgba, needed, scratchPixels)
            bitmap.setPixels(scratchPixels, 0, width, x, y, clipW, clipH)
            if (_renderMode.value != VideoRenderMode.RGBA) {
                _renderMode.value = VideoRenderMode.RGBA
            }
            _frameVersion.value = _frameVersion.value + 1
        }
    }

    fun onH264Frame(width: Int, height: Int, nalData: ByteArray) {
        if (nalData.isEmpty()) return
        val w = width.coerceIn(16, MAX_FRAME_EDGE)
        val h = height.coerceIn(16, MAX_FRAME_EDGE)
        val hasSps = containsH264Sps(nalData)
        val hasIdr = containsH264Idr(nalData)
        synchronized(lock) {
            if (closed) return
            _dimensions.value = w to h
            if (_renderMode.value != VideoRenderMode.H264) {
                _renderMode.value = VideoRenderMode.H264
            }
            if (hasSps) {
                lastCodecConfig = Triple(w, h, nalData)
            }
            if (hasIdr) {
                lastIdrFrame = Triple(w, h, nalData)
            }
            val s = surface
            if (s == null || !s.isValid) {
                // Keep from the latest keyframe forward until TextureView attaches.
                if (hasIdr && hasSps) {
                    pendingH264.clear()
                } else if (pendingH264.size >= 16) {
                    pendingH264.removeFirst()
                }
                pendingH264.addLast(Triple(w, h, nalData))
                return
            }
            decodeH264Locked(s, w, h, nalData)
        }
    }

    fun attachSurface(newSurface: Surface) {
        synchronized(lock) {
            if (closed) return
            releaseDecoderLocked()
            surface = newSurface
        }
        // Replay cached SPS/PPS + IDR + queued frames off the main UI thread.
        runCatching {
            replayExec.execute {
                synchronized(lock) {
                    if (closed || surface !== newSurface || !newSurface.isValid) return@execute
                    val first = pendingH264.firstOrNull()
                    val firstHasSps = first != null && containsH264Sps(first.third)
                    val firstHasIdr = first != null && containsH264Idr(first.third)
                    val csd = lastCodecConfig
                    val idr = lastIdrFrame
                    if (!firstHasSps && csd != null && newSurface.isValid) {
                        decodeH264Locked(newSurface, csd.first, csd.second, csd.third)
                    }
                    if (!firstHasIdr && idr != null && idr !== csd && newSurface.isValid) {
                        decodeH264Locked(newSurface, idr.first, idr.second, idr.third)
                    }
                    while (pendingH264.isNotEmpty() && surface === newSurface && newSurface.isValid) {
                        val (w, h, nal) = pendingH264.removeFirst()
                        decodeH264Locked(newSurface, w, h, nal)
                    }
                }
            }
        }
    }

    fun detachSurface(expected: Surface? = null) {
        synchronized(lock) {
            if (expected != null && surface !== expected) return
            releaseDecoderLocked()
            surface = null
        }
    }

    /** Run [block] while holding the bitmap lock so Compose draws a consistent frame. */
    fun withBitmap(block: (Bitmap) -> Unit) {
        synchronized(lock) {
            if (!closed && !bitmap.isRecycled) {
                block(bitmap)
            }
        }
    }

    fun close() {
        synchronized(lock) {
            if (closed) return
            closed = true
            pendingH264.clear()
            lastCodecConfig = null
            lastIdrFrame = null
            releaseDecoderLocked()
            surface = null
        }
        replayExec.shutdownNow()
    }

    private fun releaseDecoderLocked() {
        decoder?.let { codec ->
            runCatching { codec.stop() }
            runCatching { codec.release() }
        }
        decoder = null
        decoderWidth = 0
        decoderHeight = 0
    }

    private fun ensureDecoderLocked(target: Surface, w: Int, h: Int): MediaCodec? {
        if (decoder != null && decoderWidth == w && decoderHeight == h) {
            return decoder
        }
        releaseDecoderLocked()
        var created: MediaCodec? = null
        return runCatching {
            val fmt = MediaFormat.createVideoFormat(MediaFormat.MIMETYPE_VIDEO_AVC, w, h).apply {
                setInteger(MediaFormat.KEY_MAX_INPUT_SIZE, maxOf(w * h, 512 * 1024))
                if (Build.VERSION.SDK_INT >= 30) {
                    setInteger(MediaFormat.KEY_LOW_LATENCY, 1)
                }
            }
            val codec = MediaCodec.createDecoderByType(MediaFormat.MIMETYPE_VIDEO_AVC)
            created = codec
            codec.configure(fmt, target, null, 0)
            codec.start()
            codec
        }.onSuccess {
            decoder = it
            decoderWidth = w
            decoderHeight = h
        }.onFailure {
            runCatching { created?.stop() }
            runCatching { created?.release() }
            Log.w("pqpn-ss", "failed to initialize H.264 MediaCodec (${w}x${h})", it)
        }.getOrNull()
    }

    private fun decodeH264Locked(target: Surface, w: Int, h: Int, nalData: ByteArray) {
        val codec = ensureDecoderLocked(target, w, h) ?: return
        runCatching {
            val inIdx = codec.dequeueInputBuffer(15_000)
            if (inIdx >= 0) {
                val buf = codec.getInputBuffer(inIdx)
                if (buf != null && buf.capacity() >= nalData.size) {
                    buf.clear()
                    buf.put(nalData)
                    ptsUs += 33_333L
                    codec.queueInputBuffer(inIdx, 0, nalData.size, ptsUs, 0)
                } else {
                    codec.queueInputBuffer(inIdx, 0, 0, ptsUs, 0)
                }
            }
            val info = MediaCodec.BufferInfo()
            while (true) {
                val outIdx = codec.dequeueOutputBuffer(info, 0)
                when {
                    outIdx >= 0 -> {
                        codec.releaseOutputBuffer(outIdx, true)
                        _frameVersion.value = _frameVersion.value + 1
                    }
                    outIdx == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED -> continue
                    else -> break
                }
            }
        }.onFailure {
            Log.w("pqpn-ss", "H.264 decode error; resetting decoder", it)
            releaseDecoderLocked()
        }
    }
}

/**
 * Low-latency Android `AudioTrack` + `MediaCodec` Opus decoder for remote desktop audio.
 */
internal class ScreenshareAudioPlayer {
    private val lock = Any()
    private var track: AudioTrack? = null
    private var trackRate = 0
    private var trackChannels = 0
    private var opusDecoder: MediaCodec? = null
    private var opusInRate = 0
    private var opusInChannels = 0
    private var opusOutRate = 48_000
    private var opusOutChannels = 2
    private var opusPtsUs = 0L
    private var closed = false

    @Volatile
    var muted: Boolean = false

    fun onAudio(codec: ScreenshareAudioCodec, sampleRate: Int, channels: Int, data: ByteArray) {
        if (muted || data.isEmpty()) return
        val sr = sampleRate.coerceIn(8_000, 96_000)
        val ch = channels.coerceIn(1, 2)
        synchronized(lock) {
            if (closed) return
            when (codec) {
                ScreenshareAudioCodec.PCM -> writePcmLocked(sr, ch, data)
                ScreenshareAudioCodec.OPUS -> decodeOpusLocked(sr, ch, data)
            }
        }
    }

    fun close() {
        synchronized(lock) {
            if (closed) return
            closed = true
            releaseOpusDecoderLocked()
            track?.let { t ->
                runCatching { t.stop() }
                runCatching { t.release() }
            }
            track = null
        }
    }

    private fun releaseOpusDecoderLocked() {
        opusDecoder?.let { dec ->
            runCatching { dec.stop() }
            runCatching { dec.release() }
        }
        opusDecoder = null
        opusInRate = 0
        opusInChannels = 0
    }

    private fun ensureTrackLocked(sampleRate: Int, channels: Int): AudioTrack? {
        if (track != null && trackRate == sampleRate && trackChannels == channels) {
            return track
        }
        track?.let {
            runCatching { it.stop() }
            runCatching { it.release() }
        }
        track = null
        val channelMask = if (channels == 1) AudioFormat.CHANNEL_OUT_MONO else AudioFormat.CHANNEL_OUT_STEREO
        val minBuf = AudioTrack.getMinBufferSize(sampleRate, channelMask, AudioFormat.ENCODING_PCM_16BIT)
            .coerceAtLeast(sampleRate / 10 * channels * 2)
        return runCatching {
            AudioTrack.Builder()
                .setAudioAttributes(
                    AudioAttributes.Builder()
                        .setUsage(AudioAttributes.USAGE_MEDIA)
                        .setContentType(AudioAttributes.CONTENT_TYPE_UNKNOWN)
                        .build(),
                )
                .setAudioFormat(
                    AudioFormat.Builder()
                        .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                        .setSampleRate(sampleRate)
                        .setChannelMask(channelMask)
                        .build(),
                )
                .setBufferSizeInBytes(minBuf)
                .setTransferMode(AudioTrack.MODE_STREAM)
                .build()
                .apply { play() }
        }.onSuccess {
            track = it
            trackRate = sampleRate
            trackChannels = channels
        }.onFailure {
            Log.w("pqpn-ss", "failed to open AudioTrack ($sampleRate Hz, $channels ch)", it)
        }.getOrNull()
    }

    private fun writePcmLocked(sampleRate: Int, channels: Int, pcm: ByteArray) {
        val t = ensureTrackLocked(sampleRate, channels) ?: return
        runCatching { t.write(pcm, 0, pcm.size, AudioTrack.WRITE_NON_BLOCKING) }
    }

    private fun ensureOpusDecoderLocked(sampleRate: Int, channels: Int): MediaCodec? {
        if (opusDecoder != null && opusInRate == sampleRate && opusInChannels == channels) {
            return opusDecoder
        }
        releaseOpusDecoderLocked()
        if (Build.VERSION.SDK_INT < 29) return null
        var created: MediaCodec? = null
        return runCatching {
            val fmt = MediaFormat.createAudioFormat(MediaFormat.MIMETYPE_AUDIO_OPUS, sampleRate, channels)
            // RFC 7845 OpusHead (19 bytes) + 8-byte pre-skip + 8-byte seek pre-roll (Android Opus MediaCodec contract).
            val head = ByteBuffer.allocate(19).order(ByteOrder.LITTLE_ENDIAN).apply {
                put("OpusHead".toByteArray(Charsets.US_ASCII))
                put(1.toByte()) // version
                put(channels.toByte())
                putShort(312.toShort()) // pre-skip
                putInt(sampleRate)
                putShort(0.toShort()) // output gain
                put(0.toByte()) // channel mapping family 0
                flip()
            }
            val preSkipNs = ByteBuffer.allocate(8).order(ByteOrder.nativeOrder()).putLong(6_500_000L).apply { flip() }
            val seekPreRollNs = ByteBuffer.allocate(8).order(ByteOrder.nativeOrder()).putLong(80_000_000L).apply { flip() }
            fmt.setByteBuffer("csd-0", head)
            fmt.setByteBuffer("csd-1", preSkipNs)
            fmt.setByteBuffer("csd-2", seekPreRollNs)
            val codec = MediaCodec.createDecoderByType(MediaFormat.MIMETYPE_AUDIO_OPUS)
            created = codec
            codec.configure(fmt, null, null, 0)
            codec.start()
            codec
        }.onSuccess {
            opusDecoder = it
            opusInRate = sampleRate
            opusInChannels = channels
            opusOutRate = 48_000
            opusOutChannels = channels
        }.onFailure {
            runCatching { created?.stop() }
            runCatching { created?.release() }
            Log.w("pqpn-ss", "failed to initialize Opus MediaCodec", it)
        }.getOrNull()
    }

    private fun decodeOpusLocked(sampleRate: Int, channels: Int, opusPacket: ByteArray) {
        val dec = ensureOpusDecoderLocked(sampleRate, channels) ?: return
        runCatching {
            val inIdx = dec.dequeueInputBuffer(5_000)
            if (inIdx >= 0) {
                val buf = dec.getInputBuffer(inIdx)
                if (buf != null && buf.capacity() >= opusPacket.size) {
                    buf.clear()
                    buf.put(opusPacket)
                    opusPtsUs += 20_000L
                    dec.queueInputBuffer(inIdx, 0, opusPacket.size, opusPtsUs, 0)
                } else {
                    // Always return dequeued buffer so the decoder cannot starve.
                    dec.queueInputBuffer(inIdx, 0, 0, opusPtsUs, 0)
                }
            }
            val info = MediaCodec.BufferInfo()
            while (true) {
                val outIdx = dec.dequeueOutputBuffer(info, 0)
                when {
                    outIdx >= 0 -> {
                        val outBuf = dec.getOutputBuffer(outIdx)
                        if (outBuf != null && info.size > 0) {
                            outBuf.position(info.offset)
                            outBuf.limit(info.offset + info.size)
                            val pcm = ByteArray(info.size)
                            outBuf.get(pcm)
                            writePcmLocked(opusOutRate, opusOutChannels, pcm)
                        }
                        dec.releaseOutputBuffer(outIdx, false)
                    }
                    outIdx == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED -> {
                        val outFmt = dec.outputFormat
                        if (outFmt.containsKey(MediaFormat.KEY_SAMPLE_RATE)) {
                            opusOutRate = outFmt.getInteger(MediaFormat.KEY_SAMPLE_RATE).coerceIn(8_000, 96_000)
                        }
                        if (outFmt.containsKey(MediaFormat.KEY_CHANNEL_COUNT)) {
                            opusOutChannels = outFmt.getInteger(MediaFormat.KEY_CHANNEL_COUNT).coerceIn(1, 2)
                        }
                    }
                    else -> break
                }
            }
        }.onFailure {
            Log.w("pqpn-ss", "Opus decode error; resetting decoder", it)
            releaseOpusDecoderLocked()
        }
    }
}
