"""Shared GStreamer H.264 (AVC420) video decoder and Opus/PCM audio player.

Used by both the GTK4 (`gtk_viewer.py`) and PyQt6 (`qt_viewer.py`) integrated
IronRDP viewer windows so video decoding and audio playback stay identical
across GNOME and KDE Plasma.
"""

from __future__ import annotations

import os
import sys
import threading
from pathlib import Path
from typing import Callable

try:
    import gi

    gi.require_version("Gst", "1.0")
    from gi.repository import Gst  # noqa: E402

    Gst.init(None)
    HAS_GST = True
except Exception:
    Gst = None  # type: ignore[assignment]
    HAS_GST = False

from . import viewer_proto as vp  # noqa: E402


def h264_decoder_pipelines(
    *, allow_hw: bool | None = None, platform: str | None = None
) -> list[str]:
    """Return candidate GStreamer H.264 -> RGBA pipelines (HW decode first when available).

    Probes Apple VideoToolbox (`vtdec`) on macOS (`darwin`) and VA-API
    (`vah264dec`) on Linux before falling back to software `openh264dec`.
    """
    plat = (platform or sys.platform).lower()
    hw_element = "vtdec" if plat.startswith("darwin") else "vah264dec"
    if allow_hw is None:
        hw_env = os.environ.get("PQPN_HW_DECODE", "1").strip().lower()
        hw_dev_ok = plat.startswith("darwin") or Path("/dev/dri/renderD128").exists()
        allow_hw = (
            hw_env not in ("0", "false", "no")
            and hw_dev_ok
            and HAS_GST
            and Gst.ElementFactory.find(hw_element) is not None
        )
    sw = (
        "appsrc name=src is-live=true format=time do-timestamp=true "
        "caps=video/x-h264,stream-format=byte-stream,alignment=au "
        "! h264parse ! openh264dec ! videoconvert "
        "! video/x-raw,format=RGBA "
        "! appsink name=sink emit-signals=true max-buffers=2 drop=true sync=false"
    )
    if allow_hw:
        hw = (
            "appsrc name=src is-live=true format=time do-timestamp=true "
            "caps=video/x-h264,stream-format=byte-stream,alignment=au "
            f"! h264parse ! {hw_element} ! videoconvert "
            "! video/x-raw,format=RGBA "
            "! appsink name=sink emit-signals=true max-buffers=2 drop=true sync=false"
        )
        return [hw, sw]
    return [sw]


class H264Decoder:
    """In-process GStreamer Annex-B H.264 -> RGBA decoder (VA-API/VideoToolbox with OpenH264 fallback)."""

    def __init__(self, on_rgba_frame: Callable[[int, int, bytes], None]) -> None:
        self._on_rgba = on_rgba_frame
        self._lock = threading.Lock()
        self._closed = False
        self._pipeline = None
        self._appsrc = None
        self._bus = None
        self._pipelines = h264_decoder_pipelines() if HAS_GST else []
        self._pipe_idx = -1
        if not HAS_GST:
            return
        with self._lock:
            self._start_next_pipeline_locked(0)

    def _start_next_pipeline_locked(self, start_idx: int) -> bool:
        if self._pipeline is not None:
            try:
                self._pipeline.set_state(Gst.State.NULL)
            except Exception:
                pass
            self._pipeline = None
            self._appsrc = None
            self._bus = None
        last_exc: Exception | None = None
        for idx in range(start_idx, len(self._pipelines)):
            desc = self._pipelines[idx]
            try:
                pipe = Gst.parse_launch(desc)
                appsrc = pipe.get_by_name("src")
                appsink = pipe.get_by_name("sink")
                appsink.connect("new-sample", self._on_sample)
                ret = pipe.set_state(Gst.State.PLAYING)
                if ret == Gst.StateChangeReturn.FAILURE:
                    pipe.set_state(Gst.State.NULL)
                    continue
                self._pipeline = pipe
                self._appsrc = appsrc
                self._bus = pipe.get_bus()
                self._pipe_idx = idx
                return True
            except Exception as exc:
                last_exc = exc
        if last_exc is not None:
            sys.stderr.write(f"pqpn-viewer: H.264 GStreamer init failed: {last_exc}\n")
        return False

    def push(self, nal_data: bytes) -> None:
        if not nal_data:
            return
        with self._lock:
            if self._closed or self._appsrc is None:
                return
            # Check for async GStreamer pipeline errors (e.g. broken HW decoder) and
            # fall back to software openh264dec if another candidate pipeline exists.
            if self._bus is not None:
                err_msg = self._bus.pop_filtered(Gst.MessageType.ERROR)
                if err_msg is not None and self._pipe_idx + 1 < len(self._pipelines):
                    err, _dbg = err_msg.parse_error()
                    sys.stderr.write(
                        f"pqpn-viewer: H.264 decoder error ({err}); falling back to software openh264dec\n"
                    )
                    if not self._start_next_pipeline_locked(self._pipe_idx + 1):
                        return
            if self._appsrc is None:
                return
            buf = Gst.Buffer.new_wrapped(nal_data)
            ret = self._appsrc.emit("push-buffer", buf)
            if (
                ret != Gst.FlowReturn.OK
                and self._pipe_idx + 1 < len(self._pipelines)
            ):
                sys.stderr.write(
                    f"pqpn-viewer: H.264 appsrc flow {ret}; falling back to software openh264dec\n"
                )
                if self._start_next_pipeline_locked(self._pipe_idx + 1) and self._appsrc is not None:
                    self._appsrc.emit("push-buffer", Gst.Buffer.new_wrapped(nal_data))

    def _on_sample(self, sink):
        if self._closed:
            return Gst.FlowReturn.FLUSHING
        sample = sink.emit("pull-sample")
        if sample is None:
            return Gst.FlowReturn.OK
        caps = sample.get_caps()
        if caps is None or caps.get_size() == 0:
            return Gst.FlowReturn.OK
        st = caps.get_structure(0)
        ok_w, width = st.get_int("width")
        ok_h, height = st.get_int("height")
        buf = sample.get_buffer()
        if not ok_w or not ok_h or buf is None:
            return Gst.FlowReturn.OK
        ok, mapinfo = buf.map(Gst.MapFlags.READ)
        if ok:
            try:
                data = bytes(mapinfo.data)
            finally:
                buf.unmap(mapinfo)
            if not self._closed:
                self._on_rgba(width, height, data)
        return Gst.FlowReturn.OK

    def close(self) -> None:
        with self._lock:
            self._closed = True
            pipe = self._pipeline
            self._pipeline = None
            self._appsrc = None
            self._bus = None
        if pipe is not None:
            pipe.set_state(Gst.State.NULL)


class AudioPlayer:
    """In-process GStreamer Opus / PCM audio player."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._closed = False
        self._pipeline = None
        self._appsrc = None
        self._key: tuple[int, int, int] | None = None
        self.muted = False

    def _close_locked(self) -> None:
        if self._pipeline is not None:
            self._pipeline.set_state(Gst.State.NULL)
            self._pipeline = None
            self._appsrc = None
            self._key = None

    def _ensure_pipeline_locked(self, codec: int, sample_rate: int, channels: int) -> None:
        if not (1 <= sample_rate <= 192_000 and 1 <= channels <= 8):
            return
        key = (codec, sample_rate, channels)
        if self._key == key and self._appsrc is not None:
            return
        self._close_locked()
        if not HAS_GST or self._closed:
            return
        sink = "pulsesink buffer-time=80000 latency-time=20000"
        if codec == vp.AUDIO_CODEC_OPUS:
            desc = (
                f"appsrc name=src is-live=true format=time do-timestamp=true "
                f"caps=audio/x-opus,channel-mapping-family=0,rate={sample_rate},channels={channels} "
                f"! opusparse ! opusdec ! audioconvert ! audioresample ! {sink}"
            )
            fallback = (
                f"appsrc name=src is-live=true format=time do-timestamp=true "
                f"caps=audio/x-opus,channel-mapping-family=0,rate={sample_rate},channels={channels} "
                f"! opusparse ! opusdec ! audioconvert ! audioresample ! autoaudiosink"
            )
        else:
            desc = (
                f"appsrc name=src is-live=true format=time do-timestamp=true "
                f"caps=audio/x-raw,format=S16LE,layout=interleaved,rate={sample_rate},channels={channels} "
                f"! audioconvert ! audioresample ! {sink}"
            )
            fallback = (
                f"appsrc name=src is-live=true format=time do-timestamp=true "
                f"caps=audio/x-raw,format=S16LE,layout=interleaved,rate={sample_rate},channels={channels} "
                f"! audioconvert ! audioresample ! autoaudiosink"
            )
        for pipeline_desc in (desc, fallback):
            try:
                pipe = Gst.parse_launch(pipeline_desc)
                appsrc = pipe.get_by_name("src")
                ret = pipe.set_state(Gst.State.PLAYING)
                if ret == Gst.StateChangeReturn.FAILURE:
                    pipe.set_state(Gst.State.NULL)
                    continue
                self._pipeline = pipe
                self._appsrc = appsrc
                self._key = key
                return
            except Exception:
                continue

    def push(self, codec: int, sample_rate: int, channels: int, data: bytes) -> None:
        if self.muted or not data:
            return
        with self._lock:
            if self._closed:
                return
            self._ensure_pipeline_locked(codec, sample_rate, channels)
            if self._appsrc is None:
                return
            buf = Gst.Buffer.new_wrapped(data)
            self._appsrc.emit("push-buffer", buf)

    def close(self) -> None:
        with self._lock:
            self._closed = True
            self._close_locked()
