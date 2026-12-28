"""Integrated PyQt6 + GStreamer IronRDP viewer for PQPN (KDE Plasma / Qt6).

Connects directly to `pqpn screenshare connect|attach --viewer pipe` over
anonymous OS stdin/stdout pipes (zero loopback TCP port, zero external FreeRDP,
100% post-quantum E2E `pqpn/v1`):
- Renders both uncompressed RGBA rects and `MS-RDPEGFX` `AVC420` H.264 frames
  (decoded via shared GStreamer `H264Decoder`) onto a native `QWidget` canvas.
- Plays 48 kHz Opus (`AUDIO_PLAYBACK_DVC`) and PCM (`rdpsnd`) audio via shared
  GStreamer `AudioPlayer`.
- Forwards keyboard scancodes, absolute mouse motion, mouse buttons, scroll
  wheel, and debounced window resize requests back over the binary pipe.
"""

from __future__ import annotations

import os
import subprocess
import sys
import threading
from typing import BinaryIO, Callable

from PyQt6.QtCore import QEvent, QObject, QRectF, Qt, QTimer, pyqtSignal
from PyQt6.QtGui import QColor, QImage, QKeyEvent, QMouseEvent, QPainter, QPaintEvent, QWheelEvent
from PyQt6.QtWidgets import (
    QApplication,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QStackedWidget,
    QToolBar,
    QVBoxLayout,
    QWidget,
)

from . import viewer_proto as vp
from .viewer_media import AudioPlayer, H264Decoder

_QT_BUTTON_MAP = {
    Qt.MouseButton.LeftButton: 1,
    Qt.MouseButton.MiddleButton: 2,
    Qt.MouseButton.RightButton: 3,
    Qt.MouseButton.BackButton: 4,
    Qt.MouseButton.ForwardButton: 5,
}


class _ViewerSignals(QObject):
    """Thread-safe signal bridge from background reader/decoder threads to Qt UI."""

    ui_event = pyqtSignal(dict)
    h264_ready = pyqtSignal()
    disconnected = pyqtSignal(str)


class _DesktopCanvas(QWidget):
    """Aspect-preserving live RGBA remote desktop surface with input capture."""

    def __init__(
        self,
        on_cmd: Callable[[bytes], None],
        is_view_only: Callable[[], bool],
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._on_cmd = on_cmd
        self._is_view_only = is_view_only
        self._desk_w = 1280
        self._desk_h = 720
        self._image: QImage | None = None
        self._image_buf: bytes | None = None

        self.setMouseTracking(True)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setAttribute(Qt.WidgetAttribute.WA_OpaquePaintEvent, True)

        self._resize_timer = QTimer(self)
        self._resize_timer.setSingleShot(True)
        self._resize_timer.setInterval(300)
        self._resize_timer.timeout.connect(self._emit_resize_req)

    def set_frame(self, width: int, height: int, rgba: bytes) -> None:
        self._desk_w = max(1, width)
        self._desk_h = max(1, height)
        # Keep backing bytes alive for the lifetime of QImage.
        self._image_buf = rgba
        self._image = QImage(rgba, width, height, width * 4, QImage.Format.Format_RGBA8888)
        self.update()

    def map_coords(self, wx: float, wy: float) -> tuple[int, int]:
        alloc_w = max(1, self.width())
        alloc_h = max(1, self.height())
        scale = min(alloc_w / max(1, self._desk_w), alloc_h / max(1, self._desk_h))
        disp_w = self._desk_w * scale
        disp_h = self._desk_h * scale
        off_x = (alloc_w - disp_w) / 2.0
        off_y = (alloc_h - disp_h) / 2.0
        rx = int(round((wx - off_x) / scale)) if scale > 0 else 0
        ry = int(round((wy - off_y) / scale)) if scale > 0 else 0
        return (
            max(0, min(self._desk_w - 1, rx)),
            max(0, min(self._desk_h - 1, ry)),
        )

    def paintEvent(self, _event: QPaintEvent) -> None:
        painter = QPainter(self)
        painter.fillRect(self.rect(), QColor(0, 0, 0))
        if self._image is None:
            return
        alloc_w = max(1, self.width())
        alloc_h = max(1, self.height())
        scale = min(alloc_w / max(1, self._desk_w), alloc_h / max(1, self._desk_h))
        disp_w = self._desk_w * scale
        disp_h = self._desk_h * scale
        off_x = (alloc_w - disp_w) / 2.0
        off_y = (alloc_h - disp_h) / 2.0
        painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform, True)
        painter.drawImage(QRectF(off_x, off_y, disp_w, disp_h), self._image)

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        if not self._is_view_only() and self.width() >= 320 and self.height() >= 240:
            self._resize_timer.start()

    def _emit_resize_req(self) -> None:
        if self._is_view_only():
            return
        w = max(320, min(3840, self.width() & ~1))
        h = max(240, min(2160, self.height() & ~1))
        if (w, h) != (self._desk_w, self._desk_h):
            self._on_cmd(vp.encode_resize_req(w, h))

    def mouseMoveEvent(self, event: QMouseEvent) -> None:
        if self._is_view_only():
            return
        pos = event.position()
        rx, ry = self.map_coords(pos.x(), pos.y())
        self._on_cmd(vp.encode_mouse_move(rx, ry))

    def mousePressEvent(self, event: QMouseEvent) -> None:
        self.setFocus()
        if self._is_view_only():
            return
        pos = event.position()
        rx, ry = self.map_coords(pos.x(), pos.y())
        self._on_cmd(vp.encode_mouse_move(rx, ry))
        btn = _QT_BUTTON_MAP.get(event.button())
        if btn is not None:
            self._on_cmd(vp.encode_mouse_button(btn, True))

    def mouseReleaseEvent(self, event: QMouseEvent) -> None:
        if self._is_view_only():
            return
        pos = event.position()
        rx, ry = self.map_coords(pos.x(), pos.y())
        self._on_cmd(vp.encode_mouse_move(rx, ry))
        btn = _QT_BUTTON_MAP.get(event.button())
        if btn is not None:
            self._on_cmd(vp.encode_mouse_button(btn, False))

    def wheelEvent(self, event: QWheelEvent) -> None:
        if self._is_view_only():
            return
        delta = event.angleDelta()
        if delta.y():
            step = 1 if delta.y() > 0 else -1
            self._on_cmd(vp.encode_wheel(False, step))
        if delta.x():
            step = 1 if delta.x() > 0 else -1
            self._on_cmd(vp.encode_wheel(True, step))

    def event(self, event: QEvent) -> bool:
        # Intercept Tab / Shift+Tab before Qt focus navigation steals them from the remote desktop.
        if event.type() in (QEvent.Type.KeyPress, QEvent.Type.KeyRelease) and isinstance(
            event, QKeyEvent
        ):
            if event.key() in (Qt.Key.Key_Tab, Qt.Key.Key_Backtab):
                if event.type() == QEvent.Type.KeyPress:
                    self.keyPressEvent(event)
                else:
                    self.keyReleaseEvent(event)
                event.accept()
                return True
        return super().event(event)

    def keyPressEvent(self, event: QKeyEvent) -> None:
        if self._is_view_only():
            return
        mapped = vp.qt_key_event_to_rdp_scancode(
            int(event.nativeScanCode()), int(event.nativeVirtualKey())
        )
        if mapped is not None:
            code, ext = mapped
            self._on_cmd(vp.encode_key(code, ext, True))

    def keyReleaseEvent(self, event: QKeyEvent) -> None:
        if self._is_view_only():
            return
        mapped = vp.qt_key_event_to_rdp_scancode(
            int(event.nativeScanCode()), int(event.nativeVirtualKey())
        )
        if mapped is not None:
            code, ext = mapped
            self._on_cmd(vp.encode_key(code, ext, False))


class QtScreenshareWindow(QMainWindow):
    """Native PyQt6 window displaying a live PQPN IronRDP session."""

    closed_window = pyqtSignal(object)

    def __init__(
        self,
        *,
        cmd: list[str] | None = None,
        read_stream: BinaryIO | None = None,
        write_stream: BinaryIO | None = None,
        title_hint: str = "PQPN Remote Desktop",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle(title_hint)
        self.resize(1280, 768)

        self._proc: subprocess.Popen[bytes] | None = None
        self._read_stream: BinaryIO | None = read_stream
        self._write_stream: BinaryIO | None = write_stream
        self._write_lock = threading.Lock()
        self._closed = False

        self._desk_w = 1280
        self._desk_h = 720
        self._fb = bytearray(self._desk_w * self._desk_h * 4)
        self._paint_pending = False
        self._latest_h264_rgba: tuple[int, int, bytes] | None = None
        self._h264_lock = threading.Lock()
        self._first_frame_shown = False
        self._view_only = False
        self._clipboard_policy = "disabled"
        self._file_transfer_policy = "disabled"
        self._next_transfer_id = 1
        self._offer_queue: list[tuple[int, str, int, str]] = []
        self._active_offer_tid: int | None = None
        self._active_offer_box: QMessageBox | None = None
        self._last_remote_clip = ""
        self._last_sent_clip = ""
        self._qt_clipboard = QApplication.clipboard()
        if self._qt_clipboard is not None:
            self._qt_clipboard.dataChanged.connect(self._on_local_clipboard_changed)

        self._signals = _ViewerSignals(self)
        self._signals.ui_event.connect(self._handle_ui_event)
        self._signals.h264_ready.connect(self._flush_h264_frame)
        self._signals.disconnected.connect(self._on_disconnected)

        self._h264_dec = H264Decoder(self._on_h264_decoded)
        self._audio = AudioPlayer()

        # Toolbar header
        bar = QToolBar("Session", self)
        bar.setMovable(False)
        self.addToolBar(bar)

        header_box = QWidget(bar)
        hbox = QHBoxLayout(header_box)
        hbox.setContentsMargins(8, 2, 8, 2)
        title_col = QVBoxLayout()
        title_col.setSpacing(0)
        self._title_lbl = QLabel(title_hint)
        self._title_lbl.setTextFormat(Qt.TextFormat.PlainText)
        self._title_lbl.setStyleSheet("font-weight: 600;")
        self._subtitle_lbl = QLabel("Post-Quantum E2E IronRDP · Connecting…")
        self._subtitle_lbl.setTextFormat(Qt.TextFormat.PlainText)
        self._subtitle_lbl.setStyleSheet("color: palette(placeholder-text); font-size: 11px;")
        title_col.addWidget(self._title_lbl)
        title_col.addWidget(self._subtitle_lbl)
        hbox.addLayout(title_col, 1)

        self._send_file_btn = QPushButton("Send file")
        self._send_file_btn.setVisible(False)
        self._send_file_btn.clicked.connect(self._on_send_file_clicked)
        hbox.addWidget(self._send_file_btn)

        self._mute_btn = QPushButton("Mute")
        self._mute_btn.setCheckable(True)
        self._mute_btn.toggled.connect(self._on_mute_toggled)
        hbox.addWidget(self._mute_btn)

        self._fs_btn = QPushButton("Fullscreen")
        self._fs_btn.clicked.connect(self._on_fullscreen_clicked)
        hbox.addWidget(self._fs_btn)

        disc_btn = QPushButton("Disconnect")
        disc_btn.clicked.connect(self.close)
        hbox.addWidget(disc_btn)
        bar.addWidget(header_box)

        # Stacked content: connecting status vs live desktop canvas
        self._stack = QStackedWidget(self)
        status_page = QWidget(self._stack)
        slay = QVBoxLayout(status_page)
        slay.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._status_label = QLabel("Establishing post-quantum E2E IronRDP session…")
        self._status_label.setTextFormat(Qt.TextFormat.PlainText)
        self._status_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        slay.addWidget(self._status_label)
        self._stack.addWidget(status_page)

        self._canvas = _DesktopCanvas(self._send_cmd, lambda: self._view_only, self._stack)
        self._stack.addWidget(self._canvas)
        self._stack.setCurrentIndex(0)
        self.setCentralWidget(self._stack)

        if cmd is not None:
            self._start_subprocess(cmd)
        if self._read_stream is not None:
            threading.Thread(target=self._reader_loop, daemon=True).start()

    def _start_subprocess(self, cmd: list[str]) -> None:
        try:
            self._proc = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                bufsize=0,
            )
            self._read_stream = self._proc.stdout
            self._write_stream = self._proc.stdin
            threading.Thread(target=self._stderr_logger, daemon=True).start()
        except OSError as exc:
            self._status_label.setText(f"Failed to start PQPN viewer: {exc}")

    def _stderr_logger(self) -> None:
        if self._proc is None or self._proc.stderr is None:
            return
        for raw_line in self._proc.stderr:
            line = raw_line.decode("utf-8", errors="replace").strip()
            if line:
                sys.stderr.write(f"[pqpn-pipe] {line}\n")

    def _send_cmd(self, payload: bytes) -> None:
        if self._closed or self._write_stream is None:
            return
        with self._write_lock:
            try:
                self._write_stream.write(payload)
                self._write_stream.flush()
            except OSError:
                pass

    def _on_send_file_clicked(self) -> None:
        if self._file_transfer_policy not in ("to-host", "bidirectional"):
            return
        path, _ = QFileDialog.getOpenFileName(self, "Send file to remote host")
        if not path:
            return
        tid = self._next_transfer_id
        self._next_transfer_id += 1
        self._subtitle_lbl.setText(f"Uploading {os.path.basename(path)}…")
        self._send_cmd(vp.encode_file_send(tid, path))

    def _present_next_offer(self) -> None:
        if self._closed or self._active_offer_box is not None or not self._offer_queue:
            return
        tid, name, size, dest_dir = self._offer_queue.pop(0)
        box = QMessageBox(self)
        box.setWindowTitle("Receive file from remote host?")
        box.setTextFormat(Qt.TextFormat.PlainText)
        box.setText(f"{name} ({size:,} bytes) will be saved to {dest_dir}.")
        box.setStandardButtons(
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )
        box.setDefaultButton(QMessageBox.StandardButton.No)
        box.setWindowModality(Qt.WindowModality.WindowModal)
        self._active_offer_tid = tid
        self._active_offer_box = box
        box.finished.connect(
            lambda result, t=tid, d=dest_dir, b=box: self._on_offer_finished(
                t, d, b, result
            )
        )
        box.open()

    def _on_offer_finished(
        self, tid: int, dest_dir: str, box: QMessageBox, result: int
    ) -> None:
        if self._active_offer_box is not box:
            box.deleteLater()
            return
        self._active_offer_tid = None
        self._active_offer_box = None
        box.deleteLater()
        if not self._closed:
            if result == int(QMessageBox.StandardButton.Yes):
                self._send_cmd(vp.encode_file_accept(tid, dest_dir))
            else:
                self._send_cmd(vp.encode_file_reject(tid, "declined by user"))
        self._present_next_offer()

    def _dismiss_offer(self, tid: int) -> None:
        self._offer_queue = [item for item in self._offer_queue if item[0] != tid]
        if self._active_offer_tid == tid and self._active_offer_box is not None:
            box = self._active_offer_box
            self._active_offer_tid = None
            self._active_offer_box = None
            box.close()
            box.deleteLater()
            self._present_next_offer()

    def _clear_offers(self) -> None:
        self._offer_queue.clear()
        if self._active_offer_box is not None:
            box = self._active_offer_box
            self._active_offer_tid = None
            self._active_offer_box = None
            box.close()
            box.deleteLater()

    def _handle_file_event(self, ev: dict[str, object]) -> None:
        ftype = str(ev.get("event", ""))
        tid = int(ev.get("transfer_id", 0))  # type: ignore[arg-type]
        if ftype == "offer":
            if tid <= 0 or self._file_transfer_policy not in ("from-host", "bidirectional"):
                if tid > 0:
                    self._send_cmd(vp.encode_file_reject(tid, "downloads disabled"))
                return
            name = str(ev.get("name", "file"))
            size = int(ev.get("size_bytes", 0))  # type: ignore[arg-type]
            dest_dir = os.path.join(os.path.expanduser("~"), "Downloads", "pqpn-transfers")
            self._offer_queue.append((tid, name, size, dest_dir))
            self._present_next_offer()
        elif ftype == "progress":
            done = int(ev.get("transferred_bytes", 0))  # type: ignore[arg-type]
            total = max(1, int(ev.get("total_bytes", 1)))  # type: ignore[arg-type]
            pct = min(100, int(done * 100 / total))
            arrow = "Uploading" if ev.get("outbound") else "Downloading"
            self._subtitle_lbl.setText(f"{arrow}… {pct}%")
        elif ftype == "completed":
            name = str(ev.get("name", "file"))
            arrow = "Uploaded" if ev.get("outbound") else "Saved"
            self._subtitle_lbl.setText(f"{arrow} {name} (SHA-256 verified)")
        elif ftype == "failed":
            if not ev.get("outbound") and tid > 0:
                self._dismiss_offer(tid)
            reason = str(ev.get("reason", "failed"))
            self._subtitle_lbl.setText(f"File transfer failed: {reason}")

    def _on_mute_toggled(self, muted: bool) -> None:
        self._audio.muted = muted
        self._mute_btn.setText("Unmute" if muted else "Mute")

    def _on_fullscreen_clicked(self) -> None:
        if self.isFullScreen():
            self.showNormal()
            self._fs_btn.setText("Fullscreen")
        else:
            self.showFullScreen()
            self._fs_btn.setText("Exit Fullscreen")

    def _emit_safe(self, sig, *args) -> None:
        if self._closed:
            return
        try:
            sig.emit(*args)
        except RuntimeError:
            pass

    def _reader_loop(self) -> None:
        assert self._read_stream is not None
        try:
            while not self._closed:
                frame = vp.read_frame(self._read_stream)
                if frame is None:
                    break
                tag, payload = frame
                ev = vp.parse_event(tag, payload)
                kind = ev["kind"]
                if kind == "h264":
                    self._h264_dec.push(ev["nal_data"])  # type: ignore[arg-type]
                elif kind == "audio":
                    self._audio.push(
                        int(ev["codec"]),  # type: ignore[arg-type]
                        int(ev["sample_rate"]),  # type: ignore[arg-type]
                        int(ev["channels"]),  # type: ignore[arg-type]
                        ev["data"],  # type: ignore[arg-type]
                    )
                else:
                    self._emit_safe(self._signals.ui_event, ev)
        except Exception as exc:
            self._emit_safe(self._signals.disconnected, str(exc))
        else:
            self._emit_safe(self._signals.disconnected, "Remote session ended")

    def _on_h264_decoded(self, width: int, height: int, rgba: bytes) -> None:
        if self._closed:
            return
        with self._h264_lock:
            self._latest_h264_rgba = (width, height, rgba)
            if not self._paint_pending:
                self._paint_pending = True
                self._emit_safe(self._signals.h264_ready)

    def _flush_h264_frame(self) -> None:
        with self._h264_lock:
            item = self._latest_h264_rgba
            self._latest_h264_rgba = None
            self._paint_pending = False
        if item is None or self._closed:
            return
        w, h, rgba = item
        if not (1 <= w <= vp.MAX_FRAME_WIDTH and 1 <= h <= vp.MAX_FRAME_HEIGHT):
            return
        if len(rgba) < w * h * 4:
            return
        self._desk_w, self._desk_h = w, h
        self._canvas.set_frame(w, h, rgba[: w * h * 4])
        if not self._first_frame_shown:
            self._first_frame_shown = True
            self._stack.setCurrentIndex(1)
            self._canvas.setFocus()

    def _handle_ui_event(self, ev: dict[str, object]) -> None:
        if self._closed:
            return
        kind = ev["kind"]
        if kind == "hello":
            w = int(ev.get("width", 1280))
            h = int(ev.get("height", 720))
            host = str(ev.get("host", "remote"))
            prof = str(ev.get("profile", "desktop"))
            trust = str(ev.get("trust", "E2E PQ verified"))
            self._view_only = bool(ev.get("view_only", False))
            self._clipboard_policy = str(ev.get("clipboard", "disabled"))
            self._file_transfer_policy = str(ev.get("file_transfer", "disabled"))
            self._send_file_btn.setVisible(
                self._file_transfer_policy in ("to-host", "bidirectional")
            )
            self._resize_fb(w, h)
            ro_tag = " · View-only" if self._view_only else ""
            self.setWindowTitle(f"PQPN {host}: {prof}")
            self._title_lbl.setText(f"{host} — {prof}")
            self._subtitle_lbl.setText(f"PQ E2E IronRDP ({trust}){ro_tag}")
        elif kind == "clipboard_text":
            self._apply_remote_clipboard(str(ev.get("text", "")))
        elif kind == "file_event":
            self._handle_file_event(ev)
        elif kind == "resize":
            self._resize_fb(int(ev["width"]), int(ev["height"]))  # type: ignore[arg-type]
        elif kind == "rgba_rect":
            self._blit_rgba(
                int(ev["x"]),  # type: ignore[arg-type]
                int(ev["y"]),  # type: ignore[arg-type]
                int(ev["width"]),  # type: ignore[arg-type]
                int(ev["height"]),  # type: ignore[arg-type]
                ev["rgba"],  # type: ignore[arg-type]
            )
        elif kind == "closed":
            self._on_disconnected(str(ev.get("reason", "Session closed")))

    def _resize_fb(self, w: int, h: int) -> None:
        if not (1 <= w <= vp.MAX_FRAME_WIDTH and 1 <= h <= vp.MAX_FRAME_HEIGHT):
            return
        if (w, h) != (self._desk_w, self._desk_h) or len(self._fb) != w * h * 4:
            self._desk_w, self._desk_h = w, h
            self._fb = bytearray(w * h * 4)

    def _blit_rgba(self, x: int, y: int, w: int, h: int, rgba: bytes) -> None:
        dst_w, dst_h = self._desk_w, self._desk_h
        if x < 0 or y < 0 or x >= dst_w or y >= dst_h or w <= 0 or h <= 0:
            return
        if len(rgba) < w * h * 4:
            return
        copy_w = min(w, dst_w - x)
        copy_h = min(h, dst_h - y)
        row_bytes = copy_w * 4
        for row in range(copy_h):
            s_off = row * w * 4
            d_off = ((y + row) * dst_w + x) * 4
            self._fb[d_off : d_off + row_bytes] = rgba[s_off : s_off + row_bytes]
        self._canvas.set_frame(dst_w, dst_h, bytes(self._fb))
        if not self._first_frame_shown:
            self._first_frame_shown = True
            self._stack.setCurrentIndex(1)
            self._canvas.setFocus()

    def _on_disconnected(self, reason: str) -> None:
        if self._closed:
            return
        self._status_label.setText(f"Disconnected: {reason}")
        self._stack.setCurrentIndex(0)

    @staticmethod
    def _norm_clip(text: str) -> str:
        return text.replace("\r\n", "\n")

    def _apply_remote_clipboard(self, text: str) -> None:
        if not text or self._clipboard_policy not in ("from-host", "bidirectional"):
            return
        self._last_remote_clip = self._norm_clip(text)
        if self._qt_clipboard is not None:
            self._qt_clipboard.setText(text)

    def _on_local_clipboard_changed(self) -> None:
        if (
            self._closed
            or self._view_only
            or self._clipboard_policy not in ("to-host", "bidirectional")
            or not (self.isActiveWindow() or self._canvas.hasFocus())
        ):
            return
        if self._qt_clipboard is None:
            return
        text = self._qt_clipboard.text()
        if not text:
            return
        norm = self._norm_clip(text)
        if norm == self._last_remote_clip:
            self._last_remote_clip = ""
            return
        if norm == self._last_sent_clip:
            return
        self._last_sent_clip = norm
        self._send_cmd(vp.encode_clipboard_text(text))

    def closeEvent(self, event) -> None:
        if not self._closed:
            self._send_cmd(vp.encode_quit())
            self._closed = True
            if self._qt_clipboard is not None:
                try:
                    self._qt_clipboard.dataChanged.disconnect(self._on_local_clipboard_changed)
                except Exception:
                    pass
            self._clear_offers()
            self._h264_dec.close()
            self._audio.close()
            if self._proc is not None:
                proc = self._proc
                self._proc = None
                for stream in (proc.stdin, proc.stdout, proc.stderr):
                    if stream is not None:
                        try:
                            stream.close()
                        except OSError:
                            pass
                try:
                    proc.terminate()
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    try:
                        proc.kill()
                        proc.wait(timeout=1)
                    except OSError:
                        pass
                except OSError:
                    pass
            self.closed_window.emit(self)
        super().closeEvent(event)


def main_stdio() -> int:
    """Run the integrated PyQt6 viewer attached directly to stdin/stdout binary pipes."""
    app = QApplication([sys.argv[0]])
    win = QtScreenshareWindow(
        read_stream=sys.stdin.buffer,
        write_stream=sys.stdout.buffer,
    )
    win.show()
    return int(app.exec())
