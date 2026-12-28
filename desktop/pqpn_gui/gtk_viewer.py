"""Integrated GTK4 / Libadwaita + GStreamer IronRDP viewer for PQPN.

Connects directly to `pqpn screenshare connect|attach --viewer pipe` over
anonymous OS stdin/stdout pipes (zero loopback TCP port, zero external FreeRDP,
100% post-quantum E2E `pqpn/v1`):
- Renders both uncompressed RGBA rects and `MS-RDPEGFX` `AVC420` H.264 frames
  (decoded via GStreamer `h264parse ! openh264dec ! videoconvert ! RGBA`) onto
  a native `Gtk.Picture` (`Gdk.MemoryTexture`).
- Plays 48 kHz Opus (`AUDIO_PLAYBACK_DVC`) and PCM (`rdpsnd`) audio via
  GStreamer (`opusdec ! audioconvert ! audioresample ! pulsesink`).
- Forwards keyboard scancodes, absolute mouse motion, mouse buttons, scroll
  wheel, and window resize requests back over the binary pipe.
"""

from __future__ import annotations

import os
import subprocess
import sys
import threading
from typing import BinaryIO

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Gdk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gdk, Gio, GLib, Gtk  # noqa: E402

from . import viewer_proto as vp  # noqa: E402
from .viewer_media import AudioPlayer, H264Decoder  # noqa: E402

_GTK_BUTTON_MAP = {
    1: 1,  # Left
    2: 2,  # Middle
    3: 3,  # Right
    8: 4,  # X1 / Back
    9: 5,  # X2 / Forward
}


class ScreenshareWindow(Adw.ApplicationWindow):
    """Native GTK4/Libadwaita window displaying a live PQPN IronRDP session."""

    def __init__(
        self,
        *,
        application: Gtk.Application | None = None,
        cmd: list[str] | None = None,
        read_stream: BinaryIO | None = None,
        write_stream: BinaryIO | None = None,
        title_hint: str = "PQPN Remote Desktop",
    ) -> None:
        super().__init__(application=application, title=title_hint)
        self.set_default_size(1280, 768)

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
        self._active_offer_dlg: Adw.AlertDialog | None = None
        self._base_subtitle = "Post-Quantum E2E IronRDP"
        self._last_remote_clip = ""
        self._last_sent_clip = ""
        self._gdk_clipboard = None
        self._clip_handler_id = 0

        self._h264_dec = H264Decoder(self._on_h264_decoded)
        self._audio = AudioPlayer()

        # UI layout: HeaderBar + ViewStack (connecting spinner vs live desktop canvas)
        toolbar = Adw.ToolbarView()
        header = Adw.HeaderBar()
        self._title_widget = Adw.WindowTitle(
            title=title_hint,
            subtitle="Post-Quantum E2E IronRDP · Connecting…",
        )
        header.set_title_widget(self._title_widget)

        self._send_file_btn = Gtk.Button(
            icon_name="document-send-symbolic",
            tooltip_text="Send file to remote host",
        )
        self._send_file_btn.set_visible(False)
        self._send_file_btn.connect("clicked", self._on_send_file_clicked)
        header.pack_end(self._send_file_btn)

        self._mute_btn = Gtk.ToggleButton(
            icon_name="audio-volume-high-symbolic",
            tooltip_text="Mute / Unmute remote audio",
        )
        self._mute_btn.connect("toggled", self._on_mute_toggled)
        header.pack_end(self._mute_btn)

        self._fs_btn = Gtk.Button(
            icon_name="view-fullscreen-symbolic",
            tooltip_text="Toggle fullscreen",
        )
        self._fs_btn.connect("clicked", self._on_fullscreen_clicked)
        header.pack_end(self._fs_btn)

        disc_btn = Gtk.Button(
            icon_name="process-stop-symbolic",
            tooltip_text="Disconnect session",
        )
        disc_btn.add_css_class("destructive-action")
        disc_btn.connect("clicked", lambda *_: self.close())
        header.pack_end(disc_btn)
        toolbar.add_top_bar(header)

        self._stack = Gtk.Stack()
        spinner = Gtk.Spinner(spinning=True, width_request=48, height_request=48)
        status_box = Gtk.Box(
            orientation=Gtk.Orientation.VERTICAL,
            spacing=12,
            halign=Gtk.Align.CENTER,
            valign=Gtk.Align.CENTER,
        )
        self._status_label = Gtk.Label(label="Establishing post-quantum E2E IronRDP session…")
        self._status_label.add_css_class("title-3")
        status_box.append(spinner)
        status_box.append(self._status_label)
        self._stack.add_named(status_box, "connecting")

        self._picture = Gtk.Picture(
            can_shrink=True,
            hexpand=True,
            vexpand=True,
            focusable=True,
        )
        self._picture.set_content_fit(Gtk.ContentFit.CONTAIN)
        self._attach_input_controllers(self._picture)
        self._stack.add_named(self._picture, "canvas")
        self._stack.set_visible_child_name("connecting")

        toolbar.set_content(self._stack)
        self.set_content(toolbar)
        self.connect("close-request", self._on_close_request)
        display = Gdk.Display.get_default()
        if display is not None:
            self._gdk_clipboard = display.get_clipboard()
            self._clip_handler_id = self._gdk_clipboard.connect(
                "changed", self._on_local_clipboard_changed
            )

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
            self._status_label.set_label(f"Failed to start PQPN viewer: {exc}")

    def _stderr_logger(self) -> None:
        if self._proc is None or self._proc.stderr is None:
            return
        for raw_line in self._proc.stderr:
            line = raw_line.decode("utf-8", errors="replace").strip()
            if line:
                sys.stderr.write(f"[pqpn-pipe] {line}\n")

    def _attach_input_controllers(self, widget: Gtk.Widget) -> None:
        motion = Gtk.EventControllerMotion()
        motion.connect("motion", self._on_motion)
        widget.add_controller(motion)

        click = Gtk.GestureClick()
        click.set_button(0)  # all mouse buttons
        click.connect("pressed", self._on_button_pressed)
        click.connect("released", self._on_button_released)
        widget.add_controller(click)

        scroll = Gtk.EventControllerScroll.new(
            Gtk.EventControllerScrollFlags.BOTH_AXES | Gtk.EventControllerScrollFlags.DISCRETE
        )
        scroll.connect("scroll", self._on_scroll)
        widget.add_controller(scroll)

        key = Gtk.EventControllerKey()
        key.connect("key-pressed", self._on_key_pressed)
        key.connect("key-released", self._on_key_released)
        self.add_controller(key)

    def _map_coords(self, wx: float, wy: float) -> tuple[int, int]:
        alloc_w = max(1, self._picture.get_width())
        alloc_h = max(1, self._picture.get_height())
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

    def _send_cmd(self, payload: bytes) -> None:
        if self._closed or self._write_stream is None:
            return
        with self._write_lock:
            try:
                self._write_stream.write(payload)
                self._write_stream.flush()
            except OSError:
                pass

    def _on_motion(self, _ctrl, x: float, y: float) -> None:
        if self._view_only:
            return
        rx, ry = self._map_coords(x, y)
        self._send_cmd(vp.encode_mouse_move(rx, ry))

    def _on_button_pressed(self, gesture: Gtk.GestureClick, _n: int, x: float, y: float) -> None:
        self._picture.grab_focus()
        if self._view_only:
            return
        btn = _GTK_BUTTON_MAP.get(gesture.get_current_button())
        if btn is not None:
            rx, ry = self._map_coords(x, y)
            self._send_cmd(vp.encode_mouse_move(rx, ry))
            self._send_cmd(vp.encode_mouse_button(btn, True))

    def _on_button_released(self, gesture: Gtk.GestureClick, _n: int, x: float, y: float) -> None:
        if self._view_only:
            return
        btn = _GTK_BUTTON_MAP.get(gesture.get_current_button())
        if btn is not None:
            rx, ry = self._map_coords(x, y)
            self._send_cmd(vp.encode_mouse_move(rx, ry))
            self._send_cmd(vp.encode_mouse_button(btn, False))

    def _on_scroll(self, _ctrl, dx: float, dy: float) -> bool:
        if self._view_only:
            return False
        if dy != 0:
            self._send_cmd(vp.encode_wheel(False, -1 if dy > 0 else 1))
        if dx != 0:
            self._send_cmd(vp.encode_wheel(True, 1 if dx > 0 else -1))
        return True

    def _on_key_pressed(self, _ctrl, _keyval: int, keycode: int, _state) -> bool:
        if self._view_only:
            return False
        mapped = vp.gtk_key_event_to_rdp_scancode(keycode)
        if mapped is not None:
            sc, ext = mapped
            self._send_cmd(vp.encode_key(sc, ext, True))
            return True
        return False

    def _on_key_released(self, _ctrl, _keyval: int, keycode: int, _state) -> None:
        if self._view_only:
            return
        mapped = vp.gtk_key_event_to_rdp_scancode(keycode)
        if mapped is not None:
            sc, ext = mapped
            self._send_cmd(vp.encode_key(sc, ext, False))

    def _on_mute_toggled(self, btn: Gtk.ToggleButton) -> None:
        muted = btn.get_active()
        self._audio.muted = muted
        btn.set_icon_name(
            "audio-volume-muted-symbolic" if muted else "audio-volume-high-symbolic"
        )

    def _on_fullscreen_clicked(self, _btn: Gtk.Button) -> None:
        if self.is_fullscreen():
            self.unfullscreen()
        else:
            self.fullscreen()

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
                    GLib.idle_add(self._handle_ui_event, ev)
        except Exception as exc:
            GLib.idle_add(self._on_disconnected, str(exc))
        else:
            GLib.idle_add(self._on_disconnected, "Remote session ended")

    def _on_h264_decoded(self, width: int, height: int, rgba: bytes) -> None:
        with self._h264_lock:
            self._latest_h264_rgba = (width, height, rgba)
            if not self._paint_pending:
                self._paint_pending = True
                GLib.idle_add(self._flush_h264_frame)

    def _flush_h264_frame(self) -> bool:
        with self._h264_lock:
            item = self._latest_h264_rgba
            self._latest_h264_rgba = None
            self._paint_pending = False
        if item is None or self._closed:
            return False
        w, h, rgba = item
        if not (1 <= w <= vp.MAX_FRAME_WIDTH and 1 <= h <= vp.MAX_FRAME_HEIGHT):
            return False
        if len(rgba) < w * h * 4:
            return False
        self._desk_w, self._desk_h = w, h
        tex = Gdk.MemoryTexture.new(
            w, h, Gdk.MemoryFormat.R8G8B8A8, GLib.Bytes.new(rgba[: w * h * 4]), w * 4
        )
        self._picture.set_paintable(tex)
        if not self._first_frame_shown:
            self._first_frame_shown = True
            self._stack.set_visible_child_name("canvas")
            self._picture.grab_focus()
        return False

    def _handle_ui_event(self, ev: dict[str, object]) -> bool:
        if self._closed:
            return False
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
            self._send_file_btn.set_visible(
                self._file_transfer_policy in ("to-host", "bidirectional")
            )
            self._resize_fb(w, h)
            ro_tag = " · View-only" if self._view_only else ""
            self.set_title(f"PQPN {host}: {prof}")
            self._title_widget.set_title(f"{host} — {prof}")
            self._base_subtitle = f"PQ E2E IronRDP ({trust}){ro_tag}"
            self._title_widget.set_subtitle(self._base_subtitle)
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
        return False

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
        tex = Gdk.MemoryTexture.new(
            dst_w, dst_h, Gdk.MemoryFormat.R8G8B8A8, GLib.Bytes.new(bytes(self._fb)), dst_w * 4
        )
        self._picture.set_paintable(tex)
        if not self._first_frame_shown:
            self._first_frame_shown = True
            self._stack.set_visible_child_name("canvas")
            self._picture.grab_focus()

    def _on_disconnected(self, reason: str) -> bool:
        if self._closed:
            return False
        self._status_label.set_label(f"Disconnected: {reason}")
        self._stack.set_visible_child_name("connecting")
        return False

    @staticmethod
    def _norm_clip(text: str) -> str:
        return text.replace("\r\n", "\n")

    def _apply_remote_clipboard(self, text: str) -> None:
        if not text or self._clipboard_policy not in ("from-host", "bidirectional"):
            return
        self._last_remote_clip = self._norm_clip(text)
        if self._gdk_clipboard is not None:
            self._gdk_clipboard.set(text)

    def _on_local_clipboard_changed(self, clipboard: Gdk.Clipboard) -> None:
        if (
            self._closed
            or self._view_only
            or self._clipboard_policy not in ("to-host", "bidirectional")
            or not self.is_active()
        ):
            return
        clipboard.read_text_async(None, self._on_local_clipboard_text_ready)

    def _on_local_clipboard_text_ready(self, clipboard: Gdk.Clipboard, res) -> None:
        if self._closed or self._view_only or not self.is_active():
            return
        try:
            text = clipboard.read_text_finish(res)
        except Exception:
            return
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

    def _on_send_file_clicked(self, _btn) -> None:
        if self._file_transfer_policy not in ("to-host", "bidirectional"):
            return
        dialog = Gtk.FileDialog(title="Send file to remote host")
        dialog.open(self, None, self._on_send_file_chosen)

    def _on_send_file_chosen(self, dialog: Gtk.FileDialog, res) -> None:
        try:
            gfile = dialog.open_finish(res)
        except Exception:
            return
        if gfile is None:
            return
        path = gfile.get_path()
        if not path:
            return
        tid = self._next_transfer_id
        self._next_transfer_id += 1
        self._title_widget.set_subtitle(f"Uploading {os.path.basename(path)}…")
        self._send_cmd(vp.encode_file_send(tid, path))

    def _present_next_offer(self) -> None:
        if self._closed or self._active_offer_dlg is not None or not self._offer_queue:
            return
        tid, name, size, dest_dir = self._offer_queue.pop(0)
        dlg = Adw.AlertDialog(
            heading="Receive file from remote host?",
            body=f"{name} ({size:,} bytes) will be saved to {dest_dir}.",
        )
        dlg.add_response("reject", "Decline")
        dlg.add_response("accept", "Save")
        dlg.set_response_appearance("accept", Adw.ResponseAppearance.SUGGESTED)
        self._active_offer_tid = tid
        self._active_offer_dlg = dlg
        dlg.connect(
            "response",
            lambda d, resp, t=tid, dest=dest_dir: self._on_offer_response(
                t, dest, d, resp
            ),
        )
        dlg.present(self)

    def _on_offer_response(
        self, tid: int, dest_dir: str, dlg: Adw.AlertDialog, resp: str
    ) -> None:
        if self._active_offer_dlg is not dlg:
            return
        self._active_offer_tid = None
        self._active_offer_dlg = None
        if not self._closed:
            if resp == "accept":
                self._send_cmd(vp.encode_file_accept(tid, dest_dir))
            else:
                self._send_cmd(vp.encode_file_reject(tid, "declined by user"))
        self._present_next_offer()

    def _dismiss_offer(self, tid: int) -> None:
        self._offer_queue = [item for item in self._offer_queue if item[0] != tid]
        if self._active_offer_tid == tid and self._active_offer_dlg is not None:
            dlg = self._active_offer_dlg
            self._active_offer_tid = None
            self._active_offer_dlg = None
            try:
                dlg.force_close()
            except Exception:
                try:
                    dlg.close()
                except Exception:
                    pass
            self._present_next_offer()

    def _clear_offers(self) -> None:
        self._offer_queue.clear()
        if self._active_offer_dlg is not None:
            dlg = self._active_offer_dlg
            self._active_offer_tid = None
            self._active_offer_dlg = None
            try:
                dlg.force_close()
            except Exception:
                try:
                    dlg.close()
                except Exception:
                    pass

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
            self._title_widget.set_subtitle(f"{arrow}… {pct}%")
        elif ftype == "completed":
            name = str(ev.get("name", "file"))
            arrow = "Uploaded" if ev.get("outbound") else "Saved"
            self._title_widget.set_subtitle(f"{arrow} {name} (SHA-256 verified)")
        elif ftype == "failed":
            if not ev.get("outbound") and tid > 0:
                self._dismiss_offer(tid)
            reason = str(ev.get("reason", "failed"))
            self._title_widget.set_subtitle(f"File transfer failed: {reason}")

    def _on_close_request(self, _win) -> bool:
        if not self._closed:
            self._send_cmd(vp.encode_quit())
            self._closed = True
        self._clear_offers()
        if self._gdk_clipboard is not None and self._clip_handler_id:
            self._gdk_clipboard.disconnect(self._clip_handler_id)
            self._clip_handler_id = 0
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
        return False


def main_stdio() -> int:
    """Run the integrated viewer attached directly to stdin/stdout binary pipes."""
    # Ensure GTK uses cairo cleanly on headless Xvfb if needed, without overriding working GPU.
    os.environ.setdefault("GTK_A11Y", "none")
    app = Adw.Application(
        application_id="org.pqpn.Viewer",
        flags=Gio.ApplicationFlags.NON_UNIQUE,
    )

    def on_activate(a: Adw.Application) -> None:
        win = ScreenshareWindow(
            application=a,
            read_stream=sys.stdin.buffer,
            write_stream=sys.stdout.buffer,
        )
        win.present()

    app.connect("activate", on_activate)
    return int(app.run([]))
