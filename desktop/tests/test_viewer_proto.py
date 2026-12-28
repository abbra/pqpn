"""Unit tests for PQPN's integrated IronRDP binary viewer pipe protocol."""

from __future__ import annotations

import io
import json
import os
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from pqpn_gui import backend, viewer_proto as vp  # noqa: E402


class ViewerProtoTests(unittest.TestCase):
    def test_event_frame_round_trips(self) -> None:
        stream = io.BytesIO()
        hello = json.dumps(
            {"width": 1280, "height": 720, "host": "client2", "audio": True, "kind": "spoofed"}
        ).encode()
        stream.write(vp.encode_frame(vp.TAG_HELLO, hello))
        stream.write(vp.encode_frame(vp.TAG_RESIZE, struct.pack(">HH", 1600, 900)))
        stream.write(
            vp.encode_frame(
                vp.TAG_RGBA_RECT, struct.pack(">HHHH", 10, 20, 2, 1) + b"\x11\x22\x33\xff" * 2
            )
        )
        stream.write(
            vp.encode_frame(
                vp.TAG_H264_FRAME, struct.pack(">HH", 1280, 720) + b"\x00\x00\x00\x01\x65\x88"
            )
        )
        stream.write(
            vp.encode_frame(
                vp.TAG_AUDIO,
                struct.pack(">BBII", vp.AUDIO_CODEC_OPUS, 2, 48000, 1234) + b"\xf8\xff\xfe",
            )
        )
        stream.write(vp.encode_frame(vp.TAG_CLIPBOARD_TEXT, "hello clip".encode("utf-8")))
        stream.write(vp.encode_frame(vp.TAG_CLOSED, b"done"))
        stream.seek(0)

        events = []
        while (frame := vp.read_frame(stream)) is not None:
            events.append(vp.parse_event(*frame))

        self.assertEqual(
            [e["kind"] for e in events],
            ["hello", "resize", "rgba_rect", "h264", "audio", "clipboard_text", "closed"],
        )
        self.assertEqual(events[0]["host"], "client2")
        self.assertEqual((events[1]["width"], events[1]["height"]), (1600, 900))
        self.assertEqual((events[2]["x"], events[2]["y"], len(events[2]["rgba"])), (10, 20, 8))
        self.assertEqual(events[3]["nal_data"], b"\x00\x00\x00\x01\x65\x88")
        self.assertEqual(events[4]["codec"], vp.AUDIO_CODEC_OPUS)
        self.assertEqual(events[4]["sample_rate"], 48000)
        self.assertEqual(events[5]["text"], "hello clip")
        self.assertEqual(events[6]["reason"], "done")

    def test_parse_event_rejects_malformed_and_oversized_frames(self) -> None:
        with self.assertRaises(ValueError):
            vp.parse_event(vp.TAG_HELLO, b'["not-an-object"]')
        with self.assertRaises(ValueError):
            vp.parse_event(vp.TAG_RESIZE, struct.pack(">HH", 65535, 65535))
        with self.assertRaises(ValueError):
            vp.parse_event(vp.TAG_RGBA_RECT, struct.pack(">HHHH", 0, 0, 10, 10) + b"\x00" * 12)
        with self.assertRaises(ValueError):
            vp.parse_event(vp.TAG_H264_FRAME, struct.pack(">HH", 20000, 10000) + b"\x00")

    def test_command_encoders_and_scancode_mapping(self) -> None:
        self.assertEqual(
            vp.encode_mouse_move(100, 200), struct.pack(">BIHH", vp.CMD_MOUSE_MOVE, 4, 100, 200)
        )
        self.assertEqual(
            vp.encode_mouse_button(1, True), struct.pack(">BIBB", vp.CMD_MOUSE_BUTTON, 2, 1, 1)
        )
        self.assertEqual(
            vp.encode_wheel(False, -1), struct.pack(">BIBh", vp.CMD_WHEEL, 3, 0, -1)
        )
        self.assertEqual(
            vp.encode_key(0x1E, False, True), struct.pack(">BIBBB", vp.CMD_KEY, 3, 0x1E, 0, 1)
        )
        self.assertEqual(
            vp.encode_resize_req(1920, 1080),
            struct.pack(">BIHH", vp.CMD_RESIZE_REQ, 4, 1920, 1080),
        )
        self.assertEqual(
            vp.encode_clipboard_text("abc"), struct.pack(">BI", vp.CMD_CLIPBOARD_TEXT, 3) + b"abc"
        )
        self.assertEqual(vp.encode_quit(), struct.pack(">BI", vp.CMD_QUIT, 0))

        # Truncation of oversized multi-byte UTF-8 must stay valid UTF-8.
        big_clip = "😀" * (70 * 1024)
        encoded = vp.encode_clipboard_text(big_clip)
        payload = encoded[5:]
        self.assertLessEqual(len(payload), 256 * 1024)
        payload.decode("utf-8")

        self.assertEqual(vp.evdev_to_rdp_scancode(30), (30, False))  # KEY_A
        self.assertEqual(vp.evdev_to_rdp_scancode(103), (0x48, True))  # KEY_UP
        self.assertEqual(vp.gtk_keycode_to_rdp_scancode(38), (30, False))
        self.assertEqual(vp.gtk_keycode_to_rdp_scancode(111), (0x48, True))
        self.assertEqual(vp.gtk_key_event_to_rdp_scancode(0x00, platform="darwin"), (0x1E, False))
        self.assertEqual(vp.gtk_key_event_to_rdp_scancode(38, platform="linux"), (30, False))
        self.assertEqual(vp.macos_vk_to_rdp_scancode(0x00), (0x1E, False))  # kVK_ANSI_A -> A
        self.assertEqual(vp.macos_vk_to_rdp_scancode(0x7E), (0x48, True))  # kVK_UpArrow -> Up
        self.assertEqual(
            vp.qt_key_event_to_rdp_scancode(0, 0x37, platform="darwin"), (0x5B, True)
        )
        self.assertEqual(
            vp.qt_key_event_to_rdp_scancode(38, 0, platform="linux"), (30, False)
        )

    def test_screenshare_pipe_command_builder_and_option_injection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            prof = backend.ClientProfile.new_default("client", Path(tmp))
            prof.server = "gw.test:8444"
            prof.server_peer_id = "a" * 64
            prof.save()

            cmd, label = backend.screenshare_cmd(
                prof, host="client2", session_profile="desktop", audio=True, viewer="pipe"
            )
            self.assertIsNotNone(cmd)
            assert cmd is not None
            self.assertIn("connect", cmd)
            self.assertEqual(cmd[-2:], ["--", "client2"])
            self.assertIn("--viewer", cmd)
            self.assertIn("pipe", cmd)
            self.assertNotIn("--no-audio", cmd)
            self.assertEqual(label, "client2 (desktop)")

            cmd_muted, _ = backend.screenshare_cmd(
                prof, host="client2", session_profile="desktop", audio=False, viewer="pipe"
            )
            self.assertIsNotNone(cmd_muted)
            assert cmd_muted is not None
            self.assertIn("--no-audio", cmd_muted)

            # Reject leading dashes / whitespace / control chars to prevent CLI option injection.
            for bad in ("--host-trust=tofu", "-v", "host with space", "bad\nline"):
                bad_cmd, _ = backend.screenshare_cmd(prof, host=bad)
                self.assertIsNone(bad_cmd)
                bad_sess, _ = backend.screenshare_cmd(prof, session_id=bad)
                self.assertIsNone(bad_sess)

    def test_screenshare_overview_rows_reads_nested_capabilities(self) -> None:
        _, sessions = backend.screenshare_overview_rows(
            [],
            [
                {
                    "session_id": "s1",
                    "host_name": "client2",
                    "profile": "console",
                    "state": "active",
                    "capabilities": {"view_only": True, "audio": True},
                }
            ],
        )
        self.assertEqual(len(sessions), 1)
        self.assertTrue(sessions[0]["view_only"])
        self.assertTrue(sessions[0]["audio"])

    def test_stdio_viewer_is_non_unique(self) -> None:
        """Multiple CLI --viewer integrated / --viewer-stdio windows must not collide on D-Bus."""
        src = (Path(__file__).resolve().parents[1] / "pqpn_gui" / "gtk_viewer.py").read_text(
            encoding="utf-8"
        )
        self.assertIn("Gio.ApplicationFlags.NON_UNIQUE", src)

    def test_h264_decoder_hw_probe_order(self) -> None:
        from pqpn_gui.viewer_media import h264_decoder_pipelines

        with_vaapi = h264_decoder_pipelines(allow_hw=True, platform="linux")
        self.assertEqual(len(with_vaapi), 2)
        self.assertIn("vah264dec", with_vaapi[0])
        self.assertIn("openh264dec", with_vaapi[1])

        with_vt = h264_decoder_pipelines(allow_hw=True, platform="darwin")
        self.assertEqual(len(with_vt), 2)
        self.assertIn("vtdec", with_vt[0])
        self.assertIn("openh264dec", with_vt[1])

        sw_only = h264_decoder_pipelines(allow_hw=False, platform="darwin")
        self.assertEqual(len(sw_only), 1)
        self.assertIn("openh264dec", sw_only[0])

    def test_qt_viewer_renders_rgba_and_supports_multiple_windows(self) -> None:
        """PyQt6 integrated viewer blits RGBA frames, gates clipboard on focus, and opens multiple windows."""
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        try:
            from PyQt6.QtWidgets import QApplication
            from pqpn_gui.qt_viewer import QtScreenshareWindow
        except Exception:
            self.skipTest("PyQt6 not installed")

        app = QApplication.instance() or QApplication([])
        out_a = io.BytesIO()
        out_b = io.BytesIO()
        win_a = QtScreenshareWindow(write_stream=out_a, title_hint="PQPN host-a")
        win_b = QtScreenshareWindow(write_stream=out_b, title_hint="PQPN host-b")
        try:
            win_a._handle_ui_event(
                {
                    "kind": "hello",
                    "width": 64,
                    "height": 32,
                    "host": "host-a",
                    "profile": "desktop",
                    "clipboard": "bidirectional",
                }
            )
            win_a._handle_ui_event(
                {
                    "kind": "rgba_rect",
                    "x": 0,
                    "y": 0,
                    "width": 2,
                    "height": 1,
                    "rgba": b"\x11\x22\x33\xff" * 2,
                }
            )
            # Remote clipboard update must NOT echo back over the pipe.
            win_a._handle_ui_event({"kind": "clipboard_text", "text": "from-remote"})
            app.processEvents()
            self.assertEqual(out_a.getvalue(), b"")

            # Unfocused window must NOT exfiltrate local clipboard changes.
            if win_a._qt_clipboard is not None:
                win_a._qt_clipboard.setText("unfocused-secret")
                app.processEvents()
                self.assertEqual(out_a.getvalue(), b"")

                # Focusing the window allows forwarding distinct local clipboard text.
                win_a.show()
                win_a.activateWindow()
                win_a._canvas.setFocus()
                app.processEvents()
                win_a._qt_clipboard.setText("from-local")
                app.processEvents()
                self.assertIn(vp.encode_clipboard_text("from-local"), out_a.getvalue())

            self.assertEqual(win_a.windowTitle(), "PQPN host-a: desktop")
            self.assertEqual(win_a._stack.currentIndex(), 1)
            self.assertIsNotNone(win_a._canvas._image)
            assert win_a._canvas._image is not None
            self.assertEqual((win_a._canvas._image.width(), win_a._canvas._image.height()), (64, 32))
            self.assertEqual(win_b.windowTitle(), "PQPN host-b")
            app.processEvents()
        finally:
            win_a.close()
            win_b.close()
        self.assertTrue(out_a.getvalue().endswith(vp.encode_quit()))
        self.assertEqual(out_b.getvalue(), vp.encode_quit())


if __name__ == "__main__":
    unittest.main()
