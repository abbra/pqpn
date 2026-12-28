"""Binary stdio pipe protocol for PQPN's integrated IronRDP viewer.

Matches `pqpn screenshare connect --viewer pipe` (zero loopback TCP port):
every frame in both directions is a 5-byte big-endian header `(tag: u8, len: u32)`
followed by `len` payload bytes.
"""

from __future__ import annotations

import json
import struct
import sys
from typing import BinaryIO

# Host/CLI -> Viewer event tags
TAG_HELLO = 0x01
TAG_RESIZE = 0x02
TAG_RGBA_RECT = 0x03
TAG_H264_FRAME = 0x04
TAG_AUDIO = 0x05
TAG_CLOSED = 0x06
TAG_CLIPBOARD_TEXT = 0x07
TAG_FILE_EVENT = 0x08

# Viewer -> Host/CLI command tags
CMD_MOUSE_MOVE = 0x10
CMD_MOUSE_BUTTON = 0x11
CMD_WHEEL = 0x12
CMD_KEY = 0x13
CMD_RESIZE_REQ = 0x14
CMD_QUIT = 0x15
CMD_CLIPBOARD_TEXT = 0x16
CMD_FILE_CMD = 0x17

AUDIO_CODEC_PCM = 1
AUDIO_CODEC_OPUS = 2

_HDR_STRUCT = struct.Struct(">BI")
_MAX_FRAME_BYTES = 64 * 1024 * 1024
MAX_FRAME_WIDTH = 7680
MAX_FRAME_HEIGHT = 4320

# Linux evdev keycode (> 0x58) -> (AT-Set1 scancode, extended=True)
_EVDEV_EXTENDED_MAP: dict[int, int] = {
    96: 0x1C,   # KEY_KPENTER
    97: 0x1D,   # KEY_RIGHTCTRL
    98: 0x35,   # KEY_KPSLASH
    99: 0x37,   # KEY_SYSRQ
    100: 0x38,  # KEY_RIGHTALT
    102: 0x47,  # KEY_HOME
    103: 0x48,  # KEY_UP
    104: 0x49,  # KEY_PAGEUP
    105: 0x4B,  # KEY_LEFT
    106: 0x4D,  # KEY_RIGHT
    107: 0x4F,  # KEY_END
    108: 0x50,  # KEY_DOWN
    109: 0x51,  # KEY_PAGEDOWN
    110: 0x52,  # KEY_INSERT
    111: 0x53,  # KEY_DELETE
    125: 0x5B,  # KEY_LEFTMETA (Super)
    126: 0x5C,  # KEY_RIGHTMETA
    127: 0x5D,  # KEY_COMPOSE (Menu)
}


def evdev_to_rdp_scancode(evdev_keycode: int) -> tuple[int, bool] | None:
    """Convert a Linux evdev keycode into an RDP `(scancode, extended)` pair."""
    if 1 <= evdev_keycode <= 0x58:
        return (evdev_keycode, False)
    ext = _EVDEV_EXTENDED_MAP.get(evdev_keycode)
    if ext is not None:
        return (ext, True)
    return None


def gtk_keycode_to_rdp_scancode(hardware_keycode: int) -> tuple[int, bool] | None:
    """Convert a GTK4 `EventControllerKey` hardware keycode (`evdev + 8`) to RDP scancode."""
    if hardware_keycode < 9:
        return None
    return evdev_to_rdp_scancode(hardware_keycode - 8)


# macOS Carbon/CGKeyCode (`kVK_*`) -> (AT-Set1 scancode, extended)
_MACOS_VK_TO_RDP: dict[int, tuple[int, bool]] = {
    0x35: (0x01, False),  # Escape
    0x12: (0x02, False),  # 1
    0x13: (0x03, False),  # 2
    0x14: (0x04, False),  # 3
    0x15: (0x05, False),  # 4
    0x17: (0x06, False),  # 5
    0x16: (0x07, False),  # 6
    0x1A: (0x08, False),  # 7
    0x1C: (0x09, False),  # 8
    0x19: (0x0A, False),  # 9
    0x1D: (0x0B, False),  # 0
    0x1B: (0x0C, False),  # Minus
    0x18: (0x0D, False),  # Equal
    0x33: (0x0E, False),  # Delete (Backspace)
    0x30: (0x0F, False),  # Tab
    0x0C: (0x10, False),  # Q
    0x0D: (0x11, False),  # W
    0x0E: (0x12, False),  # E
    0x0F: (0x13, False),  # R
    0x11: (0x14, False),  # T
    0x10: (0x15, False),  # Y
    0x20: (0x16, False),  # U
    0x22: (0x17, False),  # I
    0x1F: (0x18, False),  # O
    0x23: (0x19, False),  # P
    0x21: (0x1A, False),  # LeftBracket
    0x1E: (0x1B, False),  # RightBracket
    0x24: (0x1C, False),  # Return
    0x3B: (0x1D, False),  # Control
    0x00: (0x1E, False),  # A
    0x01: (0x1F, False),  # S
    0x02: (0x20, False),  # D
    0x03: (0x21, False),  # F
    0x05: (0x22, False),  # G
    0x04: (0x23, False),  # H
    0x26: (0x24, False),  # J
    0x28: (0x25, False),  # K
    0x25: (0x26, False),  # L
    0x29: (0x27, False),  # Semicolon
    0x27: (0x28, False),  # Quote
    0x32: (0x29, False),  # Grave
    0x38: (0x2A, False),  # Shift
    0x2A: (0x2B, False),  # Backslash
    0x06: (0x2C, False),  # Z
    0x07: (0x2D, False),  # X
    0x08: (0x2E, False),  # C
    0x09: (0x2F, False),  # V
    0x0B: (0x30, False),  # B
    0x2D: (0x31, False),  # N
    0x2E: (0x32, False),  # M
    0x2B: (0x33, False),  # Comma
    0x2F: (0x34, False),  # Period
    0x2C: (0x35, False),  # Slash
    0x3C: (0x36, False),  # RightShift
    0x43: (0x37, False),  # KeypadMultiply
    0x3A: (0x38, False),  # Option (LeftAlt)
    0x31: (0x39, False),  # Space
    0x39: (0x3A, False),  # CapsLock
    0x7A: (0x3B, False),  # F1
    0x78: (0x3C, False),  # F2
    0x63: (0x3D, False),  # F3
    0x76: (0x3E, False),  # F4
    0x60: (0x3F, False),  # F5
    0x61: (0x40, False),  # F6
    0x62: (0x41, False),  # F7
    0x64: (0x42, False),  # F8
    0x65: (0x43, False),  # F9
    0x6D: (0x44, False),  # F10
    0x67: (0x57, False),  # F11
    0x6F: (0x58, False),  # F12
    0x4C: (0x1C, True),   # KeypadEnter
    0x3E: (0x1D, True),   # RightControl
    0x4B: (0x35, True),   # KeypadDivide
    0x3D: (0x38, True),   # RightOption
    0x73: (0x47, True),   # Home
    0x7E: (0x48, True),   # UpArrow
    0x74: (0x49, True),   # PageUp
    0x7B: (0x4B, True),   # LeftArrow
    0x7C: (0x4D, True),   # RightArrow
    0x77: (0x4F, True),   # End
    0x7D: (0x50, True),   # DownArrow
    0x79: (0x51, True),   # PageDown
    0x72: (0x52, True),   # Help (Insert)
    0x75: (0x53, True),   # ForwardDelete
    0x37: (0x5B, True),   # Command (LeftMeta)
    0x36: (0x5C, True),   # RightCommand (RightMeta)
}


def macos_vk_to_rdp_scancode(vk: int) -> tuple[int, bool] | None:
    """Convert a macOS Carbon/CGKeyCode (`kVK_*`) into an RDP `(scancode, extended)` pair."""
    return _MACOS_VK_TO_RDP.get(vk)


def gtk_key_event_to_rdp_scancode(
    hardware_keycode: int, platform: str | None = None
) -> tuple[int, bool] | None:
    """Convert a GTK4 `EventControllerKey` hardware keycode into an RDP scancode."""
    plat = (platform or sys.platform).lower()
    if plat.startswith("darwin"):
        return macos_vk_to_rdp_scancode(hardware_keycode)
    return gtk_keycode_to_rdp_scancode(hardware_keycode)


def qt_key_event_to_rdp_scancode(
    native_scan_code: int, native_virtual_key: int, platform: str | None = None
) -> tuple[int, bool] | None:
    """Convert Qt6 `QKeyEvent` native scan/virtual keycodes into an RDP scancode."""
    plat = (platform or sys.platform).lower()
    if plat.startswith("darwin"):
        return macos_vk_to_rdp_scancode(native_virtual_key)
    return gtk_keycode_to_rdp_scancode(native_scan_code)


def _read_exact(stream: BinaryIO, n: int) -> bytes | None:
    if n == 0:
        return b""
    buf = bytearray()
    while len(buf) < n:
        chunk = stream.read(n - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def read_frame(stream: BinaryIO) -> tuple[int, bytes] | None:
    """Read one `(tag, payload)` binary frame from `stream`, or `None` on EOF."""
    hdr = _read_exact(stream, 5)
    if hdr is None:
        return None
    tag, length = _HDR_STRUCT.unpack(hdr)
    if length > _MAX_FRAME_BYTES:
        raise ValueError(f"pipe frame length {length} exceeds maximum")
    payload = _read_exact(stream, length)
    if payload is None:
        return None
    return tag, payload


def parse_event(tag: int, payload: bytes) -> dict[str, object]:
    """Decode one binary event frame into a structured dict."""
    if tag == TAG_HELLO:
        info = json.loads(payload.decode("utf-8", errors="replace"))
        if not isinstance(info, dict):
            raise ValueError("TAG_HELLO payload must be a JSON object")
        return {**info, "kind": "hello"}
    if tag == TAG_RESIZE and len(payload) >= 4:
        w, h = struct.unpack(">HH", payload[:4])
        if not (1 <= w <= MAX_FRAME_WIDTH and 1 <= h <= MAX_FRAME_HEIGHT):
            raise ValueError(f"invalid resize dimensions: {w}x{h}")
        return {"kind": "resize", "width": w, "height": h}
    if tag == TAG_RGBA_RECT and len(payload) >= 8:
        x, y, w, h = struct.unpack(">HHHH", payload[:8])
        if w > MAX_FRAME_WIDTH or h > MAX_FRAME_HEIGHT:
            raise ValueError(f"invalid RGBA rect dimensions: {w}x{h}")
        rgba = payload[8:]
        if len(rgba) < w * h * 4:
            raise ValueError(f"truncated RGBA rect payload: got {len(rgba)}, need {w * h * 4}")
        return {"kind": "rgba_rect", "x": x, "y": y, "width": w, "height": h, "rgba": rgba}
    if tag == TAG_H264_FRAME and len(payload) >= 4:
        w, h = struct.unpack(">HH", payload[:4])
        if w > MAX_FRAME_WIDTH or h > MAX_FRAME_HEIGHT:
            raise ValueError(f"invalid H.264 frame dimensions: {w}x{h}")
        return {"kind": "h264", "width": w, "height": h, "nal_data": payload[4:]}
    if tag == TAG_AUDIO and len(payload) >= 10:
        codec, channels, sample_rate, ts_ms = struct.unpack(">BBII", payload[:10])
        return {
            "kind": "audio",
            "codec": codec,
            "channels": channels,
            "sample_rate": sample_rate,
            "timestamp_ms": ts_ms,
            "data": payload[10:],
        }
    if tag == TAG_CLOSED:
        return {"kind": "closed", "reason": payload.decode("utf-8", errors="replace")}
    if tag == TAG_CLIPBOARD_TEXT:
        return {"kind": "clipboard_text", "text": payload.decode("utf-8", errors="replace")}
    if tag == TAG_FILE_EVENT:
        info = json.loads(payload.decode("utf-8", errors="replace"))
        if not isinstance(info, dict):
            raise ValueError("TAG_FILE_EVENT payload must be a JSON object")
        return {**info, "kind": "file_event"}
    return {"kind": "unknown", "tag": tag, "len": len(payload)}


def encode_frame(tag: int, payload: bytes = b"") -> bytes:
    return _HDR_STRUCT.pack(tag, len(payload)) + payload


def encode_mouse_move(x: int, y: int) -> bytes:
    return encode_frame(CMD_MOUSE_MOVE, struct.pack(">HH", max(0, min(65535, x)), max(0, min(65535, y))))


def encode_mouse_button(button: int, pressed: bool) -> bytes:
    return encode_frame(CMD_MOUSE_BUTTON, struct.pack(">BB", button & 0xFF, 1 if pressed else 0))


def encode_wheel(horizontal: bool, steps: int) -> bytes:
    clamped = max(-32768, min(32767, int(steps)))
    return encode_frame(CMD_WHEEL, struct.pack(">Bh", 1 if horizontal else 0, clamped))


def encode_key(scancode: int, extended: bool, pressed: bool) -> bytes:
    return encode_frame(
        CMD_KEY,
        struct.pack(">BBB", scancode & 0x7F, 1 if extended else 0, 1 if pressed else 0),
    )


def encode_resize_req(width: int, height: int) -> bytes:
    return encode_frame(
        CMD_RESIZE_REQ,
        struct.pack(">HH", max(320, min(7680, width)), max(240, min(4320, height))),
    )


def encode_clipboard_text(text: str) -> bytes:
    data = text.encode("utf-8")
    if len(data) > 256 * 1024:
        # Truncate cleanly on a UTF-8 codepoint boundary so downstream strict
        # UTF-8 decoders never see a split multi-byte sequence.
        data = data[: 256 * 1024].decode("utf-8", errors="ignore").encode("utf-8")
    return encode_frame(CMD_CLIPBOARD_TEXT, data)


def encode_file_send(transfer_id: int, path: str) -> bytes:
    payload = json.dumps({"cmd": "send", "transfer_id": int(transfer_id), "path": path}).encode("utf-8")
    return encode_frame(CMD_FILE_CMD, payload)


def encode_file_accept(transfer_id: int, directory: str) -> bytes:
    payload = json.dumps({"cmd": "accept", "transfer_id": int(transfer_id), "dir": directory}).encode("utf-8")
    return encode_frame(CMD_FILE_CMD, payload)


def encode_file_reject(transfer_id: int, reason: str = "declined by user") -> bytes:
    payload = json.dumps({"cmd": "reject", "transfer_id": int(transfer_id), "reason": reason}).encode("utf-8")
    return encode_frame(CMD_FILE_CMD, payload)


def encode_file_cancel(transfer_id: int, reason: str = "cancelled by user") -> bytes:
    payload = json.dumps({"cmd": "cancel", "transfer_id": int(transfer_id), "reason": reason}).encode("utf-8")
    return encode_frame(CMD_FILE_CMD, payload)


def encode_quit() -> bytes:
    return encode_frame(CMD_QUIT)
