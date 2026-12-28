// Pure-JS PQPN screenshare E2E channel, host trust (kuipa fleet seal + TOFU),
// and minimal plain-in-e2e IronRDP client (MS-RDPEGFX AVC420/BGRA +
// AUDIO_PLAYBACK_DVC Opus/PCM + DisplayControl + Fast-Path input).

import {
  FRAME_KIND,
  SUITE_768,
  concatBytes,
  startClientHandshake,
  verifyFleetAttestation,
} from "./pqpn-proto.js";

const ENC = new TextEncoder();
const DEC = new TextDecoder();
const FT_DEC = new TextDecoder("utf-8", { fatal: true });

const MAX_WIRE_MSG = 131_072;
const INNER_CHUNK_MAX = 65_280;
const MAX_DVC_MSG = 16 * 1024 * 1024;
const MAX_DVC_PARTIALS = 64;

// ── Shared binary helpers ───────────────────────────────────────────────────

function u16LE(v) {
  return new Uint8Array([v & 0xff, (v >>> 8) & 0xff]);
}

function u16BE(v) {
  return new Uint8Array([(v >>> 8) & 0xff, v & 0xff]);
}

function u32LE(v) {
  return new Uint8Array([v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff]);
}

function u32BE(v) {
  return new Uint8Array([(v >>> 24) & 0xff, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff]);
}

function readU16LE(b, o) {
  return b[o] | (b[o + 1] << 8);
}

function readU16BE(b, o) {
  return (b[o] << 8) | b[o + 1];
}

function readU32LE(b, o) {
  return (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
}

function readU32BE(b, o) {
  return ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;
}

// ── Host identity trust (kuipa fleet seal + TOFU) ───────────────────────────

export function shortPeerFingerprint(peerId) {
  const clean = String(peerId ?? "").trim().toUpperCase();
  if (clean.length < 12) return clean;
  return `${clean.slice(0, 4)}-${clean.slice(4, 8)}-${clean.slice(8, 12)}`;
}

export function parseTrustedSealsInput(text) {
  const entries = String(text ?? "")
    .split(/[\n,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  const out = [];
  for (const raw of entries) {
    // Supported formats:
    //   name:seal_id:pubkey_or_peer_id
    //   seal_id=pubkey_or_peer_id
    //   seal_id:pubkey_or_peer_id
    const eqIdx = raw.indexOf("=");
    if (eqIdx > 0) {
      const left = raw.slice(0, eqIdx).trim();
      const pubkeyOrPeerId = raw.slice(eqIdx + 1).trim();
      const colonIdx = left.indexOf(":");
      const name = colonIdx > 0 ? left.slice(0, colonIdx).trim() : "";
      const sealId = colonIdx > 0 ? left.slice(colonIdx + 1).trim() : left;
      if (!sealId || !pubkeyOrPeerId) {
        throw new Error(`Invalid trusted fleet seal entry "${raw}" (expected seal_id=pubkey_or_peer_id)`);
      }
      out.push({ name: name || sealId.slice(0, 8), seal_id: sealId, pubkey_or_peer_id: pubkeyOrPeerId });
      continue;
    }
    const parts = raw.split(":").map((s) => s.trim());
    if (parts.length === 2 && parts[0] && parts[1]) {
      out.push({ name: parts[0].slice(0, 8), seal_id: parts[0], pubkey_or_peer_id: parts[1] });
      continue;
    }
    if (parts.length >= 3 && parts[0] && parts[1] && parts.slice(2).join(":")) {
      out.push({
        name: parts[0],
        seal_id: parts[1],
        pubkey_or_peer_id: parts.slice(2).join(":"),
      });
      continue;
    }
    throw new Error(
      `Invalid trusted fleet seal entry "${raw}" (expected name:seal_id:pubkey_or_peer_id or seal_id=pubkey_or_peer_id)`,
    );
  }
  return out;
}

export async function verifyScreenshareHostTrust({
  mode = "kuipa-seal-or-tofu",
  trustedSeals = [],
  knownHosts = {},
  gatewayPeerId,
  hostName,
  hostPeerId,
  suite = SUITE_768,
  handshakeHash,
  attestation = null,
  confirmNewTofu = async () => false,
}) {
  const normHost = String(hostPeerId ?? "").trim().toLowerCase();
  const normHostName = String(hostName ?? normHost).trim();
  const key = `${String(gatewayPeerId ?? "").toLowerCase()}:${normHostName}`;

  if (mode !== "tofu" && attestation) {
    const sealName = await verifyFleetAttestation({
      attestation,
      trustedSeals,
      suite,
      hostPeerId: normHost,
      handshakeHash,
    });
    return { kind: "fleet-seal", sealName, label: `kuipa fleet seal (${sealName})` };
  }
  if (mode === "kuipa-seal") {
    throw new Error(
      `Host ${normHostName} did not present a trusted kuipa fleet seal attestation (mode = kuipa-seal)`,
    );
  }

  const pinned = knownHosts[key];
  if (pinned) {
    const pinnedPeerId = String(pinned.hostPeerId ?? pinned.peerId ?? "").trim().toLowerCase();
    if (pinnedPeerId !== normHost) {
      throw new Error(
        `HOST KEY CHANGED for ${normHostName}! Expected ${shortPeerFingerprint(pinnedPeerId)}, got ${shortPeerFingerprint(normHost)}.`,
      );
    }
    return { kind: "tofu-pinned", label: `TOFU pinned (${shortPeerFingerprint(normHost)})` };
  }

  const accepted = await confirmNewTofu({
    hostName: normHostName,
    hostPeerId: normHost,
    fingerprint: shortPeerFingerprint(normHost),
  });
  if (!accepted) {
    throw new Error(`Rejected untrusted screenshare host ${normHostName}`);
  }
  return {
    kind: "tofu-new",
    pinKey: key,
    pinRecord: {
      gatewayPeerId: String(gatewayPeerId ?? "").toLowerCase(),
      hostName: normHostName,
      hostPeerId: normHost,
      firstSeen: Date.now(),
    },
    label: `TOFU pinned (${shortPeerFingerprint(normHost)})`,
  };
}

export function verifyHandoffBinding(handoff, expected) {
  const expSession = String(expected?.sessionId ?? "").trim();
  const expProfile = String(expected?.profile ?? "").trim();
  const expGw = String(expected?.gatewayPeerId ?? "").trim().toLowerCase();
  if (!expSession || !expProfile || !expGw) {
    throw new Error("Missing expected E2E handoff binding fields");
  }
  if (
    handoff.session_id !== expSession ||
    handoff.profile !== expProfile ||
    String(handoff.gateway_peer_id ?? "").trim().toLowerCase() !== expGw
  ) {
    throw new Error(
      `E2E handoff binding mismatch (expected session=${expSession}, profile=${expProfile}, gw=${expGw}; got session=${handoff.session_id}, profile=${handoff.profile}, gw=${handoff.gateway_peer_id})`,
    );
  }
}

// ── Inner nested E2E pqpn/v1 channel over a spliced TcpOpen stream ──────────

export class E2eInnerChannel {
  constructor(stream, initialChunks = []) {
    this.stream = stream;
    this.buf = new Uint8Array(0);
    this.msgQueue = [];
    this.waiters = [];
    this.closed = false;
    this.session = null;
    this.handshakeHash = null;
    this.hostPeerId = null;
    this._sendQueue = Promise.resolve();

    this.stream.setHandlers({
      onData: (chunk) => this._ingest(chunk),
      onClose: () => {
        this.closed = true;
        while (this.waiters.length > 0) {
          this.waiters.shift().resolve(null);
        }
      },
    });
    for (const c of initialChunks) this._ingest(c);
  }

  _enqueueSend(fn) {
    const next = this._sendQueue.then(fn, fn);
    this._sendQueue = next.catch(() => {});
    return next;
  }

  _ingest(chunk) {
    this.buf = concatBytes(this.buf, chunk);
    while (this.buf.length >= 4) {
      const len = readU32BE(this.buf, 0);
      if (len > MAX_WIRE_MSG) {
        this.closed = true;
        const err = new Error(`Inner E2E frame length ${len} exceeds limit`);
        while (this.waiters.length > 0) this.waiters.shift().reject(err);
        return;
      }
      if (this.buf.length < 4 + len) break;
      const msg = this.buf.slice(4, 4 + len);
      this.buf = this.buf.slice(4 + len);
      if (this.waiters.length > 0) {
        this.waiters.shift().resolve(msg);
      } else {
        this.msgQueue.push(msg);
      }
    }
  }

  async _sendMsgRaw(payload) {
    if (payload.length > MAX_WIRE_MSG) {
      throw new Error("Inner E2E message exceeds wire limit");
    }
    const framed = concatBytes(u32BE(payload.length), payload);
    for (let off = 0; off < framed.length; off += 65_536) {
      await this.stream.send(framed.subarray(off, Math.min(framed.length, off + 65_536)));
    }
  }

  _sendMsg(payload) {
    return this._enqueueSend(() => this._sendMsgRaw(payload));
  }

  async _recvMsg() {
    if (this.msgQueue.length > 0) return this.msgQueue.shift();
    if (this.closed) return null;
    return new Promise((resolve, reject) => {
      this.waiters.push({ resolve, reject });
    });
  }

  async handshake({ suite = SUITE_768, clientIdentity, expectedHostPeerId }) {
    const hs = await startClientHandshake(suite, clientIdentity, expectedHostPeerId);
    await this._sendMsg(hs.clientHelloBytes);
    const shBytes = await this._recvMsg();
    if (!shBytes) throw new Error("Host closed E2E channel before ServerHello");
    const done = await hs.finishHandshake(shBytes);
    await this._sendMsg(done.clientFinishBytes);
    this.session = done.session;
    this.handshakeHash = done.handshakeHash;
    this.hostPeerId = done.gatewayPeerId;
    return { hostPeerId: this.hostPeerId, handshakeHash: this.handshakeHash };
  }

  sendData(bytes) {
    const data = bytes instanceof Uint8Array ? bytes : ENC.encode(String(bytes));
    return this._enqueueSend(async () => {
      if (this.closed || !this.session) {
        throw new Error("Inner E2E channel is closed");
      }
      for (let off = 0; off < data.length; off += INNER_CHUNK_MAX) {
        const chunk = data.subarray(off, Math.min(data.length, off + INNER_CHUNK_MAX));
        const wire = await this.session.sealFrame(FRAME_KIND.TcpData, 1, chunk);
        await this._sendMsgRaw(wire);
      }
    });
  }

  async recvData() {
    while (true) {
      const wire = await this._recvMsg();
      if (!wire) return null;
      const frame = await this.session.openFrame(wire);
      if (frame.kind === FRAME_KIND.TcpData) return frame.payload;
      if (frame.kind === FRAME_KIND.Close || frame.kind === FRAME_KIND.TcpClose) return null;
    }
  }

  async recvHandoff() {
    const payload = await this.recvData();
    if (!payload) throw new Error("Host closed E2E channel before E2eHandoff");
    return JSON.parse(DEC.decode(payload));
  }

  async sendViewerConfirm({ sessionId, profile, gatewayPeerId }) {
    const json = JSON.stringify({
      session_id: sessionId,
      profile,
      gateway_peer_id: gatewayPeerId,
    });
    await this.sendData(ENC.encode(json));
  }

  async close() {
    if (this.closed) return;
    this.closed = true;
    try {
      await this._enqueueSend(async () => {
        if (this.session) {
          const wire = await this.session.sealFrame(FRAME_KIND.Close, 0, new Uint8Array(0));
          await this._sendMsgRaw(wire);
        }
      });
    } catch {
      // ignore close errors
    }
    await this.stream.close();
  }
}

// ── DOM KeyboardEvent.code -> AT-Set1 (scancode, extended) ──────────────────

const DOM_CODE_MAP = Object.freeze({
  Escape: [0x01, false],
  Digit1: [0x02, false],
  Digit2: [0x03, false],
  Digit3: [0x04, false],
  Digit4: [0x05, false],
  Digit5: [0x06, false],
  Digit6: [0x07, false],
  Digit7: [0x08, false],
  Digit8: [0x09, false],
  Digit9: [0x0a, false],
  Digit0: [0x0b, false],
  Minus: [0x0c, false],
  Equal: [0x0d, false],
  Backspace: [0x0e, false],
  Tab: [0x0f, false],
  KeyQ: [0x10, false],
  KeyW: [0x11, false],
  KeyE: [0x12, false],
  KeyR: [0x13, false],
  KeyT: [0x14, false],
  KeyY: [0x15, false],
  KeyU: [0x16, false],
  KeyI: [0x17, false],
  KeyO: [0x18, false],
  KeyP: [0x19, false],
  BracketLeft: [0x1a, false],
  BracketRight: [0x1b, false],
  Enter: [0x1c, false],
  ControlLeft: [0x1d, false],
  KeyA: [0x1e, false],
  KeyS: [0x1f, false],
  KeyD: [0x20, false],
  KeyF: [0x21, false],
  KeyG: [0x22, false],
  KeyH: [0x23, false],
  KeyJ: [0x24, false],
  KeyK: [0x25, false],
  KeyL: [0x26, false],
  Semicolon: [0x27, false],
  Quote: [0x28, false],
  Backquote: [0x29, false],
  ShiftLeft: [0x2a, false],
  Backslash: [0x2b, false],
  KeyZ: [0x2c, false],
  KeyX: [0x2d, false],
  KeyC: [0x2e, false],
  KeyV: [0x2f, false],
  KeyB: [0x30, false],
  KeyN: [0x31, false],
  KeyM: [0x32, false],
  Comma: [0x33, false],
  Period: [0x34, false],
  Slash: [0x35, false],
  ShiftRight: [0x36, false],
  NumpadMultiply: [0x37, false],
  AltLeft: [0x38, false],
  Space: [0x39, false],
  CapsLock: [0x3a, false],
  F1: [0x3b, false],
  F2: [0x3c, false],
  F3: [0x3d, false],
  F4: [0x3e, false],
  F5: [0x3f, false],
  F6: [0x40, false],
  F7: [0x41, false],
  F8: [0x42, false],
  F9: [0x43, false],
  F10: [0x44, false],
  F11: [0x57, false],
  F12: [0x58, false],
  NumpadEnter: [0x1c, true],
  ControlRight: [0x1d, true],
  NumpadDivide: [0x35, true],
  AltRight: [0x38, true],
  Home: [0x47, true],
  ArrowUp: [0x48, true],
  PageUp: [0x49, true],
  ArrowLeft: [0x4b, true],
  ArrowRight: [0x4d, true],
  End: [0x4f, true],
  ArrowDown: [0x50, true],
  PageDown: [0x51, true],
  Insert: [0x52, true],
  Delete: [0x53, true],
  MetaLeft: [0x5b, true],
  MetaRight: [0x5c, true],
  ContextMenu: [0x5d, true],
});

export function domCodeToRdpScancode(code) {
  return DOM_CODE_MAP[code] ?? null;
}

// ── Fast-Path Input Encoders ────────────────────────────────────────────────

function wrapFastPathInput(eventBytes) {
  // Header: action=0 (FastPath), numEvents=1 -> byte 0 = 0x04
  const total = 2 + eventBytes.length;
  if (total < 128) {
    return concatBytes(new Uint8Array([0x04, total]), eventBytes);
  }
  const len = total + 1;
  return concatBytes(new Uint8Array([0x04, 0x80 | ((len >>> 8) & 0x7f), len & 0xff]), eventBytes);
}

export function encodeFastPathKey(scancode, extended, pressed) {
  let flags = 0;
  if (!pressed) flags |= 0x01; // FASTPATH_INPUT_KBDFLAGS_RELEASE
  if (extended) flags |= 0x02; // FASTPATH_INPUT_KBDFLAGS_EXTENDED
  // eventCode = 0 (FASTPATH_INPUT_EVENT_SCANCODE), flags in lower 5 bits
  return wrapFastPathInput(new Uint8Array([flags & 0x1f, scancode & 0x7f]));
}

export function encodeFastPathMouse(pointerFlags, x, y) {
  const cx = Math.max(0, Math.min(65535, Math.round(x)));
  const cy = Math.max(0, Math.min(65535, Math.round(y)));
  // eventCode = 1 (FASTPATH_INPUT_EVENT_MOUSE) -> eventHeader = 1 << 5 = 0x20
  return wrapFastPathInput(concatBytes(new Uint8Array([0x20]), u16LE(pointerFlags), u16LE(cx), u16LE(cy)));
}

export function encodeFastPathMouseMove(x, y) {
  return encodeFastPathMouse(0x0800, x, y); // PTRFLAGS_MOVE
}

export function encodeFastPathMouseButton(button, pressed, x, y) {
  const down = pressed ? 0x8000 : 0;
  if (button === 1) return encodeFastPathMouse(0x1000 | down, x, y);
  if (button === 2) return encodeFastPathMouse(0x4000 | down, x, y);
  if (button === 3) return encodeFastPathMouse(0x2000 | down, x, y);
  // Extended buttons (X1=4, X2=5) use eventCode = 2 (0x40)
  const xflag = (button === 4 ? 0x0001 : 0x0002) | down;
  const cx = Math.max(0, Math.min(65535, Math.round(x)));
  const cy = Math.max(0, Math.min(65535, Math.round(y)));
  return wrapFastPathInput(concatBytes(new Uint8Array([0x40]), u16LE(xflag), u16LE(cx), u16LE(cy)));
}

export function encodeFastPathWheel(horizontal, steps, x, y) {
  const base = horizontal ? 0x0400 : 0x0200; // HWHEEL / WHEEL
  // MS-RDPBCGR 2.2.8.1.1.3.1.1.3: 9-bit signed two's complement rotation units (-256..255).
  const delta = Math.max(-256, Math.min(255, Math.round(steps) * 120));
  return encodeFastPathMouse(base | (delta & 0x01ff), x, y);
}

// ── Minimal plain-in-e2e IronRDP Client (EGFX + AUDIO_PLAYBACK_DVC + DISP) ──

const EGFX_NAME = "Microsoft::Windows::RDS::Graphics";
const AUDIO_DVC_NAME = "AUDIO_PLAYBACK_DVC";
const DISP_DVC_NAME = "Microsoft::Windows::RDS::DisplayControl";
export const FILE_TRANSFER_DVC_NAME = "PQPN_FILE_TRANSFER";
export const FILE_DROP_CONNECT_PREFIX = "@pqpn-file-connect/";

const FT_PROTO_VERSION = 1;
const FT_TAG_OFFER = 0x01;
const FT_TAG_ACCEPT = 0x02;
const FT_TAG_REJECT = 0x03;
const FT_TAG_CHUNK = 0x04;
const FT_TAG_CREDIT = 0x05;
const FT_TAG_FINISH = 0x06;
const FT_TAG_COMPLETE = 0x07;
const FT_TAG_CANCEL = 0x08;
const FT_DEFAULT_CHUNK = 48 * 1024;
const FT_MAX_CHUNK = 256 * 1024;
const FT_DEFAULT_WINDOW = 8;
const FT_MAX_REASON_BYTES = 512;
const FT_MAX_CONCURRENT = 4;
export const FT_MAX_BROWSER_FILE = 64 * 1024 * 1024;
export const FT_MAX_BROWSER_SESSION = 256 * 1024 * 1024;

const FT_VALID_POLICIES = new Set(["disabled", "to-host", "from-host", "bidirectional"]);

/**
 * Intersect two directional file transfer policies (e.g. gateway DLP ceiling
 * and host handoff). Unknown or missing values fail closed to `"disabled"`.
 */
export function intersectFileTransferPolicy(a, b) {
  const pa = FT_VALID_POLICIES.has(a) ? a : "disabled";
  const pb = FT_VALID_POLICIES.has(b) ? b : "disabled";
  const toHost =
    (pa === "to-host" || pa === "bidirectional") &&
    (pb === "to-host" || pb === "bidirectional");
  const fromHost =
    (pa === "from-host" || pa === "bidirectional") &&
    (pb === "from-host" || pb === "bidirectional");
  if (toHost && fromHost) return "bidirectional";
  if (toHost) return "to-host";
  if (fromHost) return "from-host";
  return "disabled";
}

function truncateUtf8(str, maxBytes) {
  const s = String(str ?? "");
  const full = ENC.encode(s);
  if (full.length <= maxBytes) return full;
  let out = "";
  let used = 0;
  for (const ch of s) {
    const chBytes = ENC.encode(ch).length;
    if (used + chBytes > maxBytes) break;
    out += ch;
    used += chBytes;
  }
  return ENC.encode(out);
}

const WINDOWS_RESERVED_STEMS = new Set([
  "CON",
  "PRN",
  "AUX",
  "NUL",
  "COM1",
  "COM2",
  "COM3",
  "COM4",
  "COM5",
  "COM6",
  "COM7",
  "COM8",
  "COM9",
  "LPT1",
  "LPT2",
  "LPT3",
  "LPT4",
  "LPT5",
  "LPT6",
  "LPT7",
  "LPT8",
  "LPT9",
]);

export function sanitizeFileName(raw) {
  const s = String(raw ?? "");
  const bytes = ENC.encode(s);
  if (bytes.length === 0 || bytes.length > 255) {
    throw new Error("File name must be 1..=255 UTF-8 bytes");
  }
  if (s === "." || s === ".." || s.trim() !== s || s.endsWith(".")) {
    throw new Error(`Unsafe file name "${s}"`);
  }
  const lower = s.toLowerCase();
  if (lower.startsWith(".pqpn-xfer-") && lower.endsWith(".part")) {
    throw new Error(`Reserved staging file name "${s}"`);
  }
  const stem = s.split(".", 1)[0].toUpperCase();
  if (WINDOWS_RESERVED_STEMS.has(stem)) {
    throw new Error(`Reserved device file name "${s}"`);
  }
  for (const ch of s) {
    const cp = ch.codePointAt(0);
    if (
      ch === "/" ||
      ch === "\\" ||
      ch === ":" ||
      ch === "<" ||
      ch === ">" ||
      ch === '"' ||
      ch === "|" ||
      ch === "?" ||
      ch === "*" ||
      cp < 0x20 ||
      cp === 0x7f ||
      (cp >= 0x80 && cp <= 0x9f) ||
      (cp >= 0x200b && cp <= 0x200f) ||
      (cp >= 0x202a && cp <= 0x202e) ||
      (cp >= 0x2066 && cp <= 0x2069) ||
      cp === 0xfeff
    ) {
      throw new Error(`File name "${s}" contains forbidden characters`);
    }
  }
  return s;
}

function u64BE(val) {
  const big = BigInt(val);
  if (big < 0n || big > 0xffffffffffffffffn) {
    throw new Error("u64 value out of range");
  }
  const b = new Uint8Array(8);
  for (let i = 7; i >= 0; i--) {
    b[i] = Number((big >> BigInt((7 - i) * 8)) & 0xffn);
  }
  return b;
}

function readU64BE(bytes, off) {
  let v = 0n;
  for (let i = 0; i < 8; i++) {
    v = (v << 8n) | BigInt(bytes[off + i]);
  }
  if (v > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new Error("File size exceeds safe JavaScript integer range");
  }
  return Number(v);
}

export function encodeTransferFrame(frame) {
  const tid = frame.transferId >>> 0;
  if (tid === 0) throw new Error("transferId must be non-zero");
  const hdr = (tag) => concatBytes(new Uint8Array([FT_PROTO_VERSION, tag]), u32BE(tid));
  switch (frame.kind) {
    case "offer": {
      const name = sanitizeFileName(frame.name);
      const nb = ENC.encode(name);
      return concatBytes(hdr(FT_TAG_OFFER), u64BE(frame.sizeBytes), u16BE(nb.length), nb);
    }
    case "accept":
      return concatBytes(hdr(FT_TAG_ACCEPT), u32BE(frame.chunkBytes ?? FT_DEFAULT_CHUNK), u16BE(frame.windowChunks ?? FT_DEFAULT_WINDOW));
    case "reject": {
      const rb = truncateUtf8(frame.reason, FT_MAX_REASON_BYTES);
      return concatBytes(hdr(FT_TAG_REJECT), u16BE(rb.length), rb);
    }
    case "chunk": {
      if (!frame.data || frame.data.length === 0 || frame.data.length > FT_MAX_CHUNK) {
        throw new Error(`Invalid chunk length ${frame.data?.length ?? 0}`);
      }
      return concatBytes(hdr(FT_TAG_CHUNK), u32BE(frame.seq >>> 0), frame.data);
    }
    case "credit":
      return concatBytes(hdr(FT_TAG_CREDIT), u16BE(frame.grantedChunks));
    case "finish":
      return concatBytes(hdr(FT_TAG_FINISH), frame.sha256);
    case "complete":
      return hdr(FT_TAG_COMPLETE);
    case "cancel": {
      const rb = truncateUtf8(frame.reason, FT_MAX_REASON_BYTES);
      return concatBytes(hdr(FT_TAG_CANCEL), u16BE(rb.length), rb);
    }
    default:
      throw new Error(`Unknown transfer frame kind: ${frame.kind}`);
  }
}

export function decodeTransferFrame(bytes) {
  if (bytes.length < 6) throw new Error("Truncated file transfer frame");
  if (bytes[0] !== FT_PROTO_VERSION) {
    throw new Error(`Unsupported file transfer version ${bytes[0]}`);
  }
  const tag = bytes[1];
  const transferId = readU32BE(bytes, 2);
  if (transferId === 0) throw new Error("Invalid file transfer ID 0");
  const body = bytes.subarray(6);
  switch (tag) {
    case FT_TAG_OFFER: {
      if (body.length < 10) throw new Error("Truncated Offer frame");
      const sizeBytes = readU64BE(body, 0);
      const nlen = readU16BE(body, 8);
      if (body.length !== 10 + nlen) throw new Error("Offer frame length mismatch");
      const name = sanitizeFileName(FT_DEC.decode(body.subarray(10)));
      return { kind: "offer", transferId, sizeBytes, name };
    }
    case FT_TAG_ACCEPT: {
      if (body.length !== 6) throw new Error("Invalid Accept frame length");
      const chunkBytes = readU32BE(body, 0);
      const windowChunks = readU16BE(body, 4);
      if (windowChunks === 0 || chunkBytes < 4096 || chunkBytes > FT_MAX_CHUNK) {
        throw new Error("Invalid Accept parameters");
      }
      return { kind: "accept", transferId, chunkBytes, windowChunks };
    }
    case FT_TAG_REJECT: {
      if (body.length < 2) throw new Error("Truncated Reject frame");
      const len = readU16BE(body, 0);
      if (len > FT_MAX_REASON_BYTES || body.length !== 2 + len) {
        throw new Error("Reject length mismatch");
      }
      return { kind: "reject", transferId, reason: FT_DEC.decode(body.subarray(2)) };
    }
    case FT_TAG_CHUNK: {
      if (body.length < 4) throw new Error("Truncated Chunk frame");
      const seq = readU32BE(body, 0);
      const dataLen = body.length - 4;
      if (dataLen === 0 || dataLen > FT_MAX_CHUNK) {
        throw new Error(`Invalid Chunk payload length ${dataLen}`);
      }
      return { kind: "chunk", transferId, seq, data: body.slice(4) };
    }
    case FT_TAG_CREDIT: {
      if (body.length !== 2) throw new Error("Invalid Credit frame");
      const grantedChunks = readU16BE(body, 0);
      if (grantedChunks === 0) throw new Error("Zero Credit grant");
      return { kind: "credit", transferId, grantedChunks };
    }
    case FT_TAG_FINISH: {
      if (body.length !== 32) throw new Error("Invalid Finish digest length");
      return { kind: "finish", transferId, sha256: body.slice(0, 32) };
    }
    case FT_TAG_COMPLETE:
      if (body.length !== 0) throw new Error("Unexpected Complete payload");
      return { kind: "complete", transferId };
    case FT_TAG_CANCEL: {
      if (body.length < 2) throw new Error("Truncated Cancel frame");
      const len = readU16BE(body, 0);
      if (len > FT_MAX_REASON_BYTES || body.length !== 2 + len) {
        throw new Error("Cancel length mismatch");
      }
      return { kind: "cancel", transferId, reason: FT_DEC.decode(body.subarray(2)) };
    }
    default:
      throw new Error(`Unknown file transfer tag 0x${tag.toString(16)}`);
  }
}

async function sha256Bytes(data) {
  const digest = await globalThis.crypto.subtle.digest("SHA-256", data);
  return new Uint8Array(digest);
}

function ctEqBytes(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

export function encodeStreamTransferFrame(frame) {
  const raw = encodeTransferFrame(frame);
  return concatBytes(u32BE(raw.length), raw);
}

export function decodeStreamTransferFrame(buf) {
  if (buf.length < 4) return null;
  const len = readU32BE(buf, 0);
  if (len === 0 || len > 512 * 1024) {
    throw new Error(`Invalid file transfer stream frame length ${len}`);
  }
  if (buf.length < 4 + len) return null;
  const frame = decodeTransferFrame(buf.subarray(4, 4 + len));
  return { frame, consumed: 4 + len };
}

export async function sendFileDropOverE2e({
  e2e,
  name: rawName,
  bytes,
  maxFileBytes = FT_MAX_BROWSER_FILE,
  onProgress,
}) {
  const name = sanitizeFileName(rawName);
  const data = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (data.length > maxFileBytes) {
    throw new Error(`File exceeds ${maxFileBytes}-byte transfer limit`);
  }
  const transferId = 1;
  await e2e.sendData(
    encodeStreamTransferFrame({ kind: "offer", transferId, sizeBytes: data.length, name }),
  );

  let rxBuf = new Uint8Array(0);
  const nextFrame = async () => {
    while (true) {
      const parsed = decodeStreamTransferFrame(rxBuf);
      if (parsed) {
        rxBuf = rxBuf.subarray(parsed.consumed);
        return parsed.frame;
      }
      const chunk = await e2e.recvData();
      if (!chunk) return null;
      rxBuf = concatBytes(rxBuf, chunk);
    }
  };

  // Explicit state machine: "awaiting_accept" -> "streaming" -> "awaiting_complete"
  let phase = "awaiting_accept";
  let offset = 0;
  let seq = 0;
  let chunkBytes = FT_DEFAULT_CHUNK;
  let credits = 0;
  const maxCredits = FT_DEFAULT_WINDOW * 2;

  const pump = async () => {
    if (phase !== "streaming") return;
    while (offset < data.length && credits > 0) {
      const end = Math.min(data.length, offset + chunkBytes);
      const slice = data.subarray(offset, end);
      await e2e.sendData(
        encodeStreamTransferFrame({ kind: "chunk", transferId, seq: seq++, data: slice }),
      );
      offset = end;
      credits--;
      onProgress?.({ transferId, outbound: true, transferredBytes: offset, totalBytes: data.length });
    }
    if (offset >= data.length && phase === "streaming") {
      phase = "awaiting_complete";
      const sha256 = await sha256Bytes(data);
      await e2e.sendData(encodeStreamTransferFrame({ kind: "finish", transferId, sha256 }));
    }
  };

  while (true) {
    const frame = await nextFrame();
    if (!frame) throw new Error("Peer closed file-drop channel before completion");
    if (frame.transferId !== transferId) continue;
    if (frame.kind === "accept") {
      if (phase !== "awaiting_accept") continue;
      phase = "streaming";
      chunkBytes = Math.min(FT_DEFAULT_CHUNK, Math.max(4096, frame.chunkBytes));
      credits = Math.min(maxCredits, frame.windowChunks);
      await pump();
    } else if (frame.kind === "credit") {
      if (phase !== "streaming") {
        throw new Error("Peer sent unexpected Credit before Accept or after Finish");
      }
      credits = Math.min(maxCredits, credits + frame.grantedChunks);
      await pump();
    } else if (frame.kind === "complete") {
      if (phase !== "awaiting_complete") {
        throw new Error("Peer sent premature Complete before Finish");
      }
      return { name, sizeBytes: data.length };
    } else if (frame.kind === "reject" || frame.kind === "cancel") {
      throw new Error(frame.reason || `transfer ${frame.kind}`);
    }
  }
}

const CMD_WIRE_TO_SURFACE_1 = 0x0001;
const CMD_CREATE_SURFACE = 0x0009;
const CMD_DELETE_SURFACE = 0x000a;
const CMD_END_FRAME = 0x000c;
const CMD_FRAME_ACKNOWLEDGE = 0x000d;
const CMD_RESET_GRAPHICS = 0x000e;
const CMD_CAPS_ADVERTISE = 0x0012;

const CODEC_UNCOMPRESSED = 0x0000;
const CODEC_AVC420 = 0x000b;
const WAVE_FORMAT_PCM = 0x0001;
const WAVE_FORMAT_OPUS = 0x704f;

function tpktX224Data(payload) {
  const total = 7 + payload.length;
  return concatBytes(new Uint8Array([0x03, 0x00, (total >>> 8) & 0xff, total & 0xff, 0x02, 0xf0, 0x80]), payload);
}

function berLength(len) {
  if (len < 0x80) return new Uint8Array([len]);
  if (len < 0x100) return new Uint8Array([0x81, len]);
  return new Uint8Array([0x82, (len >>> 8) & 0xff, len & 0xff]);
}

function berWrap(tag, content) {
  return concatBytes(new Uint8Array([tag]), berLength(content.length), content);
}

function berAppWrap(appTag, content) {
  return concatBytes(new Uint8Array([0x7f, appTag]), berLength(content.length), content);
}

function berInt(val) {
  if (val < 0x80) return new Uint8Array([0x02, 0x01, val]);
  if (val < 0x8000) return new Uint8Array([0x02, 0x02, (val >>> 8) & 0xff, val & 0xff]);
  return new Uint8Array([0x02, 0x03, (val >>> 16) & 0xff, (val >>> 8) & 0xff, val & 0xff]);
}

function mcsDomainParams(maxCh, maxUsers, maxTok, maxPdu) {
  return berWrap(
    0x30,
    concatBytes(
      berInt(maxCh),
      berInt(maxUsers),
      berInt(maxTok),
      berInt(1),
      berInt(0),
      berInt(1),
      berInt(maxPdu),
      berInt(2),
    ),
  );
}

function perLength(len) {
  if (len < 0x80) return new Uint8Array([len]);
  return new Uint8Array([0x80 | ((len >>> 8) & 0x3f), len & 0xff]);
}

export function buildMcsConnectInitial(width, height) {
  // CS_CORE (0xC001) - 144-byte client core data ending at supportedColorDepths
  // (matches ironrdp-pdu ClientCoreData with early_capability_flags: None).
  const core = new Uint8Array(144);
  const dv = new DataView(core.buffer);
  dv.setUint16(0, 0xc001, true);
  dv.setUint16(2, 144, true);
  dv.setUint32(4, 0x00080004, true); // RDP V5+
  dv.setUint16(8, width, true);
  dv.setUint16(10, height, true);
  dv.setUint16(12, 0xca01, true); // colorDepth 8bpp
  dv.setUint16(14, 0xaa03, true); // SASSequence
  dv.setUint32(16, 0x0409, true); // keyboardLayout
  dv.setUint32(20, 1, true); // clientBuild
  // clientName UTF-16LE ("pqpn-web")
  const cname = "pqpn-web";
  for (let i = 0; i < cname.length; i++) dv.setUint16(24 + i * 2, cname.charCodeAt(i), true);
  dv.setUint32(56, 4, true); // IBM enhanced keyboard
  dv.setUint32(64, 12, true); // 12 F-keys
  dv.setUint16(132, 0xca01, true); // postBeta2ColorDepth
  dv.setUint16(134, 1, true); // clientProductId
  dv.setUint16(140, 0x0018, true); // highColorDepth 24bpp
  dv.setUint16(142, 0x0007, true); // supportedColorDepths

  // CS_SECURITY (0xC002)
  const sec = new Uint8Array(12);
  const sdv = new DataView(sec.buffer);
  sdv.setUint16(0, 0xc002, true);
  sdv.setUint16(2, 12, true);

  // CS_NET (0xC003) advertising drdynvc
  const net = new Uint8Array(8 + 12);
  const ndv = new DataView(net.buffer);
  ndv.setUint16(0, 0xc003, true);
  ndv.setUint16(2, 20, true);
  ndv.setUint32(4, 1, true); // channelCount = 1
  const chName = ENC.encode("drdynvc\0");
  net.set(chName, 8);
  ndv.setUint32(16, 0x80000000, true); // CHANNEL_OPTION_INITIALIZED

  const gccData = concatBytes(core, sec, net);

  // GCC ConferenceCreateRequest T.124 PER header (CONFERENCE_REQUEST_CONNECT_PDU_SIZE = 12)
  const t124Prefix = new Uint8Array([
    0x00, 0x05, 0x00, 0x14, 0x7c, 0x00, 0x01,
  ]);
  const gccBodyPrefix = new Uint8Array([
    0x00, 0x08, 0x00, 0x10, 0x00, 0x01, 0xc0, 0x00, 0x44, 0x75, 0x63, 0x61,
  ]);
  const gccInner = concatBytes(gccBodyPrefix, perLength(gccData.length), gccData);
  const gcc = concatBytes(t124Prefix, perLength(gccData.length + 12), gccInner);
  const userData = berWrap(0x04, gcc);

  const ci = berAppWrap(
    101,
    concatBytes(
      berWrap(0x04, new Uint8Array([0x01])), // callingDomainSelector
      berWrap(0x04, new Uint8Array([0x01])), // calledDomainSelector
      new Uint8Array([0x01, 0x01, 0xff]), // upwardFlag = true
      mcsDomainParams(34, 2, 0, 65535),
      mcsDomainParams(1, 1, 1, 1056),
      mcsDomainParams(65535, 64535, 65535, 65535),
      userData,
    ),
  );
  return tpktX224Data(ci);
}

function encodeMcsSendDataRequest(initiator, channelId, payload) {
  // PER SendDataRequest: 0x64 (choice 25), initiator-1001 (u16be), channelId (u16be), priority=0x70, PER len
  const hdr = concatBytes(
    new Uint8Array([0x64]),
    u16BE(initiator - 1001),
    u16BE(channelId),
    new Uint8Array([0x70]),
    perLength(payload.length),
  );
  return tpktX224Data(concatBytes(hdr, payload));
}

const SVC_MAX_CHUNK = 1600;

function encodeSvcChunk(initiator, channelId, payload) {
  if (payload.length <= SVC_MAX_CHUNK) {
    // Single-chunk SVC: length (u32le) + flags (FIRST|LAST = 0x03)
    const svc = concatBytes(u32LE(payload.length), u32LE(0x00000003), payload);
    return encodeMcsSendDataRequest(initiator, channelId, svc);
  }
  // Fragment large DVC payloads into standard 1600-byte MS-RDPBCGR SVC chunks
  // so MCS PER length (14-bit max 16,383 bytes) never wraps.
  const pdus = [];
  for (let off = 0; off < payload.length; off += SVC_MAX_CHUNK) {
    const end = Math.min(payload.length, off + SVC_MAX_CHUNK);
    let flags = 0;
    if (off === 0) flags |= 0x00000001; // CHANNEL_FLAG_FIRST
    if (end >= payload.length) flags |= 0x00000002; // CHANNEL_FLAG_LAST
    const svc = concatBytes(u32LE(payload.length), u32LE(flags), payload.subarray(off, end));
    pdus.push(encodeMcsSendDataRequest(initiator, channelId, svc));
  }
  return concatBytes(...pdus);
}

function encodeDvcVarUint(val) {
  if (val <= 0xff) return { cb: 0, bytes: new Uint8Array([val]) };
  if (val <= 0xffff) return { cb: 1, bytes: u16LE(val) };
  return { cb: 2, bytes: u32LE(val) };
}

function readDvcVarUint(buf, off, cb) {
  const len = cb === 0 ? 1 : cb === 1 ? 2 : 4;
  if (off + len > buf.length) {
    throw new Error(`Truncated DVC varint (need ${len} bytes at ${off}, have ${buf.length})`);
  }
  if (cb === 0) return { val: buf[off], len: 1 };
  if (cb === 1) return { val: readU16LE(buf, off), len: 2 };
  return { val: readU32LE(buf, off), len: 4 };
}

export function encodeEgfxCapsAdvertise() {
  const body = concatBytes(
    u16LE(2), // capsSetCount
    u32LE(0x000a0007), // CAPVERSION_107
    u32LE(4),
    u32LE(0x00000010), // AVC420 enabled
    u32LE(0x00080004), // CAPVERSION_8
    u32LE(4),
    u32LE(0),
  );
  return concatBytes(u16LE(CMD_CAPS_ADVERTISE), u16LE(0), u32LE(8 + body.length), body);
}

export function encodeEgfxFrameAck(frameId, totalDecoded) {
  return concatBytes(
    u16LE(CMD_FRAME_ACKNOWLEDGE),
    u16LE(0),
    u32LE(20),
    u32LE(0), // queueDepth
    u32LE(frameId),
    u32LE(totalDecoded),
  );
}

export function encodeDisplayControlLayout(width, height) {
  // DisplayControlPdu header (type=2 MONITOR_LAYOUT, length=48) + monitorLayoutSize(40) + numMonitors(1) + 40-byte monitor
  const w = Math.max(320, Math.min(3840, width & ~1));
  const h = Math.max(240, Math.min(2160, height & ~1));
  const mon = new Uint8Array(40);
  const dv = new DataView(mon.buffer);
  dv.setUint32(0, 1, true); // PRIMARY
  dv.setInt32(4, 0, true); // left
  dv.setInt32(8, 0, true); // top
  dv.setUint32(12, w, true);
  dv.setUint32(16, h, true);
  dv.setUint32(20, 0, true);
  dv.setUint32(24, 0, true);
  dv.setUint32(28, 0, true);
  dv.setUint32(32, 100, true);
  dv.setUint32(36, 100, true);
  return concatBytes(u32LE(2), u32LE(56), u32LE(40), u32LE(1), mon);
}

/**
 * Decode one MS-RDPEGFX payload (ZGFX single-segment unwrapped) into events
 * and outbound FrameAcknowledge PDUs.
 */
export function processEgfxPayload(payload, state) {
  let raw = payload;
  if (raw.length >= 2 && raw[0] === 0xe0 && (raw[1] & 0x20) === 0) {
    raw = raw.subarray(2);
  }
  const events = [];
  const replies = [];
  let off = 0;
  while (off + 8 <= raw.length) {
    const cmdId = readU16LE(raw, off);
    const pduLen = readU32LE(raw, off + 4);
    if (pduLen < 8 || off + pduLen > raw.length) break;
    const body = raw.subarray(off + 8, off + pduLen);
    off += pduLen;

    if (cmdId === CMD_RESET_GRAPHICS && body.length >= 8) {
      const width = readU32LE(body, 0) & 0xffff;
      const height = readU32LE(body, 4) & 0xffff;
      events.push({ kind: "resize", width, height });
    } else if (cmdId === CMD_CREATE_SURFACE && body.length >= 7) {
      const sid = readU16LE(body, 0);
      state.surfaces.set(sid, { width: readU16LE(body, 2), height: readU16LE(body, 4) });
    } else if (cmdId === CMD_DELETE_SURFACE && body.length >= 2) {
      state.surfaces.delete(readU16LE(body, 0));
    } else if (cmdId === CMD_WIRE_TO_SURFACE_1 && body.length >= 17) {
      const sid = readU16LE(body, 0);
      const codecId = readU16LE(body, 2);
      const pixelFmt = body[4];
      const left = readU16LE(body, 5);
      const top = readU16LE(body, 7);
      const right = readU16LE(body, 9);
      const bottom = readU16LE(body, 11);
      const dataLen = readU32LE(body, 13);
      if (17 + dataLen > body.length) continue;
      const data = body.subarray(17, 17 + dataLen);
      const rw = Math.max(0, right - left);
      const rh = Math.max(0, bottom - top);
      if (codecId === CODEC_UNCOMPRESSED && (pixelFmt === 0x20 || pixelFmt === 0x21) && rw > 0 && rh > 0) {
        const expected = rw * rh * 4;
        if (data.length >= expected) {
          const rgba = new Uint8ClampedArray(expected);
          for (let i = 0; i < expected; i += 4) {
            rgba[i] = data[i + 2];
            rgba[i + 1] = data[i + 1];
            rgba[i + 2] = data[i];
            rgba[i + 3] = 255;
          }
          events.push({ kind: "rgba_rect", x: left, y: top, width: rw, height: rh, rgba });
        }
      } else if (codecId === CODEC_AVC420 && data.length >= 4) {
        const numRects = readU32LE(data, 0);
        const metaBytes = 4 + numRects * 10;
        if (metaBytes < data.length) {
          const surf = state.surfaces.get(sid) ?? { width: rw, height: rh };
          events.push({
            kind: "h264",
            width: surf.width,
            height: surf.height,
            nalData: data.slice(metaBytes),
          });
        }
      }
    } else if (cmdId === CMD_END_FRAME && body.length >= 4) {
      const frameId = readU32LE(body, 0);
      state.totalFramesDecoded = (state.totalFramesDecoded + 1) >>> 0;
      replies.push(encodeEgfxFrameAck(frameId, state.totalFramesDecoded));
    }
  }
  return { events, replies };
}

/**
 * Process one AUDIO_PLAYBACK_DVC (MS-RDPEA) PDU, preferring 48 kHz Opus with
 * PCM fallback and emitting WaveConfirm replies.
 */
export function processAudioDvcPayload(payload, state) {
  if (payload.length < 4) return { packets: [], replies: [] };
  const msgType = payload[0];
  const bodySize = readU16LE(payload, 2);
  const body = payload.subarray(4, Math.min(payload.length, 4 + bodySize));
  const packets = [];
  const replies = [];

  if (msgType === 0x07 && body.length >= 20) {
    // SNDC_FORMATS: skip dwFlags(4), dwVolume(4), dwPitch(4), wDGramPort(2)
    const numFormats = readU16LE(body, 14);
    const blockNo = body[16];
    const version = readU16LE(body, 17);
    let off = 20;
    const formats = [];
    for (let i = 0; i < numFormats && off + 18 <= body.length; i++) {
      const tag = readU16LE(body, off);
      const channels = readU16LE(body, off + 2);
      const sampleRate = readU32LE(body, off + 4);
      const cbSize = readU16LE(body, off + 16);
      const rawFmt = body.slice(off, Math.min(body.length, off + 18 + cbSize));
      off += 18 + cbSize;
      formats.push({ tag, channels, sampleRate, rawFmt });
    }
    const chosen =
      formats.find((f) => f.tag === WAVE_FORMAT_OPUS) ??
      formats.find((f) => f.tag === WAVE_FORMAT_PCM);
    state.formats = chosen ? [chosen] : [];
    // Reply with ClientAudioFormats (1 selected format) + QualityMode(HIGH=2)
    const fmtBody = chosen ? chosen.rawFmt : new Uint8Array(0);
    const respBody = concatBytes(
      u32LE(0x00000001), // TSSNDCAPS_ALIVE
      u32LE(0),
      u32LE(0),
      u16LE(0),
      u16LE(chosen ? 1 : 0),
      new Uint8Array([blockNo]),
      u16LE(Math.min(version, 8)),
      new Uint8Array([0]),
      fmtBody,
    );
    replies.push(concatBytes(new Uint8Array([0x07, 0x00]), u16LE(respBody.length), respBody));
    if (version >= 6) {
      // SNDC_QUALITYMODE (0x0C): wQualityMode=2 (HIGH) + 2 bytes reserved
      replies.push(new Uint8Array([0x0c, 0x00, 0x04, 0x00, 0x02, 0x00, 0x00, 0x00]));
    }
  } else if (msgType === 0x06 && body.length >= 4) {
    // SNDC_TRAINING -> SNDC_TRAINING confirm
    const ts = readU16LE(body, 0);
    const packSize = readU16LE(body, 2);
    replies.push(concatBytes(new Uint8Array([0x06, 0x00, 0x04, 0x00]), u16LE(ts), u16LE(packSize)));
  } else if (msgType === 0x0d && body.length >= 12) {
    // SNDC_WAVE2: wTimeStamp(2), wFormatNo(2), cBlockNo(1), bPad(3), dwAudioTimeStamp(4), data...
    const wTimeStamp = readU16LE(body, 0);
    const wFormatNo = readU16LE(body, 2);
    const blockNo = body[4];
    const audioTs = readU32LE(body, 8);
    const data = body.slice(12);
    const fmt = state.formats[wFormatNo] ?? state.formats[0];
    if (fmt && data.length > 0) {
      packets.push({
        codec: fmt.tag === WAVE_FORMAT_OPUS ? "opus" : "pcm",
        sampleRate: fmt.sampleRate,
        channels: fmt.channels,
        timestampMs: audioTs || wTimeStamp,
        data,
      });
    }
    // SNDC_WAVECONFIRM (0x05): wTimeStamp(2), cConfirmedBlockNo(1), bPad(1)
    replies.push(concatBytes(new Uint8Array([0x05, 0x00, 0x04, 0x00]), u16LE(wTimeStamp), new Uint8Array([blockNo, 0])));
  }
  return { packets, replies };
}

/**
 * Live plain-in-e2e IronRDP client operating over an E2eInnerChannel.
 */
export class PlainRdpClient {
  constructor(
    e2e,
    {
      width = 1280,
      height = 720,
      viewOnly = false,
      fileTransferPolicy = "disabled",
      onResize,
      onRgbaRect,
      onH264Frame,
      onAudio,
      onFileOffer,
      onFileProgress,
      onFileCompleted,
      onFileFailed,
      onClose,
    } = {},
  ) {
    this.e2e = e2e;
    this.width = width;
    this.height = height;
    this.viewOnly = viewOnly;
    this.fileTransferPolicy = FT_VALID_POLICIES.has(fileTransferPolicy)
      ? fileTransferPolicy
      : "disabled";
    if (this.viewOnly) {
      this.fileTransferPolicy = intersectFileTransferPolicy(this.fileTransferPolicy, "from-host");
    }
    this.onResize = onResize;
    this.onRgbaRect = onRgbaRect;
    this.onH264Frame = onH264Frame;
    this.onAudio = onAudio;
    this.onFileOffer = onFileOffer;
    this.onFileProgress = onFileProgress;
    this.onFileCompleted = onFileCompleted;
    this.onFileFailed = onFileFailed;
    this.onClose = onClose;

    this.rdpBuf = new Uint8Array(0);
    this.userId = 1004;
    this.ioChannel = 1003;
    this.drdynvcChannel = 1005;
    this.svcChunks = [];
    this.svcBytes = 0;
    this.dvcChannels = new Map(); // dvcId -> name
    this.dvcPartial = new Map(); // dvcId -> Uint8Array
    this.egfxDvcId = null;
    this.audioDvcId = null;
    this.dispDvcId = null;
    this.ftDvcId = null;
    this.ftNextId = 1;
    this.ftSessionBytes = 0;
    this.ftOutbound = new Map(); // transferId -> { name, data, offset, seq, chunkBytes, credits, phase }
    this.ftPendingIn = new Map(); // transferId -> { name, sizeBytes }
    this.ftActiveIn = new Map(); // transferId -> { name, sizeBytes, buf, received, nextSeq, sinceCredit, chunkBytes, windowChunks }
    this.egfxState = { surfaces: new Map(), totalFramesDecoded: 0 };
    this.audioState = { formats: [] };
    this.running = false;
  }

  async _readNextRdpPdu() {
    while (true) {
      const len = this._peekRdpPduLength();
      if (len !== null && this.rdpBuf.length >= len) {
        const pdu = this.rdpBuf.slice(0, len);
        this.rdpBuf = this.rdpBuf.slice(len);
        return pdu;
      }
      const chunk = await this.e2e.recvData();
      if (!chunk) return null;
      this.rdpBuf = concatBytes(this.rdpBuf, chunk);
    }
  }

  _peekRdpPduLength() {
    if (this.rdpBuf.length < 2) return null;
    if (this.rdpBuf[0] === 0x03) {
      if (this.rdpBuf.length < 4) return null;
      const len = readU16BE(this.rdpBuf, 2);
      if (len < 4) throw new Error(`Invalid TPKT length ${len}`);
      return len;
    }
    // Fast-Path output PDU
    const b1 = this.rdpBuf[1];
    if ((b1 & 0x80) === 0) {
      if (b1 < 2) throw new Error(`Invalid Fast-Path PDU length ${b1}`);
      return b1;
    }
    if (this.rdpBuf.length < 3) return null;
    const len = ((b1 & 0x7f) << 8) | this.rdpBuf[2];
    if (len < 3) throw new Error(`Invalid Fast-Path extended PDU length ${len}`);
    return len;
  }

  async connect() {
    // 1. X.224 Connection Request (plain-in-e2e)
    const cr = new Uint8Array([
      0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0x00,
      0x00, 0x00, 0x00, 0x00,
    ]);
    await this.e2e.sendData(cr);
    const cc = await this._readNextRdpPdu();
    if (!cc || cc[5] !== 0xd0) throw new Error("Expected X.224 ConnectionConfirm");

    // 2. MCS ConnectInitial -> ConnectResponse
    await this.e2e.sendData(buildMcsConnectInitial(this.width, this.height));
    const mcsCr = await this._readNextRdpPdu();
    if (!mcsCr) throw new Error("Closed before MCS ConnectResponse");
    // Parse SC_NET (0x0C03) from ConnectResponse to learn ioChannel and drdynvc channel ID.
    for (let i = 7; i + 8 <= mcsCr.length; i++) {
      if (mcsCr[i] === 0x03 && mcsCr[i + 1] === 0x0c) {
        const blkLen = readU16LE(mcsCr, i + 2);
        if (blkLen >= 8 && i + blkLen <= mcsCr.length) {
          this.ioChannel = readU16LE(mcsCr, i + 4);
          const count = readU16LE(mcsCr, i + 6);
          if (count >= 1 && i + 10 <= mcsCr.length) {
            this.drdynvcChannel = readU16LE(mcsCr, i + 8);
          }
          break;
        }
      }
    }

    // 3. ErectDomain + AttachUser + ChannelJoin
    await this.e2e.sendData(tpktX224Data(new Uint8Array([0x04, 0x01, 0x00, 0x01, 0x00])));
    await this.e2e.sendData(tpktX224Data(new Uint8Array([0x28])));
    const auc = await this._readNextRdpPdu();
    if (!auc || auc.length < 11) throw new Error("Expected AttachUserConfirm");
    this.userId = 1001 + readU16BE(auc, 9);

    for (const ch of [this.userId, this.ioChannel, this.drdynvcChannel]) {
      await this.e2e.sendData(
        tpktX224Data(concatBytes(new Uint8Array([0x38]), u16BE(this.userId - 1001), u16BE(ch))),
      );
      const cjc = await this._readNextRdpPdu();
      if (!cjc) throw new Error(`Closed during ChannelJoin(${ch})`);
    }

    // 4. ServerDemandActive -> ClientConfirmActive + Finalization
    const da = await this._readNextRdpPdu();
    if (!da) throw new Error("Closed before ServerDemandActive");
    const daPayload = this._extractMcsIndicationPayload(da);
    const shareId = daPayload && daPayload.length >= 10 ? readU32LE(daPayload, 6) : 0x000103ea;
    await this._sendClientConfirmAndFinalize(shareId);
    this.running = true;
  }

  _extractMcsIndicationPayload(pdu) {
    if (pdu.length < 15 || pdu[0] !== 0x03 || pdu[7] !== 0x68) return null;
    let off = 13;
    let len = pdu[off++];
    if (len & 0x80) len = ((len & 0x3f) << 8) | pdu[off++];
    return pdu.subarray(off, Math.min(pdu.length, off + len));
  }

  async _sendClientConfirmAndFinalize(shareId) {
    // Minimal ClientConfirmActive with Bitmap + General + VirtualChannel + Input caps
    const genCap = new Uint8Array(24);
    new DataView(genCap.buffer).setUint16(0, 1, true); // CAPSTYPE_GENERAL
    new DataView(genCap.buffer).setUint16(2, 24, true);
    new DataView(genCap.buffer).setUint16(4, 1, true); // Windows
    new DataView(genCap.buffer).setUint16(6, 3, true); // WindowsNT
    new DataView(genCap.buffer).setUint16(8, 0x0200, true);
    new DataView(genCap.buffer).setUint16(14, 0x0001, true); // FASTPATH_OUTPUT

    const bmpCap = new Uint8Array(28);
    const bdv = new DataView(bmpCap.buffer);
    bdv.setUint16(0, 2, true); // CAPSTYPE_BITMAP
    bdv.setUint16(2, 28, true);
    bdv.setUint16(4, 24, true); // preferredBitsPerPixel
    bdv.setUint16(6, 1, true);
    bdv.setUint16(8, 1, true);
    bdv.setUint16(10, 1, true);
    bdv.setUint16(12, this.width, true);
    bdv.setUint16(14, this.height, true);
    bdv.setUint16(18, 1, true); // desktopResizeFlag
    bdv.setUint16(20, 1, true); // bitmapCompressionFlag (must be TRUE per MS-RDPBCGR 2.2.7.1.2)

    const inpCap = new Uint8Array(88);
    const idv = new DataView(inpCap.buffer);
    idv.setUint16(0, 13, true); // CAPSTYPE_INPUT
    idv.setUint16(2, 88, true);
    idv.setUint16(4, 0x0029, true); // SCANCODES | FASTPATH_INPUT | FASTPATH_INPUT2

    const vcCap = new Uint8Array(12);
    new DataView(vcCap.buffer).setUint16(0, 20, true); // CAPSTYPE_VIRTUALCHANNEL
    new DataView(vcCap.buffer).setUint16(2, 12, true);

    const caps = concatBytes(genCap, bmpCap, inpCap, vcCap);
    const srcDesc = ENC.encode("MSTSC\0");
    const confirmBody = concatBytes(
      u32LE(shareId),
      u16LE(0x03ea), // originatorId
      u16LE(srcDesc.length),
      u16LE(4 + caps.length),
      srcDesc,
      u16LE(4), // numberCapabilities
      u16LE(0), // pad
      caps,
    );
    const confirmHdr = concatBytes(
      u16LE(6 + confirmBody.length),
      u16LE(0x0013), // PDUTYPE_CONFIRMACTIVEPDU | version 1
      u16LE(this.userId),
      confirmBody,
    );
    await this.e2e.sendData(encodeMcsSendDataRequest(this.userId, this.ioChannel, confirmHdr));

    const sendShareData = async (pduType2, body) => {
      const sd = concatBytes(
        u32LE(shareId),
        new Uint8Array([0, 1]), // pad, streamId=STREAM_LOW
        u16LE(body.length + 4),
        new Uint8Array([pduType2, 0]),
        u16LE(0),
        body,
      );
      const sc = concatBytes(
        u16LE(6 + sd.length),
        u16LE(0x0017), // PDUTYPE_DATAPDU | version 1
        u16LE(this.userId),
        sd,
      );
      await this.e2e.sendData(encodeMcsSendDataRequest(this.userId, this.ioChannel, sc));
    };

    // Synchronize(31), Control Cooperate(20), Control Request(20), FontList(39)
    await sendShareData(31, concatBytes(u16LE(1), u16LE(1002)));
    await sendShareData(20, concatBytes(u16LE(4), u16LE(0), u32LE(0)));
    await sendShareData(20, concatBytes(u16LE(1), u16LE(0), u32LE(0)));
    await sendShareData(39, concatBytes(u16LE(0), u16LE(0), u16LE(3), u16LE(50)));
  }

  async _sendDvcData(dvcId, payload) {
    const idEnc = encodeDvcVarUint(dvcId);
    const hdrByte = (0x03 << 4) | idEnc.cb; // DATA
    const dvcPdu = concatBytes(new Uint8Array([hdrByte]), idEnc.bytes, payload);
    await this.e2e.sendData(encodeSvcChunk(this.userId, this.drdynvcChannel, dvcPdu));
  }

  async _handleDrdynvcPdu(dvcPdu) {
    if (dvcPdu.length < 1) return;
    const cmd = (dvcPdu[0] >>> 4) & 0x0f;
    const sp = (dvcPdu[0] >>> 2) & 0x03;
    const cbId = dvcPdu[0] & 0x03;

    if (cmd === 0x05) {
      // CapabilitiesRequest -> CapabilitiesResponse (v2)
      const resp = new Uint8Array([0x50, 0x00, 0x02, 0x00]);
      await this.e2e.sendData(encodeSvcChunk(this.userId, this.drdynvcChannel, resp));
    } else if (cmd === 0x01) {
      // CreateRequest
      const id = readDvcVarUint(dvcPdu, 1, cbId);
      const nameBytes = dvcPdu.subarray(1 + id.len);
      const zero = nameBytes.indexOf(0);
      const name = DEC.decode(zero >= 0 ? nameBytes.subarray(0, zero) : nameBytes);

      const idEnc = encodeDvcVarUint(id.val);
      if (
        name === FILE_TRANSFER_DVC_NAME &&
        (this.fileTransferPolicy === "disabled" || this.ftDvcId !== null)
      ) {
        // STATUS_UNSUCCESSFUL (0xC0000001): reject disallowed or duplicate file transfer DVC.
        const rejectResp = concatBytes(
          new Uint8Array([(0x01 << 4) | idEnc.cb]),
          idEnc.bytes,
          u32LE(0xc0000001),
        );
        await this.e2e.sendData(encodeSvcChunk(this.userId, this.drdynvcChannel, rejectResp));
        return;
      }

      this.dvcChannels.set(id.val, name);
      const createResp = concatBytes(new Uint8Array([(0x01 << 4) | idEnc.cb]), idEnc.bytes, u32LE(0));
      await this.e2e.sendData(encodeSvcChunk(this.userId, this.drdynvcChannel, createResp));

      if (name === EGFX_NAME) {
        this.egfxDvcId = id.val;
        await this._sendDvcData(id.val, encodeEgfxCapsAdvertise());
      } else if (name === AUDIO_DVC_NAME) {
        this.audioDvcId = id.val;
      } else if (name === DISP_DVC_NAME) {
        this.dispDvcId = id.val;
      } else if (name === FILE_TRANSFER_DVC_NAME) {
        this.ftDvcId = id.val;
      }
    } else if (cmd === 0x02 || cmd === 0x03) {
      // DataFirst (0x02) or Data (0x03)
      const id = readDvcVarUint(dvcPdu, 1, cbId);
      let off = 1 + id.len;
      let totalLen = null;
      if (cmd === 0x02) {
        const l = readDvcVarUint(dvcPdu, off, sp);
        totalLen = l.val;
        if (totalLen > MAX_DVC_MSG) {
          throw new Error(`DVC message length ${totalLen} exceeds ${MAX_DVC_MSG}-byte limit`);
        }
        off += l.len;
      }
      const chunk = dvcPdu.subarray(off);
      let complete = null;
      if (cmd === 0x02) {
        if (chunk.length >= totalLen) {
          complete = chunk.subarray(0, totalLen);
          this.dvcPartial.delete(id.val);
        } else {
          if (!this.dvcPartial.has(id.val) && this.dvcPartial.size >= MAX_DVC_PARTIALS) {
            throw new Error("Too many concurrent fragmented DVC channels");
          }
          this.dvcPartial.set(id.val, { expected: totalLen, data: chunk.slice() });
        }
      } else if (this.dvcPartial.has(id.val)) {
        const st = this.dvcPartial.get(id.val);
        if (st.data.length + chunk.length > MAX_DVC_MSG) {
          this.dvcPartial.delete(id.val);
          throw new Error(`Reassembled DVC message exceeds ${MAX_DVC_MSG}-byte limit`);
        }
        st.data = concatBytes(st.data, chunk);
        if (st.data.length >= st.expected) {
          complete = st.data.subarray(0, st.expected);
          this.dvcPartial.delete(id.val);
        }
      } else {
        complete = chunk;
      }
      if (complete) {
        await this._dispatchDvcMessage(id.val, complete);
      }
    } else if (cmd === 0x04) {
      // CloseRequest (0x04)
      const id = readDvcVarUint(dvcPdu, 1, cbId);
      this.dvcChannels.delete(id.val);
      this.dvcPartial.delete(id.val);
      if (this.egfxDvcId === id.val) this.egfxDvcId = null;
      if (this.audioDvcId === id.val) this.audioDvcId = null;
      if (this.dispDvcId === id.val) this.dispDvcId = null;
      if (this.ftDvcId === id.val) {
        this.ftDvcId = null;
        this._failAllFileTransfers("file transfer channel closed");
      }
    }
  }

  _failAllFileTransfers(reason) {
    for (const tid of Array.from(this.ftOutbound.keys())) {
      this.ftOutbound.delete(tid);
      this.onFileFailed?.({ transferId: tid, outbound: true, reason });
    }
    for (const tid of Array.from(this.ftPendingIn.keys())) {
      this.ftPendingIn.delete(tid);
      this.onFileFailed?.({ transferId: tid, outbound: false, reason });
    }
    for (const tid of Array.from(this.ftActiveIn.keys())) {
      this.ftActiveIn.delete(tid);
      this.onFileFailed?.({ transferId: tid, outbound: false, reason });
    }
  }

  _inFlightInboundBytes() {
    let total = 0;
    for (const o of this.ftPendingIn.values()) total += o.sizeBytes;
    for (const a of this.ftActiveIn.values()) total += Math.max(0, a.sizeBytes - a.received);
    return total;
  }

  async _dispatchDvcMessage(dvcId, payload) {
    if (dvcId === this.egfxDvcId) {
      const { events, replies } = processEgfxPayload(payload, this.egfxState);
      for (const r of replies) await this._sendDvcData(dvcId, r);
      for (const ev of events) {
        if (ev.kind === "resize") {
          this.width = ev.width;
          this.height = ev.height;
          this.onResize?.(ev.width, ev.height);
        } else if (ev.kind === "rgba_rect") {
          this.onRgbaRect?.(ev);
        } else if (ev.kind === "h264") {
          this.onH264Frame?.(ev);
        }
      }
    } else if (dvcId === this.audioDvcId) {
      const { packets, replies } = processAudioDvcPayload(payload, this.audioState);
      for (const r of replies) await this._sendDvcData(dvcId, r);
      for (const pkt of packets) this.onAudio?.(pkt);
    } else if (dvcId === this.ftDvcId) {
      await this._handleFileTransferFrame(decodeTransferFrame(payload));
    }
  }

  async _sendFtFrame(frame) {
    if (this.ftDvcId === null || !this.running) return;
    await this._sendDvcData(this.ftDvcId, encodeTransferFrame(frame));
  }

  async sendFile(rawName, bytes) {
    if (this.fileTransferPolicy !== "to-host" && this.fileTransferPolicy !== "bidirectional") {
      throw new Error("File upload is disabled by session policy");
    }
    if (this.ftDvcId === null) {
      throw new Error("Host did not open PQPN_FILE_TRANSFER channel");
    }
    if (this.ftOutbound.size >= FT_MAX_CONCURRENT) {
      throw new Error("Too many concurrent file uploads");
    }
    const name = sanitizeFileName(rawName);
    const data = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    if (data.length > FT_MAX_BROWSER_FILE) {
      throw new Error(`File exceeds ${FT_MAX_BROWSER_FILE / (1024 * 1024)} MiB browser upload limit`);
    }
    if (this.ftNextId === 0 || this.ftNextId > 0xffffffff) this.ftNextId = 1;
    const transferId = this.ftNextId++;
    this.ftOutbound.set(transferId, {
      name,
      data,
      offset: 0,
      seq: 0,
      chunkBytes: FT_DEFAULT_CHUNK,
      credits: 0,
      phase: "awaiting_accept",
    });
    await this._sendFtFrame({ kind: "offer", transferId, sizeBytes: data.length, name });
    return transferId;
  }

  async acceptFile(transferId) {
    const pending = this.ftPendingIn.get(transferId);
    if (!pending) return;
    this.ftPendingIn.delete(transferId);
    this.ftActiveIn.set(transferId, {
      name: pending.name,
      sizeBytes: pending.sizeBytes,
      buf: new Uint8Array(pending.sizeBytes),
      received: 0,
      nextSeq: 0,
      sinceCredit: 0,
      chunkBytes: FT_DEFAULT_CHUNK,
      windowChunks: FT_DEFAULT_WINDOW,
    });
    await this._sendFtFrame({
      kind: "accept",
      transferId,
      chunkBytes: FT_DEFAULT_CHUNK,
      windowChunks: FT_DEFAULT_WINDOW,
    });
  }

  async rejectFile(transferId, reason = "declined by user") {
    if (!this.ftPendingIn.delete(transferId)) return;
    await this._sendFtFrame({ kind: "reject", transferId, reason });
  }

  async _pumpFtOutbound(transferId) {
    const st = this.ftOutbound.get(transferId);
    if (!st || st.phase !== "streaming") return;
    while (st.offset < st.data.length && st.credits > 0) {
      const end = Math.min(st.data.length, st.offset + st.chunkBytes);
      const slice = st.data.subarray(st.offset, end);
      const seq = st.seq++;
      st.offset = end;
      st.credits--;
      await this._sendFtFrame({ kind: "chunk", transferId, seq, data: slice });
      this.onFileProgress?.({
        transferId,
        outbound: true,
        transferredBytes: st.offset,
        totalBytes: st.data.length,
      });
    }
    if (st.offset >= st.data.length && st.phase === "streaming") {
      st.phase = "awaiting_complete";
      const sha256 = await sha256Bytes(st.data);
      await this._sendFtFrame({ kind: "finish", transferId, sha256 });
    }
  }

  async _handleFileTransferFrame(frame) {
    const tid = frame.transferId;
    const maxCredits = FT_DEFAULT_WINDOW * 2;
    if (frame.kind === "offer") {
      if (this.fileTransferPolicy !== "from-host" && this.fileTransferPolicy !== "bidirectional") {
        await this._sendFtFrame({ kind: "reject", transferId: tid, reason: "downloads disabled" });
        return;
      }
      if (this.ftPendingIn.has(tid) || this.ftActiveIn.has(tid)) {
        await this._sendFtFrame({ kind: "reject", transferId: tid, reason: "duplicate transfer id" });
        return;
      }
      if (this.ftPendingIn.size + this.ftActiveIn.size >= FT_MAX_CONCURRENT) {
        await this._sendFtFrame({ kind: "reject", transferId: tid, reason: "too many concurrent transfers" });
        return;
      }
      if (frame.sizeBytes > FT_MAX_BROWSER_FILE) {
        await this._sendFtFrame({ kind: "reject", transferId: tid, reason: "file too large for browser" });
        return;
      }
      if (this.ftSessionBytes + this._inFlightInboundBytes() + frame.sizeBytes > FT_MAX_BROWSER_SESSION) {
        await this._sendFtFrame({ kind: "reject", transferId: tid, reason: "session byte quota exceeded" });
        return;
      }
      this.ftPendingIn.set(tid, { name: frame.name, sizeBytes: frame.sizeBytes });
      this.onFileOffer?.({
        transferId: tid,
        name: frame.name,
        sizeBytes: frame.sizeBytes,
        accept: () => this.acceptFile(tid),
        reject: (reason) => this.rejectFile(tid, reason),
      });
    } else if (frame.kind === "accept") {
      const st = this.ftOutbound.get(tid);
      if (st && st.phase === "awaiting_accept") {
        st.phase = "streaming";
        st.chunkBytes = Math.min(FT_DEFAULT_CHUNK, Math.max(4096, frame.chunkBytes));
        st.credits = Math.min(maxCredits, frame.windowChunks);
        await this._pumpFtOutbound(tid);
      }
    } else if (frame.kind === "credit") {
      const st = this.ftOutbound.get(tid);
      if (st && st.phase === "streaming") {
        st.credits = Math.min(maxCredits, st.credits + frame.grantedChunks);
        await this._pumpFtOutbound(tid);
      }
    } else if (frame.kind === "chunk") {
      const st = this.ftActiveIn.get(tid);
      if (!st) return;
      if (
        frame.data.length === 0 ||
        frame.data.length > st.chunkBytes ||
        frame.seq !== st.nextSeq ||
        st.received + frame.data.length > st.sizeBytes ||
        this.ftSessionBytes + frame.data.length > FT_MAX_BROWSER_SESSION
      ) {
        this.ftActiveIn.delete(tid);
        await this._sendFtFrame({ kind: "cancel", transferId: tid, reason: "invalid chunk sequence or size" });
        this.onFileFailed?.({ transferId: tid, outbound: false, reason: "invalid chunk sequence or size" });
        return;
      }
      st.buf.set(frame.data, st.received);
      st.received += frame.data.length;
      this.ftSessionBytes += frame.data.length;
      st.nextSeq++;
      st.sinceCredit++;
      if (st.sinceCredit >= Math.max(1, st.windowChunks >> 1)) {
        const grant = st.sinceCredit;
        st.sinceCredit = 0;
        await this._sendFtFrame({ kind: "credit", transferId: tid, grantedChunks: grant });
      }
      this.onFileProgress?.({
        transferId: tid,
        outbound: false,
        transferredBytes: st.received,
        totalBytes: st.sizeBytes,
      });
    } else if (frame.kind === "finish") {
      const st = this.ftActiveIn.get(tid);
      this.ftActiveIn.delete(tid);
      if (!st) return;
      if (st.received !== st.sizeBytes) {
        await this._sendFtFrame({ kind: "cancel", transferId: tid, reason: "incomplete file transfer" });
        this.onFileFailed?.({ transferId: tid, outbound: false, reason: "incomplete file transfer" });
        return;
      }
      const actual = await sha256Bytes(st.buf);
      if (!ctEqBytes(actual, frame.sha256)) {
        await this._sendFtFrame({ kind: "cancel", transferId: tid, reason: "SHA-256 verification failed" });
        this.onFileFailed?.({ transferId: tid, outbound: false, reason: "SHA-256 verification failed" });
        return;
      }
      await this._sendFtFrame({ kind: "complete", transferId: tid });
      this.onFileCompleted?.({
        transferId: tid,
        outbound: false,
        name: st.name,
        sizeBytes: st.sizeBytes,
        bytes: st.buf,
      });
    } else if (frame.kind === "complete") {
      const st = this.ftOutbound.get(tid);
      if (!st) return;
      this.ftOutbound.delete(tid);
      if (st.phase !== "awaiting_complete") {
        await this._sendFtFrame({ kind: "cancel", transferId: tid, reason: "premature complete" });
        this.onFileFailed?.({ transferId: tid, outbound: true, reason: "premature complete" });
        return;
      }
      this.onFileCompleted?.({
        transferId: tid,
        outbound: true,
        name: st.name,
        sizeBytes: st.data.length,
      });
    } else if (frame.kind === "reject") {
      if (this.ftOutbound.delete(tid)) {
        this.onFileFailed?.({ transferId: tid, outbound: true, reason: frame.reason || "rejected" });
      }
    } else if (frame.kind === "cancel") {
      const wasOut = this.ftOutbound.delete(tid);
      const wasIn = this.ftPendingIn.delete(tid) || this.ftActiveIn.delete(tid);
      const reason = frame.reason || "cancelled";
      if (wasOut) {
        this.onFileFailed?.({ transferId: tid, outbound: true, reason });
      }
      if (wasIn) {
        this.onFileFailed?.({ transferId: tid, outbound: false, reason });
      }
    }
  }

  _handleFastPathOutput(pdu) {
    // FastPathHeader: byte0=action|flags, byte1..2=len, then FastPathUpdatePdu(s)
    const lenBytes = (pdu[1] & 0x80) !== 0 ? 2 : 1;
    let off = 1 + lenBytes;
    while (off + 3 <= pdu.length) {
      const hdr = pdu[off];
      const updateCode = hdr & 0x0f;
      const size = readU16LE(pdu, off + 1);
      off += 3;
      if (off + size > pdu.length) break;
      const body = pdu.subarray(off, off + size);
      off += size;
      if (updateCode === 0x01 && body.length >= 4) {
        // Bitmap update: updateType(2), numberRectangles(2), then TS_BITMAP_DATA...
        const numRects = readU16LE(body, 2);
        let roff = 4;
        for (let r = 0; r < numRects && roff + 18 <= body.length; r++) {
          const left = readU16LE(body, roff);
          const top = readU16LE(body, roff + 2);
          const w = readU16LE(body, roff + 8);
          const h = readU16LE(body, roff + 10);
          const bpp = readU16LE(body, roff + 12);
          const flags = readU16LE(body, roff + 14);
          const len = readU16LE(body, roff + 16);
          roff += 18;
          if (roff + len > body.length) break;
          const pixels = body.subarray(roff, roff + len);
          roff += len;
          if ((flags & 0x0001) === 0 && (bpp === 32 || bpp === 24) && w > 0 && h > 0) {
            const stride = bpp / 8;
            if (pixels.length >= w * h * stride) {
              const rgba = new Uint8ClampedArray(w * h * 4);
              // Uncompressed Fast-Path bitmaps are bottom-up BGR(A).
              for (let row = 0; row < h; row++) {
                const srcRow = (h - 1 - row) * w * stride;
                const dstRow = row * w * 4;
                for (let col = 0; col < w; col++) {
                  const s = srcRow + col * stride;
                  const d = dstRow + col * 4;
                  rgba[d] = pixels[s + 2];
                  rgba[d + 1] = pixels[s + 1];
                  rgba[d + 2] = pixels[s];
                  rgba[d + 3] = 255;
                }
              }
              this.onRgbaRect?.({ x: left, y: top, width: w, height: h, rgba });
            }
          }
        }
      }
    }
  }

  async runLoop() {
    try {
      while (this.running) {
        const pdu = await this._readNextRdpPdu();
        if (!pdu) break;
        if (pdu[0] === 0x03 && pdu.length >= 15 && pdu[7] === 0x68) {
          const channelId = readU16BE(pdu, 10);
          const payload = this._extractMcsIndicationPayload(pdu);
          if (channelId === this.drdynvcChannel && payload && payload.length >= 8) {
            const flags = readU32LE(payload, 4);
            const data = payload.subarray(8);
            if (flags & 0x01) {
              this.svcChunks = [];
              this.svcBytes = 0;
            }
            this.svcBytes += data.length;
            if (this.svcBytes > MAX_DVC_MSG) {
              this.svcChunks = [];
              this.svcBytes = 0;
              throw new Error(`Reassembled SVC payload exceeds ${MAX_DVC_MSG}-byte limit`);
            }
            this.svcChunks.push(data);
            if (flags & 0x02) {
              const full = concatBytes(...this.svcChunks);
              this.svcChunks = [];
              this.svcBytes = 0;
              await this._handleDrdynvcPdu(full);
            }
          }
        } else if ((pdu[0] & 0x03) === 0x00) {
          this._handleFastPathOutput(pdu);
        }
      }
    } finally {
      this.running = false;
      this._failAllFileTransfers("session closed");
      this.onClose?.();
    }
  }

  async requestResize(width, height) {
    if (this.viewOnly || this.dispDvcId === null) return;
    await this._sendDvcData(this.dispDvcId, encodeDisplayControlLayout(width, height));
  }

  async sendMouseMove(x, y) {
    if (this.viewOnly || !this.running) return;
    await this.e2e.sendData(encodeFastPathMouseMove(x, y));
  }

  async sendMouseButton(button, pressed, x, y) {
    if (this.viewOnly || !this.running) return;
    await this.e2e.sendData(encodeFastPathMouseButton(button, pressed, x, y));
  }

  async sendWheel(horizontal, steps, x, y) {
    if (this.viewOnly || !this.running) return;
    await this.e2e.sendData(encodeFastPathWheel(horizontal, steps, x, y));
  }

  async sendKey(scancode, extended, pressed) {
    if (this.viewOnly || !this.running) return;
    await this.e2e.sendData(encodeFastPathKey(scancode, extended, pressed));
  }

  async close() {
    this.running = false;
    await this.e2e.close();
  }
}
