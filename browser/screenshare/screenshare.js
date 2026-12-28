// In-tab PQPN Screenshare viewer: nested E2E pqpn/v1 + plain-in-e2e IronRDP
// (MS-RDPEGFX AVC420/BGRA -> WebCodecs VideoDecoder -> <canvas>,
//  AUDIO_PLAYBACK_DVC Opus/PCM -> WebCodecs AudioDecoder -> WebAudio,
//  MS-RDPEDISP resize + Fast-Path input).

import { fromHex } from "../lib/pqpn-proto.js";
import {
  E2eInnerChannel,
  FT_MAX_BROWSER_FILE,
  PlainRdpClient,
  domCodeToRdpScancode,
  intersectFileTransferPolicy,
  parseTrustedSealsInput,
  shortPeerFingerprint,
  verifyHandoffBinding,
  verifyScreenshareHostTrust,
} from "../lib/pqpn-screenshare.js";
import {
  clearScreenshareKnownHosts,
  loadScreenshareKnownHosts,
  loadScreenshareSeals,
  saveScreenshareKnownHost,
  saveScreenshareSeals,
} from "../lib/store.js";
import { applyAppVisibility } from "../lib/features.js";

applyAppVisibility();

const api = globalThis.browser ?? globalThis.chrome;
const form = document.getElementById("ss-form");
const hostInput = document.getElementById("host-input");
const hostList = document.getElementById("host-list");
const profileInput = document.getElementById("profile-input");
const profileList = document.getElementById("profile-list");
const sealsInput = document.getElementById("seals-input");
const hostSummary = document.getElementById("host-summary");
const refreshHostsBtn = document.getElementById("refresh-hosts-btn");
const connectBtn = document.getElementById("connect-btn");
const clearPinsBtn = document.getElementById("clear-pins-btn");
const sessionBar = document.getElementById("session-bar");
const sessionTarget = document.getElementById("session-target");
const trustChip = document.getElementById("trust-chip");
const fitResizeChk = document.getElementById("fit-resize-chk");
const sendFileInput = document.getElementById("send-file-input");
const sendFileBtn = document.getElementById("send-file-btn");
const muteBtn = document.getElementById("mute-btn");
const fullscreenBtn = document.getElementById("fullscreen-btn");
const disconnectBtn = document.getElementById("disconnect-btn");
const ssPill = document.getElementById("ss-pill");
const errEl = document.getElementById("ss-error");
const tofuCard = document.getElementById("tofu-card");
const tofuDetail = document.getElementById("tofu-detail");
const tofuPeerIdEl = document.getElementById("tofu-peer-id");
const tofuAcceptBtn = document.getElementById("tofu-accept-btn");
const tofuRejectBtn = document.getElementById("tofu-reject-btn");
const fileOfferCard = document.getElementById("file-offer-card");
const fileOfferQueue = document.getElementById("file-offer-queue");
const fileOfferDetail = document.getElementById("file-offer-detail");
const fileOfferAcceptBtn = document.getElementById("file-offer-accept-btn");
const fileOfferRejectBtn = document.getElementById("file-offer-reject-btn");
const stageShell = document.getElementById("stage-shell");
const stageViewport = document.getElementById("stage-viewport");
const stageIdle = document.getElementById("stage-idle");
const streamMeta = document.getElementById("stream-meta");
const canvas = document.getElementById("screen-canvas");
const ctx = canvas.getContext("2d");
const openOptionsBtn = document.getElementById("open-options");

if (openOptionsBtn) {
  openOptionsBtn.onclick = () => api.runtime?.openOptionsPage?.();
}

let discoveredHosts = [];
let port = null;
let rdp = null;
let connectedHostPeerId = "";
let viewOnlyMode = false;
let videoDecoder = null;
let videoDecoderDims = { width: 0, height: 0, codec: "" };
let sawH264Keyframe = false;
let videoFrameSeq = 0;
let videoCodecLabel = "Waiting";
let audioCtx = null;
let audioDecoder = null;
let audioDecoderFormat = { sampleRate: 0, channels: 0 };
let audioMuted = false;
let nextAudioTime = 0;
let audioCodecLabel = "";
let lastMoveTs = 0;
let resizeTimer = null;
let pendingTofuResolve = null;
let pendingFileOffers = [];

function setError(msg) {
  errEl.hidden = !msg;
  errEl.textContent = msg || "";
}

function setStatus(kind, text) {
  ssPill.className = `pill ${kind}`;
  ssPill.textContent = "";
  const dot = document.createElement("span");
  dot.className = "pill-dot";
  ssPill.appendChild(dot);
  ssPill.appendChild(document.createTextNode(text));
}

function updateStreamMeta() {
  const parts = [`${canvas.width}×${canvas.height}`, videoCodecLabel];
  if (audioCodecLabel) parts.push(audioMuted ? `${audioCodecLabel} (muted)` : audioCodecLabel);
  if (viewOnlyMode) parts.push("view-only");
  streamMeta.textContent = parts.join(" · ");
}

function parseGeometry(geom) {
  const m = /^(\d+)x(\d+)$/i.exec(String(geom ?? "").trim());
  if (!m) return { width: 1280, height: 720 };
  const width = Math.max(320, Math.min(3840, Number(m[1]) & ~1));
  const height = Math.max(240, Math.min(2160, Number(m[2]) & ~1));
  return { width, height };
}

function isH264Keyframe(nalData) {
  for (let i = 0; i + 3 < nalData.length; i++) {
    if (nalData[i] === 0 && nalData[i + 1] === 0) {
      let sc = 0;
      if (i + 4 < nalData.length && nalData[i + 2] === 0 && nalData[i + 3] === 1) sc = 4;
      else if (nalData[i + 2] === 1) sc = 3;
      if (sc > 0 && i + sc < nalData.length) {
        const ntype = nalData[i + sc] & 0x1f;
        if (ntype === 5) return true;
        i += sc - 1;
      }
    }
  }
  return false;
}

function extractAvcCodecString(nalData) {
  for (let i = 0; i + 3 < nalData.length; i++) {
    if (nalData[i] === 0 && nalData[i + 1] === 0) {
      let sc = 0;
      if (i + 4 < nalData.length && nalData[i + 2] === 0 && nalData[i + 3] === 1) sc = 4;
      else if (nalData[i + 2] === 1) sc = 3;
      if (sc > 0 && i + sc + 3 < nalData.length) {
        const ntype = nalData[i + sc] & 0x1f;
        if (ntype === 7) {
          const p = nalData[i + sc + 1].toString(16).padStart(2, "0");
          const c = nalData[i + sc + 2].toString(16).padStart(2, "0");
          const l = nalData[i + sc + 3].toString(16).padStart(2, "0");
          return `avc1.${p}${c}${l}`;
        }
        i += sc - 1;
      }
    }
  }
  return null;
}

// ── WebCodecs Video Decoder (H.264 AVC420 Annex-B -> <canvas>) ──────────────

function resetVideoDecoder() {
  if (videoDecoder) {
    try {
      videoDecoder.close();
    } catch {
      // Ignore close errors.
    }
    videoDecoder = null;
  }
  videoDecoderDims = { width: 0, height: 0, codec: "" };
  sawH264Keyframe = false;
  videoFrameSeq = 0;
}

function ensureVideoDecoder(width, height, codec = "avc1.42E033") {
  if (typeof globalThis.VideoDecoder !== "function") {
    videoCodecLabel = "BGRA (no WebCodecs H.264)";
    updateStreamMeta();
    return null;
  }
  if (
    videoDecoder &&
    videoDecoder.state === "configured" &&
    videoDecoderDims.width === width &&
    videoDecoderDims.height === height &&
    videoDecoderDims.codec === codec
  ) {
    return videoDecoder;
  }
  resetVideoDecoder();
  try {
    videoDecoder = new globalThis.VideoDecoder({
      output: (frame) => {
        try {
          const fw = frame.displayWidth || width;
          const fh = frame.displayHeight || height;
          if (canvas.width !== fw || canvas.height !== fh) {
            canvas.width = fw;
            canvas.height = fh;
          }
          ctx.drawImage(frame, 0, 0, canvas.width, canvas.height);
          stageIdle.hidden = true;
          videoCodecLabel = "H.264 AVC420";
          updateStreamMeta();
        } finally {
          frame.close();
        }
      },
      error: (err) => {
        setError(`H.264 decoder error: ${err?.message || err}`);
        resetVideoDecoder();
      },
    });
    videoDecoder.configure({
      codec,
      codedWidth: width,
      codedHeight: height,
      hardwareAcceleration: "prefer-hardware",
      optimizeForLatency: true,
    });
    videoDecoderDims = { width, height, codec };
    return videoDecoder;
  } catch (err) {
    setError(`Failed to configure WebCodecs VideoDecoder: ${err instanceof Error ? err.message : err}`);
    resetVideoDecoder();
    return null;
  }
}

function handleH264Frame({ width, height, nalData }) {
  const codec = extractAvcCodecString(nalData) || videoDecoderDims.codec || "avc1.42E033";
  const dec = ensureVideoDecoder(width, height, codec);
  if (!dec || dec.state !== "configured") return;
  const key = isH264Keyframe(nalData);
  if (!sawH264Keyframe) {
    if (!key) return;
    sawH264Keyframe = true;
  }
  if (!key && dec.decodeQueueSize > 4) {
    // Drop backlogged delta frames and wait for the next IDR to avoid reference corruption.
    sawH264Keyframe = false;
    return;
  }
  try {
    const chunk = new globalThis.EncodedVideoChunk({
      type: key ? "key" : "delta",
      timestamp: videoFrameSeq++ * 33333,
      data: nalData,
    });
    dec.decode(chunk);
  } catch (err) {
    sawH264Keyframe = false;
    setError(`H.264 frame decode error: ${err instanceof Error ? err.message : err}`);
  }
}

function handleRgbaRect({ x, y, width, height, rgba }) {
  if (width <= 0 || height <= 0) return;
  if (x + width > canvas.width || y + height > canvas.height) {
    canvas.width = Math.max(canvas.width, x + width);
    canvas.height = Math.max(canvas.height, y + height);
  }
  ctx.putImageData(new ImageData(rgba, width, height), x, y);
  stageIdle.hidden = true;
  if (videoCodecLabel === "Waiting") {
    videoCodecLabel = "BGRA";
    updateStreamMeta();
  }
}

// ── WebCodecs / WebAudio Playback (48 kHz Opus + S16LE PCM fallback) ────────

function resetAudio() {
  if (audioDecoder) {
    try {
      audioDecoder.close();
    } catch {
      // Ignore close errors.
    }
    audioDecoder = null;
  }
  if (audioCtx) {
    void audioCtx.close().catch(() => {});
    audioCtx = null;
  }
  audioDecoderFormat = { sampleRate: 0, channels: 0 };
  nextAudioTime = 0;
  audioCodecLabel = "";
}

function ensureAudioContext(sampleRate = 48000) {
  if (audioMuted) return null;
  if (!audioCtx && typeof globalThis.AudioContext === "function") {
    audioCtx = new globalThis.AudioContext({ sampleRate, latencyHint: "interactive" });
    nextAudioTime = 0;
  }
  if (audioCtx?.state === "suspended") {
    void audioCtx.resume().catch(() => {});
  }
  return audioCtx;
}

function scheduleAudioBuffer(ac, buffer) {
  if (!ac || audioMuted || ac.state !== "running") return;
  const now = ac.currentTime;
  if (nextAudioTime < now + 0.015 || nextAudioTime > now + 0.25) {
    nextAudioTime = now + 0.03;
  }
  const src = ac.createBufferSource();
  src.buffer = buffer;
  src.connect(ac.destination);
  src.start(nextAudioTime);
  nextAudioTime += buffer.duration;
}

function handleAudioPacket(pkt) {
  if (audioMuted) return;
  const sampleRate = pkt.sampleRate || 48000;
  const channels = pkt.channels || 2;
  const ac = ensureAudioContext(sampleRate);
  if (!ac) return;

  if (pkt.codec === "opus") {
    if (typeof globalThis.AudioDecoder !== "function") return;
    const formatChanged =
      audioDecoderFormat.sampleRate !== sampleRate || audioDecoderFormat.channels !== channels;
    if (!audioDecoder || audioDecoder.state !== "configured" || formatChanged) {
      if (audioDecoder) {
        try {
          audioDecoder.close();
        } catch {
          // Ignore close errors.
        }
        audioDecoder = null;
      }
      try {
        audioDecoder = new globalThis.AudioDecoder({
          output: (audioData) => {
            try {
              const ch = audioData.numberOfChannels;
              const frames = audioData.numberOfFrames;
              const buf = ac.createBuffer(ch, frames, audioData.sampleRate);
              for (let c = 0; c < ch; c++) {
                const plane = new Float32Array(frames);
                audioData.copyTo(plane, { planeIndex: c, format: "f32-planar" });
                buf.copyToChannel(plane, c);
              }
              scheduleAudioBuffer(ac, buf);
            } catch {
              // Fallback for interleaved f32 AudioData formats.
              try {
                const ch = audioData.numberOfChannels;
                const frames = audioData.numberOfFrames;
                const interleaved = new Float32Array(frames * ch);
                audioData.copyTo(interleaved, { planeIndex: 0, format: "f32" });
                const buf = ac.createBuffer(ch, frames, audioData.sampleRate);
                for (let c = 0; c < ch; c++) {
                  const dst = buf.getChannelData(c);
                  for (let i = 0; i < frames; i++) dst[i] = interleaved[i * ch + c];
                }
                scheduleAudioBuffer(ac, buf);
              } catch {
                // Ignore unsupported sample layout.
              }
            } finally {
              audioData.close();
            }
          },
          error: () => {
            audioDecoder = null;
            audioDecoderFormat = { sampleRate: 0, channels: 0 };
          },
        });
        audioDecoder.configure({
          codec: "opus",
          sampleRate,
          numberOfChannels: channels,
        });
        audioDecoderFormat = { sampleRate, channels };
        audioCodecLabel = `Opus ${Math.round(sampleRate / 1000)} kHz`;
        updateStreamMeta();
      } catch {
        audioDecoder = null;
        audioDecoderFormat = { sampleRate: 0, channels: 0 };
        return;
      }
    }
    try {
      audioDecoder.decode(
        new globalThis.EncodedAudioChunk({
          type: "key",
          timestamp: (pkt.timestampMs || 0) * 1000,
          data: pkt.data,
        }),
      );
    } catch {
      // Ignore transient audio frame decode error.
    }
  } else if (pkt.codec === "pcm") {
    const ch = Math.max(1, pkt.channels || 2);
    const totalSamples = Math.floor(pkt.data.byteLength / 2);
    const frames = Math.floor(totalSamples / ch);
    if (frames <= 0) return;
    const dv = new DataView(pkt.data.buffer, pkt.data.byteOffset, pkt.data.byteLength);
    const buf = ac.createBuffer(ch, frames, pkt.sampleRate || 48000);
    for (let c = 0; c < ch; c++) {
      const dst = buf.getChannelData(c);
      for (let i = 0; i < frames; i++) {
        dst[i] = dv.getInt16((i * ch + c) * 2, true) / 32768;
      }
    }
    scheduleAudioBuffer(ac, buf);
    if (!audioCodecLabel) {
      audioCodecLabel = `PCM ${Math.round((pkt.sampleRate || 48000) / 1000)} kHz`;
      updateStreamMeta();
    }
  }
}

// ── Host Discovery & UI Helpers ─────────────────────────────────────────────

function extractProfileNames(host) {
  const raw = Array.isArray(host?.profiles) ? host.profiles : [];
  const names = raw
    .map((p) => (typeof p === "string" ? p : String(p?.name ?? "")).trim())
    .filter(Boolean);
  return names.length ? names : ["desktop"];
}

function populateProfilesForHost(hostName) {
  profileList.innerHTML = "";
  const match = discoveredHosts.find(
    (h) => h.name === hostName || h.peer_id === hostName,
  );
  const profiles = extractProfileNames(match);
  for (const p of profiles) {
    const opt = document.createElement("option");
    opt.value = p;
    profileList.appendChild(opt);
  }
  if (!profiles.includes(profileInput.value)) {
    profileInput.value = profiles[0];
  }
}

async function refreshHosts() {
  setError("");
  refreshHostsBtn.disabled = true;
  try {
    const res = await api.runtime.sendMessage({ type: "screenshareList" });
    if (!res?.ok) throw new Error(res?.error || "Failed to list screenshare hosts");
    const data = res.result ?? {};
    if (!data.enabled) {
      discoveredHosts = [];
      hostSummary.textContent = "Screenshare is disabled on this gateway.";
      return;
    }
    discoveredHosts = Array.isArray(data.hosts) ? data.hosts : [];
    hostList.innerHTML = "";
    for (const h of discoveredHosts) {
      const opt = document.createElement("option");
      opt.value = h.name || h.peer_id;
      opt.label = `${h.name || shortPeerFingerprint(h.peer_id)} (${extractProfileNames(h).join(", ")})`;
      hostList.appendChild(opt);
    }
    hostSummary.textContent = `${discoveredHosts.length} registered host${discoveredHosts.length === 1 ? "" : "s"}`;
    if (!hostInput.value && discoveredHosts.length > 0) {
      hostInput.value = discoveredHosts[0].name || discoveredHosts[0].peer_id;
    }
    populateProfilesForHost(hostInput.value);
  } catch (err) {
    hostSummary.textContent = "";
    setError(err instanceof Error ? err.message : String(err));
  } finally {
    refreshHostsBtn.disabled = false;
  }
}

hostInput.addEventListener("change", () => populateProfilesForHost(hostInput.value));
refreshHostsBtn.onclick = () => void refreshHosts();

clearPinsBtn.onclick = async () => {
  await clearScreenshareKnownHosts();
  hostSummary.textContent = "Cleared all locally pinned TOFU host keys.";
};

function promptTofuConfirmation(hostLabel, hostPeerId) {
  tofuDetail.textContent = `First connection to "${hostLabel}". Verify this host's ML-DSA PeerId fingerprint before trusting and pinning it locally:`;
  tofuPeerIdEl.textContent = `${shortPeerFingerprint(hostPeerId)}  (${hostPeerId})`;
  tofuCard.hidden = false;
  return new Promise((resolve) => {
    pendingTofuResolve = resolve;
  });
}

function finishTofuPrompt(accepted) {
  tofuCard.hidden = true;
  const r = pendingTofuResolve;
  pendingTofuResolve = null;
  r?.(accepted);
}

tofuAcceptBtn.onclick = () => finishTofuPrompt(true);
tofuRejectBtn.onclick = () => finishTofuPrompt(false);

function renderFileOfferCard() {
  if (!fileOfferCard) return;
  const head = pendingFileOffers[0];
  if (!head) {
    fileOfferCard.hidden = true;
    return;
  }
  fileOfferDetail.textContent = `Receive file "${head.name}" (${head.sizeBytes.toLocaleString()} bytes) from remote host?`;
  fileOfferQueue.textContent =
    pendingFileOffers.length > 1 ? `1 of ${pendingFileOffers.length}` : "Pending";
  fileOfferCard.hidden = false;
}

if (fileOfferAcceptBtn) {
  fileOfferAcceptBtn.onclick = () => {
    const head = pendingFileOffers.shift();
    renderFileOfferCard();
    if (head) void head.accept();
  };
}
if (fileOfferRejectBtn) {
  fileOfferRejectBtn.onclick = () => {
    const head = pendingFileOffers.shift();
    renderFileOfferCard();
    if (head) void head.reject("declined by user");
  };
}

trustChip.onclick = () => {
  if (!connectedHostPeerId) return;
  void navigator.clipboard?.writeText(connectedHostPeerId);
  const prev = trustChip.textContent;
  trustChip.textContent = "Copied PeerId!";
  setTimeout(() => {
    trustChip.textContent = prev;
  }, 1200);
};

muteBtn.onclick = () => {
  audioMuted = !audioMuted;
  muteBtn.textContent = audioMuted ? "Unmute" : "Mute";
  if (audioMuted) resetAudio();
  updateStreamMeta();
};

fullscreenBtn.onclick = () => {
  if (document.fullscreenElement) {
    void document.exitFullscreen?.();
  } else {
    void stageShell.requestFullscreen?.();
  }
};

// ── Tunnel Lifecycle ────────────────────────────────────────────────────────

function cleanupConnection() {
  finishTofuPrompt(false);
  pendingFileOffers = [];
  renderFileOfferCard();
  if (sendFileBtn) sendFileBtn.hidden = true;
  clearTimeout(resizeTimer);
  resizeTimer = null;
  const curRdp = rdp;
  rdp = null;
  if (curRdp) void curRdp.close().catch(() => {});
  const curPort = port;
  port = null;
  if (curPort) {
    try {
      curPort.postMessage({ type: "close" });
      curPort.disconnect();
    } catch {
      // Ignore disconnect errors.
    }
  }
  resetVideoDecoder();
  resetAudio();
  connectedHostPeerId = "";
  videoCodecLabel = "Waiting";
  sessionBar.hidden = true;
  trustChip.hidden = true;
  form.hidden = false;
  connectBtn.disabled = false;
  stageIdle.hidden = false;
  streamMeta.textContent = "Idle";
  setStatus("pill-muted", "Disconnected");
}

function openScreensharePort(params) {
  return new Promise((resolve, reject) => {
    const p = api.runtime.connect({ name: "pqpn-screenshare" });
    port = p;
    let handlers = { onData: null, onClose: null };
    const pendingChunks = [];
    let pendingClose = false;
    let settled = false;

    const toBytes = (raw) => (raw instanceof Uint8Array ? raw : new Uint8Array(raw ?? []));

    p.onMessage.addListener((msg) => {
      if (msg.type === "opened" && !settled) {
        settled = true;
        const initialChunks = Array.isArray(msg.buffered) ? msg.buffered.map(toBytes) : [];
        resolve({
          gatewayPeerId: msg.gatewayPeerId,
          startInfo: msg.startInfo,
          initialChunks,
          identity: {
            suite: msg.identity.suite,
            sigAlgId: msg.identity.sigAlgId,
            pk: fromHex(msg.identity.pkHex),
            sk: fromHex(msg.identity.skHex),
            peerId: msg.identity.peerId,
          },
          stream: {
            setHandlers(h) {
              handlers = h;
              while (pendingChunks.length > 0) {
                handlers.onData?.(pendingChunks.shift());
              }
              if (pendingClose) {
                pendingClose = false;
                handlers.onClose?.();
              }
            },
            send(bytes) {
              const arr = bytes instanceof Uint8Array ? Array.from(bytes) : Array.from(new Uint8Array(bytes));
              p.postMessage({ type: "data", bytes: arr });
              return Promise.resolve();
            },
            close() {
              try {
                p.postMessage({ type: "close" });
                p.disconnect();
              } catch {
                // Ignore close errors.
              }
              return Promise.resolve();
            },
          },
        });
      } else if (msg.type === "data") {
        const chunk = toBytes(msg.bytes);
        if (handlers.onData) handlers.onData(chunk);
        else pendingChunks.push(chunk);
      } else if (msg.type === "close") {
        if (handlers.onClose) handlers.onClose();
        else pendingClose = true;
      } else if (msg.type === "error") {
        const err = new Error(msg.error || "Screenshare tunnel error");
        if (!settled) {
          settled = true;
          reject(err);
        } else {
          setError(err.message);
          if (handlers.onClose) handlers.onClose();
          else pendingClose = true;
        }
      }
    });

    p.onDisconnect.addListener(() => {
      if (!settled) {
        settled = true;
        reject(new Error("Screenshare background channel disconnected"));
      } else if (handlers.onClose) {
        handlers.onClose();
      } else {
        pendingClose = true;
      }
    });

    p.postMessage({ type: "open", ...params });
  });
}

async function connectScreenshare(params) {
  setError("");
  connectBtn.disabled = true;
  setStatus("pill-warn", "Connecting…");

  try {
    const rawSealsText = sealsInput.value.trim();
    const trustedSeals = parseTrustedSealsInput(rawSealsText);
    const savedSpecs = rawSealsText
      ? rawSealsText
          .split(/[\n,]+/)
          .map((s) => s.trim())
          .filter(Boolean)
      : [];
    await saveScreenshareSeals(savedSpecs);

    const { width, height } = parseGeometry(params.geometry);
    const { gatewayPeerId, startInfo, initialChunks, identity, stream } =
      await openScreensharePort(params);

    setStatus("pill-warn", "E2E Handshake…");
    const e2e = new E2eInnerChannel(stream, initialChunks);
    await e2e.handshake({
      suite: identity.suite,
      clientIdentity: identity,
      expectedHostPeerId: startInfo.host_peer_id,
    });

    const handoff = await e2e.recvHandoff();
    const expectedProfile = startInfo.profile || params.profile || "desktop";
    verifyHandoffBinding(handoff, {
      sessionId: startInfo.session_id,
      profile: expectedProfile,
      gatewayPeerId,
    });

    if (handoff.rdp_transport && handoff.rdp_transport !== "plain-in-e2e") {
      throw new Error(
        `Host offered unsupported browser transport "${handoff.rdp_transport}" (native IronRDP plain-in-e2e required)`,
      );
    }

    // Prefer caller-requested host name over gateway-supplied host_name so a
    // malicious gateway cannot sidestep a TOFU pin by renaming startInfo.host_name.
    const hostLabel = params.host || startInfo.host_name || shortPeerFingerprint(e2e.hostPeerId);
    const knownHosts = await loadScreenshareKnownHosts();

    const trust = await verifyScreenshareHostTrust({
      mode: trustedSeals.length > 0 ? "kuipa-seal-or-tofu" : "tofu",
      gatewayPeerId,
      hostName: hostLabel,
      hostPeerId: e2e.hostPeerId,
      suite: identity.suite,
      handshakeHash: e2e.handshakeHash,
      attestation: handoff.fleet_attestation ?? null,
      trustedSeals,
      knownHosts,
      confirmNewTofu: async ({ hostName, hostPeerId }) =>
        promptTofuConfirmation(hostName, hostPeerId),
    });

    if (trust.kind === "tofu-new") {
      await saveScreenshareKnownHost(trust.pinKey, e2e.hostPeerId);
    }

    await e2e.sendViewerConfirm({
      sessionId: startInfo.session_id,
      profile: expectedProfile,
      gatewayPeerId,
    });

    viewOnlyMode = Boolean(
      params.viewOnly || startInfo.capabilities?.view_only || handoff.view_only,
    );
    audioMuted =
      params.audio === false ||
      startInfo.capabilities?.audio === false ||
      handoff.audio === false;
    muteBtn.textContent = audioMuted ? "Unmute" : "Mute";
    connectedHostPeerId = e2e.hostPeerId;

    canvas.width = width;
    canvas.height = height;
    ctx.fillStyle = "#05080a";
    ctx.fillRect(0, 0, width, height);

    setStatus("pill-warn", "Starting RDP…");
    let fileTransferPolicy = intersectFileTransferPolicy(
      startInfo.capabilities?.file_transfer,
      handoff.file_transfer,
    );
    if (viewOnlyMode) {
      fileTransferPolicy = intersectFileTransferPolicy(fileTransferPolicy, "from-host");
    }
    const canUpload = fileTransferPolicy === "to-host" || fileTransferPolicy === "bidirectional";
    if (sendFileBtn) sendFileBtn.hidden = !canUpload;

    rdp = new PlainRdpClient(e2e, {
      width,
      height,
      viewOnly: viewOnlyMode,
      fileTransferPolicy,
      onResize: (w, h) => {
        if (w > 0 && h > 0) {
          canvas.width = w;
          canvas.height = h;
          updateStreamMeta();
        }
      },
      onRgbaRect: handleRgbaRect,
      onH264Frame: handleH264Frame,
      onAudio: handleAudioPacket,
      onFileOffer: (offer) => {
        pendingFileOffers.push(offer);
        renderFileOfferCard();
      },
      onFileProgress: ({ outbound, transferredBytes, totalBytes }) => {
        const pct = totalBytes > 0 ? Math.min(100, Math.round((transferredBytes * 100) / totalBytes)) : 100;
        setStatus("pill-ok", `${outbound ? "Uploading" : "Downloading"} ${pct}%`);
      },
      onFileCompleted: ({ outbound, name, bytes }) => {
        setStatus("pill-ok", "Connected");
        if (!outbound && bytes) {
          const blob = new Blob([bytes]);
          const url = URL.createObjectURL(blob);
          const a = document.createElement("a");
          a.href = url;
          a.download = name;
          a.click();
          setTimeout(() => URL.revokeObjectURL(url), 10_000);
        }
      },
      onFileFailed: ({ transferId, outbound, reason }) => {
        if (!outbound) {
          pendingFileOffers = pendingFileOffers.filter((o) => o.transferId !== transferId);
          renderFileOfferCard();
        }
        setError(`File transfer failed: ${reason}`);
        setStatus("pill-ok", "Connected");
      },
      onClose: () => {
        if (rdp) cleanupConnection();
      },
    });
    await rdp.connect();

    form.hidden = true;
    sessionBar.hidden = false;
    sessionTarget.textContent = `${hostLabel} / ${expectedProfile}`;
    trustChip.hidden = false;
    trustChip.textContent =
      trust.kind === "fleet-seal"
        ? `Fleet Seal (${trust.sealName}) · ${shortPeerFingerprint(e2e.hostPeerId)}`
        : `TOFU Pinned · ${shortPeerFingerprint(e2e.hostPeerId)}`;
    setStatus("pill-ok", "Connected");
    updateStreamMeta();
    canvas.focus();

    void rdp.runLoop().catch((err) => {
      if (rdp) setError(err instanceof Error ? err.message : String(err));
      cleanupConnection();
    });
  } catch (err) {
    setError(err instanceof Error ? err.message : String(err));
    cleanupConnection();
  }
}

form.addEventListener("submit", (e) => {
  e.preventDefault();
  void connectScreenshare({
    host: form.elements.host.value.trim(),
    profile: form.elements.profile.value.trim() || "desktop",
    geometry: form.elements.geometry.value,
    viewOnly: form.elements.viewOnly.checked,
    audio: form.elements.audio.checked,
  });
});

disconnectBtn.onclick = () => cleanupConnection();

async function uploadBrowserFile(file) {
  if (!file || !rdp) return;
  if (file.size > FT_MAX_BROWSER_FILE) {
    setError(`File exceeds ${FT_MAX_BROWSER_FILE / (1024 * 1024)} MiB browser upload limit`);
    return;
  }
  try {
    const buf = new Uint8Array(await file.arrayBuffer());
    await rdp.sendFile(file.name, buf);
  } catch (err) {
    setError(`File upload failed: ${err instanceof Error ? err.message : err}`);
  }
}

if (sendFileBtn && sendFileInput) {
  sendFileBtn.onclick = () => sendFileInput.click();
  sendFileInput.onchange = async () => {
    const file = sendFileInput.files?.[0];
    sendFileInput.value = "";
    await uploadBrowserFile(file);
  };
}

canvas.addEventListener("dragover", (e) => {
  if (rdp && sendFileBtn && !sendFileBtn.hidden) {
    e.preventDefault();
  }
});
canvas.addEventListener("drop", async (e) => {
  if (!rdp || !sendFileBtn || sendFileBtn.hidden) return;
  e.preventDefault();
  const file = e.dataTransfer?.files?.[0];
  await uploadBrowserFile(file);
});

// ── Canvas Pointer, Keyboard & Dynamic Resize Forwarding ────────────────────

function canvasEventToCoords(ev) {
  const rect = canvas.getBoundingClientRect();
  if (rect.width <= 0 || rect.height <= 0) return { x: 0, y: 0 };
  const scale = Math.min(rect.width / canvas.width, rect.height / canvas.height);
  const drawW = canvas.width * scale;
  const drawH = canvas.height * scale;
  const offX = (rect.width - drawW) / 2;
  const offY = (rect.height - drawH) / 2;
  const x = Math.round(((ev.clientX - rect.left - offX) / drawW) * canvas.width);
  const y = Math.round(((ev.clientY - rect.top - offY) / drawH) * canvas.height);
  return {
    x: Math.max(0, Math.min(canvas.width - 1, x)),
    y: Math.max(0, Math.min(canvas.height - 1, y)),
  };
}

function domButtonToRdp(button) {
  if (button === 0) return 1; // left
  if (button === 1) return 2; // middle
  if (button === 2) return 3; // right
  if (button === 3) return 4; // X1
  if (button === 4) return 5; // X2
  return 1;
}

canvas.addEventListener("contextmenu", (e) => e.preventDefault());

canvas.addEventListener("pointermove", (e) => {
  if (!rdp || viewOnlyMode) return;
  const now = performance.now();
  if (now - lastMoveTs < 16) return;
  lastMoveTs = now;
  const { x, y } = canvasEventToCoords(e);
  void rdp.sendMouseMove(x, y);
});

canvas.addEventListener("pointerdown", (e) => {
  if (!rdp) return;
  canvas.focus();
  if (audioCtx?.state === "suspended") void audioCtx.resume().catch(() => {});
  if (viewOnlyMode) return;
  e.preventDefault();
  const { x, y } = canvasEventToCoords(e);
  void rdp.sendMouseButton(domButtonToRdp(e.button), true, x, y);
});

canvas.addEventListener("pointerup", (e) => {
  if (!rdp || viewOnlyMode) return;
  e.preventDefault();
  const { x, y } = canvasEventToCoords(e);
  void rdp.sendMouseButton(domButtonToRdp(e.button), false, x, y);
});

canvas.addEventListener(
  "wheel",
  (e) => {
    if (!rdp || viewOnlyMode) return;
    e.preventDefault();
    const { x, y } = canvasEventToCoords(e);
    if (e.deltaY !== 0) {
      const steps = e.deltaY < 0 ? 1 : -1;
      void rdp.sendWheel(false, steps, x, y);
    }
    if (e.deltaX !== 0) {
      const steps = e.deltaX > 0 ? 1 : -1;
      void rdp.sendWheel(true, steps, x, y);
    }
  },
  { passive: false },
);

canvas.addEventListener("keydown", (e) => {
  if (!rdp || viewOnlyMode) return;
  if (audioCtx?.state === "suspended") void audioCtx.resume().catch(() => {});
  const mapped = domCodeToRdpScancode(e.code);
  if (!mapped) return;
  e.preventDefault();
  void rdp.sendKey(mapped[0], mapped[1], true);
});

canvas.addEventListener("keyup", (e) => {
  if (!rdp || viewOnlyMode) return;
  const mapped = domCodeToRdpScancode(e.code);
  if (!mapped) return;
  e.preventDefault();
  void rdp.sendKey(mapped[0], mapped[1], false);
});

if (typeof globalThis.ResizeObserver === "function") {
  const ro = new globalThis.ResizeObserver(() => {
    if (!rdp || viewOnlyMode || !fitResizeChk.checked) return;
    clearTimeout(resizeTimer);
    resizeTimer = setTimeout(() => {
      if (!rdp || viewOnlyMode || !fitResizeChk.checked) return;
      const w = Math.max(320, Math.min(3840, Math.floor(stageViewport.clientWidth) & ~1));
      const h = Math.max(240, Math.min(2160, Math.floor(stageViewport.clientHeight) & ~1));
      if (Math.abs(w - canvas.width) >= 16 || Math.abs(h - canvas.height) >= 16) {
        void rdp.requestResize(w, h);
      }
    }, 300);
  });
  ro.observe(stageViewport);
}

window.addEventListener("beforeunload", () => cleanupConnection());

// ── Boot & Auto-Connect via Query Params ────────────────────────────────────

(async () => {
  const savedSeals = await loadScreenshareSeals().catch(() => []);
  sealsInput.value = savedSeals.join(", ");

  const qp = new URLSearchParams(globalThis.location?.search ?? "");
  const qHost = qp.get("host")?.trim();
  const qProfile = qp.get("profile")?.trim();
  const qSession = qp.get("session")?.trim();
  const qViewOnly = qp.get("view_only") === "1" || qp.get("view_only") === "true";

  await refreshHosts();

  if (qHost) hostInput.value = qHost;
  if (qProfile) profileInput.value = qProfile;
  if (qViewOnly) form.elements.viewOnly.checked = true;

  if (qSession) {
    void connectScreenshare({
      sessionId: qSession,
      profile: qProfile || "desktop",
      geometry: form.elements.geometry.value,
      viewOnly: qViewOnly,
      audio: true,
    });
  } else if (qHost) {
    void connectScreenshare({
      host: qHost,
      profile: qProfile || profileInput.value || "desktop",
      geometry: form.elements.geometry.value,
      viewOnly: qViewOnly,
      audio: true,
    });
  }
})();
