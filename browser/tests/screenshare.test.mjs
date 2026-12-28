import test from "node:test";
import assert from "node:assert/strict";

import {
  FLEET_ATTEST_CONTEXT,
  SUITE_768,
  computePeerId,
  concatBytes,
  fromHex,
  verifyFleetAttestation,
} from "../lib/pqpn-proto.js";
import { createMlDsa65Signer, generateMlDsa65KeyPair } from "../lib/pqc.bundle.js";
import {
  PlainRdpClient,
  domCodeToRdpScancode,
  encodeDisplayControlLayout,
  encodeEgfxCapsAdvertise,
  encodeFastPathKey,
  encodeFastPathMouseMove,
  encodeFastPathWheel,
  parseTrustedSealsInput,
  processAudioDvcPayload,
  processEgfxPayload,
  verifyHandoffBinding,
  verifyScreenshareHostTrust,
} from "../lib/pqpn-screenshare.js";

test("verifyFleetAttestation validates real ML-DSA-65 proof over seal_id || host_peer_id || h2", async () => {
  const [pk, sk] = await generateMlDsa65KeyPair();
  const sealHex = "0123456789abcdef0123456789abcdef";
  const hostPeerId = "aa".repeat(32);
  const h2 = new Uint8Array(32).fill(0x42);

  const msg = concatBytes(fromHex(sealHex), fromHex(hostPeerId), h2);
  const signer = await createMlDsa65Signer(sk);
  const sig = await signer.sign(msg, { context: FLEET_ATTEST_CONTEXT });
  const pkPeerId = await computePeerId(0x01, pk);

  const att = {
    seal_id: sealHex,
    pubkey_b64: Buffer.from(pk).toString("base64"),
    sig_b64: Buffer.from(sig).toString("base64"),
  };
  const trusted = [{ name: "corp-hosts", seal_id: sealHex, pubkey_or_peer_id: pkPeerId }];

  const matched = await verifyFleetAttestation({
    attestation: att,
    trustedSeals: trusted,
    suite: SUITE_768,
    hostPeerId,
    handshakeHash: h2,
  });
  assert.equal(matched, "corp-hosts");

  // Tampering with h2 fails closed.
  const badH2 = new Uint8Array(h2);
  badH2[0] ^= 0xff;
  await assert.rejects(() =>
    verifyFleetAttestation({
      attestation: att,
      trustedSeals: trusted,
      suite: SUITE_768,
      hostPeerId,
      handshakeHash: badH2,
    }),
  );
});

test("verifyScreenshareHostTrust enforces TOFU pinning and rejects changed host keys", async () => {
  const gw = "11".repeat(32);
  const hostA = "22".repeat(32);
  const hostB = "33".repeat(32);
  const known = {};

  const first = await verifyScreenshareHostTrust({
    mode: "tofu",
    knownHosts: known,
    gatewayPeerId: gw,
    hostName: "client2",
    hostPeerId: hostA,
    handshakeHash: new Uint8Array(32),
    confirmNewTofu: async () => true,
  });
  assert.equal(first.kind, "tofu-new");
  known[first.pinKey] = first.pinRecord;

  const second = await verifyScreenshareHostTrust({
    mode: "tofu",
    knownHosts: known,
    gatewayPeerId: gw,
    hostName: "client2",
    hostPeerId: hostA,
    handshakeHash: new Uint8Array(32),
    confirmNewTofu: async () => false,
  });
  assert.equal(second.kind, "tofu-pinned");

  await assert.rejects(
    () =>
      verifyScreenshareHostTrust({
        mode: "tofu",
        knownHosts: known,
        gatewayPeerId: gw,
        hostName: "client2",
        hostPeerId: hostB,
        handshakeHash: new Uint8Array(32),
        confirmNewTofu: async () => true,
      }),
    /HOST KEY CHANGED/,
  );
});

test("verifyHandoffBinding rejects cross-profile or cross-session swaps", () => {
  const gw = "aa".repeat(32);
  verifyHandoffBinding(
    { session_id: "s1", profile: "console", gateway_peer_id: gw },
    { sessionId: "s1", profile: "console", gatewayPeerId: gw },
  );
  assert.throws(
    () =>
      verifyHandoffBinding(
        { session_id: "s1", profile: "app:firefox", gateway_peer_id: gw },
        { sessionId: "s1", profile: "console", gatewayPeerId: gw },
      ),
    /binding mismatch/,
  );
});

test("processEgfxPayload decodes ResetGraphics, AVC420 H.264, BGRA rect, and emits FrameAck", () => {
  const state = { surfaces: new Map(), totalFramesDecoded: 0 };
  const makeHdr = (cmdId, body) => {
    const out = new Uint8Array(8 + body.length);
    const dv = new DataView(out.buffer);
    dv.setUint16(0, cmdId, true);
    dv.setUint32(4, out.length, true);
    out.set(body, 8);
    return out;
  };

  // ResetGraphics 1280x720
  const rg = new Uint8Array(8);
  new DataView(rg.buffer).setUint32(0, 1280, true);
  new DataView(rg.buffer).setUint32(4, 720, true);

  // CreateSurface(0, 1280, 720)
  const cs = new Uint8Array(7);
  new DataView(cs.buffer).setUint16(0, 0, true);
  new DataView(cs.buffer).setUint16(2, 1280, true);
  new DataView(cs.buffer).setUint16(4, 720, true);
  cs[6] = 0x20;

  // WireToSurface1 AVC420 with 1 region rect (14 byte metablock) + fake NAL
  const nal = new Uint8Array([0x00, 0x00, 0x00, 0x01, 0x65, 0x88]);
  const avc = new Uint8Array(17 + 14 + nal.length);
  const adv = new DataView(avc.buffer);
  adv.setUint16(0, 0, true); // surface 0
  adv.setUint16(2, 0x000b, true); // AVC420
  avc[4] = 0x20;
  adv.setUint16(9, 1280, true);
  adv.setUint16(11, 720, true);
  adv.setUint32(13, 14 + nal.length, true);
  adv.setUint32(17, 1, true); // numRegionRects = 1
  avc.set(nal, 17 + 14);

  // EndFrame(7)
  const ef = new Uint8Array(4);
  new DataView(ef.buffer).setUint32(0, 7, true);

  const batch = concatBytes(
    new Uint8Array([0xe0, 0x04]), // ZGFX uncompressed single segment
    makeHdr(0x000e, rg),
    makeHdr(0x0009, cs),
    makeHdr(0x0001, avc),
    makeHdr(0x000c, ef),
  );

  const { events, replies } = processEgfxPayload(batch, state);
  assert.equal(events.length, 2);
  assert.deepEqual(events[0], { kind: "resize", width: 1280, height: 720 });
  assert.equal(events[1].kind, "h264");
  assert.equal(events[1].width, 1280);
  assert.deepEqual(Array.from(events[1].nalData), Array.from(nal));
  assert.equal(replies.length, 1);
  assert.equal(new DataView(replies[0].buffer).getUint16(0, true), 0x000d); // FRAME_ACKNOWLEDGE
  assert.equal(new DataView(replies[0].buffer).getUint32(12, true), 7);
});

test("processAudioDvcPayload negotiates 48kHz Opus and emits WaveConfirm", () => {
  const state = { formats: [] };
  // Build SNDC_FORMATS advertising 48kHz stereo Opus (0x704F)
  const opusFmt = new Uint8Array(18);
  const fdv = new DataView(opusFmt.buffer);
  fdv.setUint16(0, 0x704f, true);
  fdv.setUint16(2, 2, true);
  fdv.setUint32(4, 48000, true);
  const body = new Uint8Array(20 + 18);
  const bdv = new DataView(body.buffer);
  bdv.setUint16(14, 1, true); // 1 format
  body[16] = 1; // blockNo
  bdv.setUint16(17, 8, true); // version 8
  body.set(opusFmt, 20);
  const formatsPdu = concatBytes(new Uint8Array([0x07, 0x00, body.length & 0xff, body.length >>> 8]), body);

  const neg = processAudioDvcPayload(formatsPdu, state);
  assert.equal(neg.replies.length, 2); // ClientAudioFormats + QualityMode
  assert.equal(state.formats.length, 1);
  assert.equal(state.formats[0].tag, 0x704f);

  // Send SNDC_WAVE2 with 3-byte Opus payload
  const waveBody = new Uint8Array(12 + 3);
  const wdv = new DataView(waveBody.buffer);
  wdv.setUint16(0, 123, true);
  wdv.setUint16(2, 0, true);
  waveBody[4] = 9; // blockNo
  wdv.setUint32(8, 456, true);
  waveBody.set([0xf8, 0xff, 0xfe], 12);
  const wavePdu = concatBytes(new Uint8Array([0x0d, 0x00, waveBody.length & 0xff, 0x00]), waveBody);

  const res = processAudioDvcPayload(wavePdu, state);
  assert.equal(res.packets.length, 1);
  assert.equal(res.packets[0].codec, "opus");
  assert.equal(res.packets[0].sampleRate, 48000);
  assert.deepEqual(Array.from(res.packets[0].data), [0xf8, 0xff, 0xfe]);
  assert.equal(res.replies.length, 1);
  assert.equal(res.replies[0][0], 0x05); // SNDC_WAVECONFIRM
  assert.equal(res.replies[0][6], 9); // confirmed blockNo
});

test("Fast-Path input and DisplayControl encoders produce valid PDUs", () => {
  assert.deepEqual(domCodeToRdpScancode("KeyA"), [0x1e, false]);
  assert.deepEqual(domCodeToRdpScancode("ArrowUp"), [0x48, true]);
  assert.deepEqual(domCodeToRdpScancode("MetaLeft"), [0x5b, true]);

  const kp = encodeFastPathKey(0x1e, false, true);
  assert.deepEqual(Array.from(kp), [0x04, 0x04, 0x00, 0x1e]);
  const kr = encodeFastPathKey(0x48, true, false);
  assert.deepEqual(Array.from(kr), [0x04, 0x04, 0x03, 0x48]);

  const mm = encodeFastPathMouseMove(640, 360);
  assert.equal(mm[0], 0x04);
  assert.equal(mm[2], 0x20);
  assert.equal(encodeEgfxCapsAdvertise().length, 8 + 2 + 24);
  assert.equal(encodeDisplayControlLayout(1600, 900).length, 56);

  // Negative wheel steps must use 9-bit two's complement (PTRFLAGS_WHEEL=0x0200 | (-120 & 0x01ff) = 0x0388).
  const wDown = encodeFastPathWheel(false, -1, 100, 200);
  const wDownFlags = wDown[3] | (wDown[4] << 8);
  assert.equal(wDownFlags, 0x0200 | ((-120) & 0x01ff));
  const wUp = encodeFastPathWheel(false, 1, 100, 200);
  const wUpFlags = wUp[3] | (wUp[4] << 8);
  assert.equal(wUpFlags, 0x0200 | 120);
});

test("verifyScreenshareHostTrust fails closed on invalid attestation in kuipa-seal-or-tofu", async () => {
  const [pk, sk] = await generateMlDsa65KeyPair();
  const sealHex = "0123456789abcdef0123456789abcdef";
  const hostPeerId = "aa".repeat(32);
  const h2 = new Uint8Array(32).fill(0x55);
  const msg = concatBytes(fromHex(sealHex), fromHex(hostPeerId), h2);
  const signer = await createMlDsa65Signer(sk);
  const sig = await signer.sign(msg, { context: FLEET_ATTEST_CONTEXT });
  const pkPeerId = await computePeerId(0x01, pk);

  // Tamper signature so verification must fail instead of falling back to TOFU.
  const badSig = new Uint8Array(sig);
  badSig[0] ^= 0xff;
  const att = {
    seal_id: sealHex,
    pubkey_b64: Buffer.from(pk).toString("base64"),
    sig_b64: Buffer.from(badSig).toString("base64"),
  };
  const trusted = [{ name: "corp-hosts", seal_id: sealHex, pubkey_or_peer_id: pkPeerId }];

  let prompted = false;
  await assert.rejects(
    () =>
      verifyScreenshareHostTrust({
        mode: "kuipa-seal-or-tofu",
        trustedSeals: trusted,
        knownHosts: {},
        gatewayPeerId: "11".repeat(32),
        hostName: "client2",
        hostPeerId,
        suite: SUITE_768,
        handshakeHash: h2,
        attestation: att,
        confirmNewTofu: async () => {
          prompted = true;
          return true;
        },
      }),
    /Invalid ML-DSA fleet attestation signature/,
  );
  assert.equal(prompted, false);

  // Legacy { peerId } pins still match and detect key changes.
  const legacyRes = await verifyScreenshareHostTrust({
    mode: "tofu",
    knownHosts: { [`${"11".repeat(32)}:client2`]: { peerId: hostPeerId } },
    gatewayPeerId: "11".repeat(32),
    hostName: "client2",
    hostPeerId,
    handshakeHash: h2,
  });
  assert.equal(legacyRes.kind, "tofu-pinned");
});

test("parseTrustedSealsInput parses structured entries and PlainRdpClient rejects 0-length PDUs", () => {
  const parsed = parseTrustedSealsInput(
    "corp:0123456789abcdef0123456789abcdef:deadbeef, 0123456789abcdef0123456789abcdef=cafebabe",
  );
  assert.equal(parsed.length, 2);
  assert.deepEqual(parsed[0], {
    name: "corp",
    seal_id: "0123456789abcdef0123456789abcdef",
    pubkey_or_peer_id: "deadbeef",
  });
  assert.equal(parsed[1].pubkey_or_peer_id, "cafebabe");
  assert.throws(() => parseTrustedSealsInput("bare-hex-without-pubkey"));

  const rdp = new PlainRdpClient(null);
  rdp.rdpBuf = new Uint8Array([0x03, 0x00, 0x00, 0x00]);
  assert.throws(() => rdp._peekRdpPduLength(), /Invalid TPKT length/);
  rdp.rdpBuf = new Uint8Array([0x00, 0x00]);
  assert.throws(() => rdp._peekRdpPduLength(), /Invalid Fast-Path PDU length/);
});
