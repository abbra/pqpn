// Pure-JS PQPN v1 protocol core using @webpqc/mldsa, mlkem, and WebCrypto.
// Matches crates/pqpn-proto and docs/src/reference/design.md byte-for-byte.

import {
  createMlDsa65Signer,
  createMlDsa65Verifier,
  createMlDsa87Signer,
  createMlDsa87Verifier,
  createMlKem768Decapsulator,
  createMlKem768Encapsulator,
  createMlKem1024Decapsulator,
  createMlKem1024Encapsulator,
  generateMlDsa65KeyPair,
  generateMlDsa87KeyPair,
  generateMlKem768KeyPair,
  generateMlKem1024KeyPair,
} from "./pqc.bundle.js";

export const PROTOCOL_VERSION = 0x01;
export const SUITE_768 = 0x01;
export const SUITE_1024 = 0x02;

export const FRAME_KIND = Object.freeze({
  IpPacket: 0x01,
  TcpOpen: 0x02,
  TcpData: 0x03,
  TcpClose: 0x04,
  Keepalive: 0x06,
  Close: 0x09,
  RouteConfig: 0x0a,
  TcpOpenOk: 0x0d,
});

const ENC = new TextEncoder();
const PEER_ID_DOMAIN = ENC.encode("pqpn-peer-id/v1");
const PROTO_DOMAIN = ENC.encode("pqpn/v1");
const H1_LABEL = ENC.encode("h1");
const H2_LABEL = ENC.encode("h2");
const SERVER_CTX = ENC.encode("pqpn/v1/server-hello");
const CLIENT_CTX = ENC.encode("pqpn/v1/client-finish");
const INITIAL_TRAFFIC_INFO = ENC.encode("pqpn/v1 initial-traffic");
export const FLEET_ATTEST_CONTEXT = ENC.encode("pqpn-screenshare/v1/fleet-attest");

export function toHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function fromHex(hex) {
  const clean = String(hex ?? "").trim().toLowerCase();
  if (clean.length % 2 !== 0 || !/^[0-9a-f]*$/.test(clean)) {
    throw new Error("Invalid hex string");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function concatBytes(...parts) {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

function writeU32BE(buf, offset, val) {
  buf[offset] = (val >>> 24) & 0xff;
  buf[offset + 1] = (val >>> 16) & 0xff;
  buf[offset + 2] = (val >>> 8) & 0xff;
  buf[offset + 3] = val & 0xff;
}

function readU32BE(buf, offset) {
  return (
    ((buf[offset] << 24) | (buf[offset + 1] << 16) | (buf[offset + 2] << 8) | buf[offset + 3]) >>>
    0
  );
}

function writeU64BE(buf, offset, val) {
  const hi = Math.floor(val / 0x100000000);
  const lo = val >>> 0;
  writeU32BE(buf, offset, hi);
  writeU32BE(buf, offset + 4, lo);
}

function readU64BE(buf, offset) {
  const hi = readU32BE(buf, offset);
  const lo = readU32BE(buf, offset + 4);
  return hi * 0x100000000 + lo;
}

function writeB32(bytes) {
  const out = new Uint8Array(4 + bytes.length);
  writeU32BE(out, 0, bytes.length);
  out.set(bytes, 4);
  return out;
}

function suiteOps(suite) {
  if (suite === SUITE_768) {
    return {
      suite: SUITE_768,
      sigAlgId: 0x01,
      hashName: "SHA-256",
      genKem: generateMlKem768KeyPair,
      kemEncap: createMlKem768Encapsulator,
      kemDecap: createMlKem768Decapsulator,
      genSig: generateMlDsa65KeyPair,
      signer: createMlDsa65Signer,
      verifier: createMlDsa65Verifier,
    };
  }
  if (suite === SUITE_1024) {
    return {
      suite: SUITE_1024,
      sigAlgId: 0x02,
      hashName: "SHA-384",
      genKem: generateMlKem1024KeyPair,
      kemEncap: createMlKem1024Encapsulator,
      kemDecap: createMlKem1024Decapsulator,
      genSig: generateMlDsa87KeyPair,
      signer: createMlDsa87Signer,
      verifier: createMlDsa87Verifier,
    };
  }
  throw new Error(`Unsupported PQPN suite: ${suite}`);
}

export async function computePeerId(sigAlgId, publicKeyBytes) {
  const input = concatBytes(PEER_ID_DOMAIN, new Uint8Array([sigAlgId]), publicKeyBytes);
  const digest = await crypto.subtle.digest("SHA-256", input);
  return toHex(new Uint8Array(digest));
}

export async function generateIdentity(suite = SUITE_768) {
  const ops = suiteOps(suite);
  const [pk, sk] = await ops.genSig();
  const peerId = await computePeerId(ops.sigAlgId, pk);
  return { suite: ops.suite, sigAlgId: ops.sigAlgId, pk, sk, peerId };
}

export function encodeClientHello({ suite, clientNonce, clientIdentityPk, clientEphemeralKemPk }) {
  return concatBytes(
    new Uint8Array([PROTOCOL_VERSION, suite]),
    clientNonce,
    writeB32(clientIdentityPk),
    writeB32(clientEphemeralKemPk),
  );
}

export function decodeServerHello(bytes) {
  if (!(bytes instanceof Uint8Array)) bytes = new Uint8Array(bytes);
  let off = 0;
  const need = (n) => {
    if (off + n > bytes.length) throw new Error("Truncated ServerHello");
  };
  const readB32 = () => {
    need(4);
    const len = readU32BE(bytes, off);
    off += 4;
    need(len);
    const slice = bytes.slice(off, off + len);
    off += len;
    return slice;
  };
  need(2 + 16 + 32);
  const version = bytes[off++];
  if (version !== PROTOCOL_VERSION) throw new Error(`Unsupported ServerHello version: ${version}`);
  const suite = bytes[off++];
  const sessionId = bytes.slice(off, off + 16);
  off += 16;
  const serverNonce = bytes.slice(off, off + 32);
  off += 32;
  const serverIdentityPk = readB32();
  const serverKemPk = readB32();
  const kemCiphertext1 = readB32();
  const serverSignature = readB32();
  if (off !== bytes.length) throw new Error("Trailing bytes in ServerHello");
  return {
    version,
    suite,
    sessionId,
    serverNonce,
    serverIdentityPk,
    serverKemPk,
    kemCiphertext1,
    serverSignature,
  };
}

export function encodeClientFinish({ sessionId, kemCiphertext2, clientSignature }) {
  return concatBytes(
    new Uint8Array([PROTOCOL_VERSION]),
    sessionId,
    writeB32(kemCiphertext2),
    writeB32(clientSignature),
  );
}

async function hkdfExpand(hashName, ikm, salt, info, length) {
  const key = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "HKDF", hash: hashName, salt, info },
    key,
    length * 8,
  );
  return new Uint8Array(bits);
}

export class PqpnEstablishedSession {
  constructor({ sessionId, sendKey, sendIv, recvKey, recvIv, rekeySecret }) {
    this.sessionId = sessionId;
    this.sendKey = sendKey;
    this.sendIv = sendIv;
    this.recvKey = recvKey;
    this.recvIv = recvIv;
    this.rekeySecret = rekeySecret;
    this.epoch = 0;
    this.sendCounter = 0;
    this.recvHighest = -1;
  }

  async sealFrame(kind, streamId, payloadBytes) {
    const payload = payloadBytes instanceof Uint8Array ? payloadBytes : new Uint8Array(payloadBytes);
    const counter = this.sendCounter++;
    const ctLen = payload.length + 16;
    const header = new Uint8Array(40);
    header[0] = 0x50; // 'P'
    header[1] = 0x51; // 'Q'
    header[2] = PROTOCOL_VERSION;
    header[3] = kind;
    writeU32BE(header, 4, this.epoch);
    writeU32BE(header, 8, streamId);
    writeU64BE(header, 12, counter);
    header.set(this.sessionId, 20);
    writeU32BE(header, 36, ctLen);

    const nonce = new Uint8Array(12);
    nonce.set(this.sendIv, 0);
    writeU64BE(nonce, 4, counter);

    const ct = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: nonce, additionalData: header, tagLength: 128 },
      this.sendKey,
      payload,
    );
    return concatBytes(header, new Uint8Array(ct));
  }

  async openFrame(wireBytes) {
    const wire = wireBytes instanceof Uint8Array ? wireBytes : new Uint8Array(wireBytes);
    if (wire.length < 40 + 16) throw new Error("Truncated PQPN frame");
    if (wire[0] !== 0x50 || wire[1] !== 0x51 || wire[2] !== PROTOCOL_VERSION) {
      throw new Error("Invalid PQPN frame header");
    }
    const kind = wire[3];
    const epoch = readU32BE(wire, 4);
    if (epoch !== this.epoch) throw new Error(`Unexpected epoch ${epoch}`);
    const streamId = readU32BE(wire, 8);
    const counter = readU64BE(wire, 12);
    for (let i = 0; i < 16; i++) {
      if (wire[20 + i] !== this.sessionId[i]) throw new Error("SessionId mismatch");
    }
    const ctLen = readU32BE(wire, 36);
    if (40 + ctLen !== wire.length) throw new Error("Frame length mismatch");
    if (counter <= this.recvHighest) throw new Error("Replayed frame counter");

    const header = wire.slice(0, 40);
    const ct = wire.slice(40);
    const nonce = new Uint8Array(12);
    nonce.set(this.recvIv, 0);
    writeU64BE(nonce, 4, counter);

    const pt = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: nonce, additionalData: header, tagLength: 128 },
      this.recvKey,
      ct,
    );
    this.recvHighest = Math.max(this.recvHighest, counter);
    return { kind, streamId, payload: new Uint8Array(pt) };
  }
}

export async function startClientHandshake(suite, clientIdentity, pinnedServerPeerId) {
  const ops = suiteOps(suite);
  const clientNonce = crypto.getRandomValues(new Uint8Array(32));
  const [ephemPk, ephemSk] = await ops.genKem();
  const clientHelloBytes = encodeClientHello({
    suite,
    clientNonce,
    clientIdentityPk: clientIdentity.pk,
    clientEphemeralKemPk: ephemPk,
  });

  async function finishHandshake(serverHelloBytes) {
    const sh = decodeServerHello(serverHelloBytes);
    if (sh.suite !== suite) {
      throw new Error(`Suite mismatch: expected ${suite}, got ${sh.suite}`);
    }
    const actualPeerId = await computePeerId(ops.sigAlgId, sh.serverIdentityPk);
    if (pinnedServerPeerId && actualPeerId !== String(pinnedServerPeerId).toLowerCase()) {
      throw new Error(`Gateway PeerId mismatch: expected ${pinnedServerPeerId}, got ${actualPeerId}`);
    }

    const h1Input = concatBytes(
      PROTO_DOMAIN,
      H1_LABEL,
      clientHelloBytes,
      sh.sessionId,
      sh.serverNonce,
      sh.serverIdentityPk,
      sh.serverKemPk,
      sh.kemCiphertext1,
    );
    const h1 = new Uint8Array(await crypto.subtle.digest(ops.hashName, h1Input));
    const verifier = await ops.verifier(sh.serverIdentityPk);
    const sigOk = await verifier.verify(sh.serverSignature, h1, { context: SERVER_CTX });
    if (!sigOk) {
      throw new Error("Invalid gateway ML-DSA signature on ServerHello");
    }

    const decap = await ops.kemDecap(ephemSk);
    const ss1 = await decap.decap(sh.kemCiphertext1);
    if (typeof decap.destroy === "function") decap.destroy();

    const encap = await ops.kemEncap(sh.serverKemPk);
    const [ct2, ss2] = await encap.encap();

    const h2 = new Uint8Array(
      await crypto.subtle.digest(ops.hashName, concatBytes(PROTO_DOMAIN, H2_LABEL, h1, ct2)),
    );
    const signer = await ops.signer(clientIdentity.sk);
    const clientSignature = await signer.sign(h2, { context: CLIENT_CTX });
    if (typeof signer.destroy === "function") signer.destroy();

    const clientFinishBytes = encodeClientFinish({
      sessionId: sh.sessionId,
      kemCiphertext2: ct2,
      clientSignature,
    });

    const info = concatBytes(INITIAL_TRAFFIC_INFO, new Uint8Array([suite]), sh.sessionId, h2);
    const derived = await hkdfExpand(ops.hashName, concatBytes(ss1, ss2), PROTO_DOMAIN, info, 104);
    const c2sKeyBytes = derived.slice(0, 32);
    const c2sIv = derived.slice(32, 36);
    const s2cKeyBytes = derived.slice(36, 68);
    const s2cIv = derived.slice(68, 72);
    const rekeySecret = derived.slice(72, 104);

    const [sendKey, recvKey] = await Promise.all([
      crypto.subtle.importKey("raw", c2sKeyBytes, "AES-GCM", false, ["encrypt"]),
      crypto.subtle.importKey("raw", s2cKeyBytes, "AES-GCM", false, ["decrypt"]),
    ]);

    return {
      clientFinishBytes,
      gatewayPeerId: actualPeerId,
      handshakeHash: h2,
      session: new PqpnEstablishedSession({
        sessionId: sh.sessionId,
        sendKey,
        sendIv: c2sIv,
        recvKey,
        recvIv: s2cIv,
        rekeySecret,
      }),
    };
  }

  return { clientHelloBytes, finishHandshake };
}

function decodeBase64(b64) {
  const clean = String(b64 ?? "").trim();
  if (typeof Buffer !== "undefined") {
    return new Uint8Array(Buffer.from(clean, "base64"));
  }
  const bin = atob(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function normalizeSealId(text) {
  const clean = String(text ?? "").trim().replace(/-/g, "").toLowerCase();
  if (clean.length !== 32 || !/^[0-9a-f]{32}$/.test(clean)) {
    throw new Error(`Invalid kuipa seal_id: ${text}`);
  }
  return clean;
}

export async function verifyFleetAttestation({
  attestation,
  trustedSeals,
  suite = SUITE_768,
  hostPeerId,
  handshakeHash,
}) {
  if (!attestation || !Array.isArray(trustedSeals) || trustedSeals.length === 0) {
    throw new Error("Missing fleet seal attestation or trusted seals");
  }
  const ops = suiteOps(suite);
  const sealHex = normalizeSealId(attestation.seal_id);
  const sealBytes = fromHex(sealHex);
  const pkBytes = decodeBase64(attestation.pubkey_b64);
  const sigBytes = decodeBase64(attestation.sig_b64);
  const pkPeerId = await computePeerId(ops.sigAlgId, pkBytes);

  const matched = trustedSeals.find((entry) => {
    try {
      if (normalizeSealId(entry.seal_id) !== sealHex) return false;
    } catch {
      return false;
    }
    const want = String(entry.pubkey_or_peer_id ?? "").trim();
    return want === String(attestation.pubkey_b64 ?? "").trim() || want.toLowerCase() === pkPeerId;
  });
  if (!matched) {
    throw new Error(`Untrusted kuipa fleet seal ${sealHex} / key ${pkPeerId.slice(0, 12)}`);
  }

  const hostBytes = fromHex(String(hostPeerId ?? "").trim());
  if (hostBytes.length !== 32) {
    throw new Error("Invalid hostPeerId length");
  }
  const msg = concatBytes(sealBytes, hostBytes, handshakeHash);
  const verifier = await ops.verifier(pkBytes);
  const ok = await verifier.verify(sigBytes, msg, { context: FLEET_ATTEST_CONTEXT });
  if (!ok) {
    throw new Error("Invalid ML-DSA fleet attestation signature");
  }
  return matched.name || sealHex;
}
