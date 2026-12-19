// Pure-JS WebCrypto SSH2 client (mlkem768x25519-sha256, curve25519-sha256,
// ssh-ed25519, aes256-gcm@openssh.com, publickey + password/keyboard-interactive).
// Zero Node polyfills; runs over any pqpn/v1 TcpOpen stream.

import { createMlKem768Decapsulator, generateMlKem768KeyPair } from "./pqc.bundle.js";

const ENC = new TextEncoder();
const DEC = new TextDecoder();

export const SSH_CLIENT_BANNER = "SSH-2.0-PQPN_Browser_0.2";

const CLIENT_KEX_ALGS = [
  "mlkem768x25519-sha256",
  "curve25519-sha256",
  "curve25519-sha256@libssh.org",
];
const MLKEM768_EK_LEN = 1184;
const MLKEM768_CT_LEN = 1088;
const X25519_KEY_LEN = 32;
const ED25519_PKCS8_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
  0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);

const SSH_MSG = Object.freeze({
  DISCONNECT: 1,
  IGNORE: 2,
  UNIMPLEMENTED: 3,
  DEBUG: 4,
  SERVICE_REQUEST: 5,
  SERVICE_ACCEPT: 6,
  EXT_INFO: 7,
  KEXINIT: 20,
  NEWKEYS: 21,
  KEX_ECDH_INIT: 30,
  KEX_ECDH_REPLY: 31,
  USERAUTH_REQUEST: 50,
  USERAUTH_FAILURE: 51,
  USERAUTH_SUCCESS: 52,
  USERAUTH_BANNER: 53,
  USERAUTH_INFO_REQUEST: 60,
  USERAUTH_PK_OK: 60,
  USERAUTH_INFO_RESPONSE: 61,
  GLOBAL_REQUEST: 80,
  REQUEST_SUCCESS: 81,
  REQUEST_FAILURE: 82,
  CHANNEL_OPEN: 90,
  CHANNEL_OPEN_CONFIRMATION: 91,
  CHANNEL_OPEN_FAILURE: 92,
  CHANNEL_WINDOW_ADJUST: 93,
  CHANNEL_DATA: 94,
  CHANNEL_EXTENDED_DATA: 95,
  CHANNEL_EOF: 96,
  CHANNEL_CLOSE: 97,
  CHANNEL_REQUEST: 98,
  CHANNEL_SUCCESS: 99,
  CHANNEL_FAILURE: 100,
});

export function concatBytes(...parts) {
  let len = 0;
  for (const p of parts) len += p.length;
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

export function writeU32(n) {
  const b = new Uint8Array(4);
  b[0] = (n >>> 24) & 0xff;
  b[1] = (n >>> 16) & 0xff;
  b[2] = (n >>> 8) & 0xff;
  b[3] = n & 0xff;
  return b;
}

export function readU32(buf, off = 0) {
  return ((buf[off] << 24) | (buf[off + 1] << 16) | (buf[off + 2] << 8) | buf[off + 3]) >>> 0;
}

export function writeString(strOrBytes) {
  const bytes = typeof strOrBytes === "string" ? ENC.encode(strOrBytes) : strOrBytes;
  return concatBytes(writeU32(bytes.length), bytes);
}

export function readString(buf, off) {
  const len = readU32(buf, off);
  const start = off + 4;
  if (start + len > buf.length) throw new Error("Truncated SSH string");
  return { value: buf.slice(start, start + len), nextOffset: start + len };
}

export function writeMpint(bytes) {
  let off = 0;
  while (off < bytes.length && bytes[off] === 0) off++;
  if (off === bytes.length) return writeU32(0);
  const trimmed = bytes.slice(off);
  const needsZero = (trimmed[0] & 0x80) !== 0;
  const out = needsZero ? concatBytes(new Uint8Array([0]), trimmed) : trimmed;
  return writeString(out);
}

export function writeNameList(names) {
  return writeString(names.join(","));
}

export function incrementGcmIv(iv) {
  for (let i = 11; i >= 4; i--) {
    iv[i] = (iv[i] + 1) & 0xff;
    if (iv[i] !== 0) break;
  }
}

function toBase64(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function toBase64NoPad(bytes) {
  return toBase64(bytes).replace(/=+$/, "");
}

function toBase64Url(bytes) {
  return toBase64NoPad(bytes).replace(/\+/g, "-").replace(/\//g, "_");
}

function fromBase64(str) {
  const clean = str.replace(/\s+/g, "");
  const bin = atob(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function buildKexInitPayload() {
  const cookie = crypto.getRandomValues(new Uint8Array(16));
  return concatBytes(
    new Uint8Array([SSH_MSG.KEXINIT]),
    cookie,
    writeNameList(CLIENT_KEX_ALGS),
    writeNameList(["ssh-ed25519"]),
    writeNameList(["aes256-gcm@openssh.com"]),
    writeNameList(["aes256-gcm@openssh.com"]),
    writeNameList(["none"]),
    writeNameList(["none"]),
    writeNameList(["none"]),
    writeNameList(["none"]),
    writeNameList([]),
    writeNameList([]),
    new Uint8Array([0]),
    writeU32(0),
  );
}

function parseServerKexAlgs(serverKexInit) {
  if (serverKexInit.length < 17) throw new Error("Truncated server KEXINIT");
  const kexList = readString(serverKexInit, 17);
  return DEC.decode(kexList.value).split(",").filter(Boolean);
}

export async function generateSshEd25519Key(comment = "pqpn-browser") {
  const kp = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
  const pubRaw = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", kp.privateKey));
  const publicKeyBlob = concatBytes(writeString("ssh-ed25519"), writeString(pubRaw));
  const pubB64 = toBase64(publicKeyBlob);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", publicKeyBlob));
  const fingerprint = `SHA256:${toBase64NoPad(digest)}`;
  return {
    alg: "ssh-ed25519",
    privateKey: kp.privateKey,
    publicKeyBlob,
    pkcs8B64: toBase64(pkcs8),
    pubB64,
    authorizedKey: `ssh-ed25519 ${pubB64} ${comment}`,
    fingerprint,
    comment,
  };
}

export async function importStoredSshEd25519Key(stored) {
  if (!stored?.pkcs8B64 || !stored?.pubB64) {
    throw new Error("Invalid stored SSH Ed25519 key");
  }
  const pkcs8 = fromBase64(stored.pkcs8B64);
  const publicKeyBlob = fromBase64(stored.pubB64);
  const privateKey = await crypto.subtle.importKey("pkcs8", pkcs8, "Ed25519", false, ["sign"]);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", publicKeyBlob));
  return {
    alg: "ssh-ed25519",
    privateKey,
    publicKeyBlob,
    authorizedKey: stored.authorizedKey || `ssh-ed25519 ${stored.pubB64} pqpn-browser`,
    fingerprint: stored.fingerprint || `SHA256:${toBase64NoPad(digest)}`,
  };
}

function pad32(bytes) {
  let off = 0;
  while (off < bytes.length && bytes[off] === 0) off++;
  const trimmed = bytes.slice(off);
  if (trimmed.length > 32) throw new Error("ECDSA scalar exceeds 32 bytes");
  if (trimmed.length === 32) return trimmed;
  const out = new Uint8Array(32);
  out.set(trimmed, 32 - trimmed.length);
  return out;
}

export async function parseOpenSshPrivateKey(pemText) {
  const match = String(pemText ?? "").match(
    /-----BEGIN OPENSSH PRIVATE KEY-----([\s\S]+?)-----END OPENSSH PRIVATE KEY-----/,
  );
  if (!match) {
    throw new Error("Expected an OpenSSH private key (-----BEGIN OPENSSH PRIVATE KEY-----)");
  }
  const blob = fromBase64(match[1]);
  const magic = "openssh-key-v1\0";
  if (blob.length < magic.length || DEC.decode(blob.slice(0, magic.length)) !== magic) {
    throw new Error("Invalid OpenSSH private key header");
  }
  let off = magic.length;
  const cipher = readString(blob, off); off = cipher.nextOffset;
  const kdf = readString(blob, off); off = kdf.nextOffset;
  const kdfOpts = readString(blob, off); off = kdfOpts.nextOffset;
  const numKeys = readU32(blob, off); off += 4;
  if (numKeys < 1) throw new Error("OpenSSH private key contains no keys");
  if (DEC.decode(cipher.value) !== "none" || DEC.decode(kdf.value) !== "none") {
    throw new Error(
      "Passphrase-encrypted OpenSSH private keys are not supported yet; use an unencrypted key or generate a browser Ed25519 key",
    );
  }
  const pubKeyField = readString(blob, off); off = pubKeyField.nextOffset;
  const privBlockField = readString(blob, off);
  const priv = privBlockField.value;
  if (priv.length < 8) throw new Error("Truncated OpenSSH private key block");
  const check1 = readU32(priv, 0);
  const check2 = readU32(priv, 4);
  if (check1 !== check2) throw new Error("OpenSSH private key checkint mismatch");

  let poff = 8;
  const keyTypeField = readString(priv, poff); poff = keyTypeField.nextOffset;
  const keyType = DEC.decode(keyTypeField.value);
  const publicKeyBlob = pubKeyField.value;
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", publicKeyBlob));
  const fingerprint = `SHA256:${toBase64NoPad(digest)}`;

  if (keyType === "ssh-ed25519") {
    const pub32 = readString(priv, poff); poff = pub32.nextOffset;
    const priv64 = readString(priv, poff);
    if (priv64.value.length < 32) throw new Error("Invalid Ed25519 private key length");
    const seed = priv64.value.slice(0, 32);
    const pkcs8 = concatBytes(ED25519_PKCS8_PREFIX, seed);
    const privateKey = await crypto.subtle.importKey("pkcs8", pkcs8, "Ed25519", false, ["sign"]);
    return { alg: "ssh-ed25519", privateKey, publicKeyBlob, fingerprint };
  }

  if (keyType === "ecdsa-sha2-nistp256") {
    const curveField = readString(priv, poff); poff = curveField.nextOffset;
    if (DEC.decode(curveField.value) !== "nistp256") {
      throw new Error(`Unsupported ECDSA curve: ${DEC.decode(curveField.value)}`);
    }
    const qField = readString(priv, poff); poff = qField.nextOffset;
    const dField = readString(priv, poff);
    if (qField.value.length !== 65 || qField.value[0] !== 0x04) {
      throw new Error("Invalid ECDSA P-256 public point");
    }
    const x = qField.value.slice(1, 33);
    const y = qField.value.slice(33, 65);
    const d = pad32(dField.value);
    const privateKey = await crypto.subtle.importKey(
      "jwk",
      {
        kty: "EC",
        crv: "P-256",
        x: toBase64Url(x),
        y: toBase64Url(y),
        d: toBase64Url(d),
        ext: false,
      },
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["sign"],
    );
    return { alg: "ecdsa-sha2-nistp256", privateKey, publicKeyBlob, fingerprint };
  }

  throw new Error(`Unsupported OpenSSH key type: ${keyType}`);
}

async function signSshAuthData(keyObj, toSign) {
  if (keyObj.alg === "ssh-ed25519") {
    const sigRaw = new Uint8Array(await crypto.subtle.sign("Ed25519", keyObj.privateKey, toSign));
    return concatBytes(writeString("ssh-ed25519"), writeString(sigRaw));
  }
  if (keyObj.alg === "ecdsa-sha2-nistp256") {
    const sigRaw = new Uint8Array(
      await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, keyObj.privateKey, toSign),
    );
    if (sigRaw.length !== 64) throw new Error("Unexpected ECDSA P-256 signature length");
    const inner = concatBytes(writeMpint(sigRaw.slice(0, 32)), writeMpint(sigRaw.slice(32, 64)));
    return concatBytes(writeString("ecdsa-sha2-nistp256"), writeString(inner));
  }
  throw new Error(`Unsupported signing key algorithm: ${keyObj.alg}`);
}

async function deriveSshKey(kMpint, h, letterChar, sessionId, neededBytes) {
  const letter = new Uint8Array([letterChar.charCodeAt(0)]);
  let out = new Uint8Array(
    await crypto.subtle.digest("SHA-256", concatBytes(kMpint, h, letter, sessionId)),
  );
  while (out.length < neededBytes) {
    const next = new Uint8Array(
      await crypto.subtle.digest("SHA-256", concatBytes(kMpint, h, out)),
    );
    out = concatBytes(out, next);
  }
  return out.slice(0, neededBytes);
}

export async function sealSshPacket(payload, gcmState) {
  if (!gcmState) {
    const minPad = 4;
    const rawLen = 1 + payload.length;
    const padLen = minPad + ((8 - ((4 + rawLen + minPad) % 8)) % 8);
    const packetLen = rawLen + padLen;
    const pad = crypto.getRandomValues(new Uint8Array(padLen));
    return concatBytes(writeU32(packetLen), new Uint8Array([padLen]), payload, pad);
  }
  const minPad = 4;
  const rawLen = 1 + payload.length;
  const padLen = minPad + ((16 - ((rawLen + minPad) % 16)) % 16);
  const packetLen = rawLen + padLen;
  const aad = writeU32(packetLen);
  const plaintext = concatBytes(
    new Uint8Array([padLen]),
    payload,
    crypto.getRandomValues(new Uint8Array(padLen)),
  );
  const ct = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: gcmState.iv, additionalData: aad, tagLength: 128 },
      gcmState.key,
      plaintext,
    ),
  );
  incrementGcmIv(gcmState.iv);
  return concatBytes(aad, ct);
}

export async function tryOpenSshPacket(buf, gcmState) {
  if (buf.length < 4) return null;
  const packetLen = readU32(buf, 0);
  if (packetLen > 512 * 1024) throw new Error(`SSH packet too large: ${packetLen}`);

  if (!gcmState) {
    if (buf.length < 4 + packetLen) return null;
    const padLen = buf[4];
    const payload = buf.slice(5, 4 + packetLen - padLen);
    return { payload, rest: buf.slice(4 + packetLen) };
  }

  const total = 4 + packetLen + 16;
  if (buf.length < total) return null;
  const aad = buf.slice(0, 4);
  const ct = buf.slice(4, total);
  const pt = new Uint8Array(
    await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: gcmState.iv, additionalData: aad, tagLength: 128 },
      gcmState.key,
      ct,
    ),
  );
  incrementGcmIv(gcmState.iv);
  const padLen = pt[0];
  const payload = pt.slice(1, packetLen - padLen);
  return { payload, rest: buf.slice(total) };
}

export class SshClient {
  constructor() {
    this.stream = null;
    this.recvBuf = new Uint8Array(0);
    this.sendGcm = null;
    this.recvGcm = null;
    this.recipientChannel = 0;
    this.localWindow = 2 * 1024 * 1024;
    this.closed = false;
    this.packetQueue = [];
    this.packetWaiters = [];
    this.onData = null;
    this.onClose = null;
  }

  async connect({
    stream,
    username,
    password = "",
    privateKey = null,
    cols = 80,
    rows = 24,
    pinnedFingerprint = "",
    onHostKey = null,
    onData = null,
    onClose = null,
  }) {
    this.stream = stream;
    this.onData = onData;
    this.onClose = onClose;

    let bannerResolve;
    let bannerReject;
    const bannerPromise = new Promise((res, rej) => {
      bannerResolve = res;
      bannerReject = rej;
    });
    let bannerDone = false;
    let processing = Promise.resolve();

    const pumpPackets = async () => {
      while (true) {
        const opened = await tryOpenSshPacket(this.recvBuf, this.recvGcm);
        if (!opened) break;
        this.recvBuf = opened.rest;
        const msg = opened.payload;
        const type = msg[0];
        if (type === SSH_MSG.IGNORE || type === SSH_MSG.DEBUG || type === SSH_MSG.USERAUTH_BANNER) {
          continue;
        }
        if (type === SSH_MSG.DISCONNECT) {
          const reason = readString(msg, 5);
          throw new Error(`SSH disconnected: ${DEC.decode(reason.value)}`);
        }
        if (this.packetWaiters.length > 0) {
          this.packetWaiters.shift().resolve(msg);
        } else {
          this.packetQueue.push(msg);
        }
      }
    };

    stream.setHandlers({
      onData: (chunk) => {
        processing = processing
          .then(async () => {
            this.recvBuf = concatBytes(this.recvBuf, chunk);
            if (!bannerDone) {
              const nlIdx = this.recvBuf.indexOf(0x0a);
              if (nlIdx < 0) return;
              const line = DEC.decode(this.recvBuf.slice(0, nlIdx)).replace(/\r$/, "");
              this.recvBuf = this.recvBuf.slice(nlIdx + 1);
              if (!line.startsWith("SSH-2.0-")) {
                bannerReject(new Error(`Unexpected SSH banner: ${line}`));
                return;
              }
              bannerDone = true;
              bannerResolve(line);
            }
            await pumpPackets();
          })
          .catch((err) => {
            if (!bannerDone) bannerReject(err);
            while (this.packetWaiters.length > 0) this.packetWaiters.shift().reject(err);
            this.closed = true;
            this.onClose?.(err);
          });
      },
      onClose: () => {
        this.closed = true;
        const err = new Error("SSH stream closed");
        if (!bannerDone) bannerReject(err);
        while (this.packetWaiters.length > 0) this.packetWaiters.shift().reject(err);
        this.onClose?.();
      },
    });

    await stream.send(ENC.encode(`${SSH_CLIENT_BANNER}\r\n`));
    const serverBanner = await bannerPromise;

    const nextPacket = () => {
      if (this.packetQueue.length > 0) return Promise.resolve(this.packetQueue.shift());
      if (this.closed) return Promise.reject(new Error("SSH stream closed"));
      return new Promise((resolve, reject) => {
        this.packetWaiters.push({ resolve, reject });
      });
    };

    const sendPacket = async (payload) => {
      const wire = await sealSshPacket(payload, this.sendGcm);
      await stream.send(wire);
    };

    const nextPacketSkippingControl = async () => {
      while (true) {
        const msg = await nextPacket();
        const t = msg[0];
        if (t === SSH_MSG.EXT_INFO) continue;
        if (t === SSH_MSG.GLOBAL_REQUEST) {
          const name = readString(msg, 1);
          const wantReply = msg[name.nextOffset] !== 0;
          if (wantReply) await sendPacket(new Uint8Array([SSH_MSG.REQUEST_FAILURE]));
          continue;
        }
        return msg;
      }
    };

    // 1. KEXINIT
    const clientKexInit = buildKexInitPayload();
    await sendPacket(clientKexInit);
    const serverKexInit = await nextPacket();
    if (serverKexInit[0] !== SSH_MSG.KEXINIT) {
      throw new Error(`Expected KEXINIT (20), got ${serverKexInit[0]}`);
    }
    const serverKexAlgs = parseServerKexAlgs(serverKexInit);
    const kexAlgorithm = CLIENT_KEX_ALGS.find((alg) => serverKexAlgs.includes(alg));
    if (!kexAlgorithm) {
      throw new Error(`No compatible SSH KEX algorithm (server offered: ${serverKexAlgs.join(",")})`);
    }

    // 2. Hybrid Post-Quantum (mlkem768x25519-sha256) or Classical X25519 KEX
    const xkp = await crypto.subtle.generateKey("X25519", true, ["deriveBits"]);
    const xPub = new Uint8Array(await crypto.subtle.exportKey("raw", xkp.publicKey));
    let mlkemDk = null;
    let qC = xPub;
    if (kexAlgorithm === "mlkem768x25519-sha256") {
      const [mlkemEk, dk] = await generateMlKem768KeyPair();
      mlkemDk = dk;
      qC = concatBytes(mlkemEk, xPub);
    }
    await sendPacket(concatBytes(new Uint8Array([SSH_MSG.KEX_ECDH_INIT]), writeString(qC)));

    const kexReply = await nextPacket();
    if (kexReply[0] !== SSH_MSG.KEX_ECDH_REPLY) {
      throw new Error(`Expected KEX_ECDH_REPLY (31), got ${kexReply[0]}`);
    }
    const kS = readString(kexReply, 1);
    const qS = readString(kexReply, kS.nextOffset);
    const sigBlob = readString(kexReply, qS.nextOffset);

    let kEncoded;
    if (kexAlgorithm === "mlkem768x25519-sha256") {
      if (qS.value.length !== MLKEM768_CT_LEN + X25519_KEY_LEN) {
        throw new Error(`Unexpected mlkem768x25519-sha256 server reply length: ${qS.value.length}`);
      }
      const mlkemCt = qS.value.slice(0, MLKEM768_CT_LEN);
      const serverXPub = qS.value.slice(MLKEM768_CT_LEN, MLKEM768_CT_LEN + X25519_KEY_LEN);
      const decap = await createMlKem768Decapsulator(mlkemDk);
      let kPq;
      try {
        kPq = await decap.decap(mlkemCt);
      } finally {
        decap.destroy?.();
      }
      const peerX25519 = await crypto.subtle.importKey("raw", serverXPub, "X25519", false, []);
      const kCl = new Uint8Array(
        await crypto.subtle.deriveBits({ name: "X25519", public: peerX25519 }, xkp.privateKey, 256),
      );
      const kCombined = new Uint8Array(
        await crypto.subtle.digest("SHA-256", concatBytes(kPq, kCl)),
      );
      // draft-ietf-sshm-mlkem-hybrid-kex encodes K as an SSH string, not mpint.
      kEncoded = writeString(kCombined);
    } else {
      const peerX25519 = await crypto.subtle.importKey("raw", qS.value, "X25519", false, []);
      const sharedSecret = new Uint8Array(
        await crypto.subtle.deriveBits({ name: "X25519", public: peerX25519 }, xkp.privateKey, 256),
      );
      kEncoded = writeMpint(sharedSecret);
    }

    const hInput = concatBytes(
      writeString(SSH_CLIENT_BANNER),
      writeString(serverBanner),
      writeString(clientKexInit),
      writeString(serverKexInit),
      writeString(kS.value),
      writeString(qC),
      writeString(qS.value),
      kEncoded,
    );
    const h = new Uint8Array(await crypto.subtle.digest("SHA-256", hInput));

    // Verify ssh-ed25519 host key signature over H.
    const hostAlg = readString(kS.value, 0);
    if (DEC.decode(hostAlg.value) !== "ssh-ed25519") {
      throw new Error(`Unsupported host key type: ${DEC.decode(hostAlg.value)}`);
    }
    const hostPkRaw = readString(kS.value, hostAlg.nextOffset);
    const sigAlg = readString(sigBlob.value, 0);
    if (DEC.decode(sigAlg.value) !== "ssh-ed25519") {
      throw new Error(`Unsupported host signature type: ${DEC.decode(sigAlg.value)}`);
    }
    const sigRaw = readString(sigBlob.value, sigAlg.nextOffset);
    const edKey = await crypto.subtle.importKey("raw", hostPkRaw.value, "Ed25519", false, ["verify"]);
    const sigOk = await crypto.subtle.verify("Ed25519", edKey, sigRaw.value, h);
    if (!sigOk) throw new Error("SSH host key signature verification failed");

    const hostDigest = new Uint8Array(await crypto.subtle.digest("SHA-256", kS.value));
    const fingerprint = `SHA256:${toBase64NoPad(hostDigest)}`;
    if (pinnedFingerprint && pinnedFingerprint.trim() !== fingerprint) {
      throw new Error(`SSH host key mismatch: expected ${pinnedFingerprint}, got ${fingerprint}`);
    }
    onHostKey?.(fingerprint);

    // 3. NEWKEYS
    await sendPacket(new Uint8Array([SSH_MSG.NEWKEYS]));
    const serverNewKeys = await nextPacket();
    if (serverNewKeys[0] !== SSH_MSG.NEWKEYS) {
      throw new Error(`Expected NEWKEYS (21), got ${serverNewKeys[0]}`);
    }

    const [c2sIv, s2cIv, c2sKeyBytes, s2cKeyBytes] = await Promise.all([
      deriveSshKey(kEncoded, h, "A", h, 12),
      deriveSshKey(kEncoded, h, "B", h, 12),
      deriveSshKey(kEncoded, h, "C", h, 32),
      deriveSshKey(kEncoded, h, "D", h, 32),
    ]);
    const [sendKey, recvKey] = await Promise.all([
      crypto.subtle.importKey("raw", c2sKeyBytes, "AES-GCM", false, ["encrypt"]),
      crypto.subtle.importKey("raw", s2cKeyBytes, "AES-GCM", false, ["decrypt"]),
    ]);
    this.sendGcm = { key: sendKey, iv: c2sIv };
    this.recvGcm = { key: recvKey, iv: s2cIv };

    // 4. Service request + userauth
    await sendPacket(concatBytes(new Uint8Array([SSH_MSG.SERVICE_REQUEST]), writeString("ssh-userauth")));
    const svcAccept = await nextPacketSkippingControl();
    if (svcAccept[0] !== SSH_MSG.SERVICE_ACCEPT) {
      throw new Error(`Expected SERVICE_ACCEPT (6), got ${svcAccept[0]}`);
    }

    let authMethod = null;
    if (privateKey) {
      await sendPacket(
        concatBytes(
          new Uint8Array([SSH_MSG.USERAUTH_REQUEST]),
          writeString(username),
          writeString("ssh-connection"),
          writeString("publickey"),
          new Uint8Array([0]),
          writeString(privateKey.alg),
          writeString(privateKey.publicKeyBlob),
        ),
      );
      const pkRes = await nextPacketSkippingControl();
      if (pkRes[0] === SSH_MSG.USERAUTH_PK_OK) {
        const toSign = concatBytes(
          writeString(h),
          new Uint8Array([SSH_MSG.USERAUTH_REQUEST]),
          writeString(username),
          writeString("ssh-connection"),
          writeString("publickey"),
          new Uint8Array([1]),
          writeString(privateKey.alg),
          writeString(privateKey.publicKeyBlob),
        );
        const authSig = await signSshAuthData(privateKey, toSign);
        await sendPacket(
          concatBytes(
            new Uint8Array([SSH_MSG.USERAUTH_REQUEST]),
            writeString(username),
            writeString("ssh-connection"),
            writeString("publickey"),
            new Uint8Array([1]),
            writeString(privateKey.alg),
            writeString(privateKey.publicKeyBlob),
            writeString(authSig),
          ),
        );
        const pkAuthRes = await nextPacketSkippingControl();
        if (pkAuthRes[0] === SSH_MSG.USERAUTH_SUCCESS) {
          authMethod = "publickey";
        }
      }
      if (!authMethod && !password) {
        throw new Error("SSH public key authentication rejected by server");
      }
    }

    if (!authMethod) {
      await sendPacket(
        concatBytes(
          new Uint8Array([SSH_MSG.USERAUTH_REQUEST]),
          writeString(username),
          writeString("ssh-connection"),
          writeString("password"),
          new Uint8Array([0]),
          writeString(password),
        ),
      );
      let authRes = await nextPacketSkippingControl();
      if (authRes[0] === SSH_MSG.USERAUTH_FAILURE) {
        const methods = DEC.decode(readString(authRes, 1).value).split(",");
        if (!methods.includes("keyboard-interactive")) {
          throw new Error("SSH authentication failed");
        }
        await sendPacket(
          concatBytes(
            new Uint8Array([SSH_MSG.USERAUTH_REQUEST]),
            writeString(username),
            writeString("ssh-connection"),
            writeString("keyboard-interactive"),
            writeString(""),
            writeString(""),
          ),
        );
        authRes = await nextPacketSkippingControl();
        while (authRes[0] === SSH_MSG.USERAUTH_INFO_REQUEST) {
          const name = readString(authRes, 1);
          const instr = readString(authRes, name.nextOffset);
          const lang = readString(authRes, instr.nextOffset);
          const numPrompts = readU32(authRes, lang.nextOffset);
          const answers = [new Uint8Array([SSH_MSG.USERAUTH_INFO_RESPONSE]), writeU32(numPrompts)];
          for (let i = 0; i < numPrompts; i++) answers.push(writeString(password));
          await sendPacket(concatBytes(...answers));
          authRes = await nextPacketSkippingControl();
        }
        if (authRes[0] === SSH_MSG.USERAUTH_SUCCESS) {
          authMethod = "keyboard-interactive";
        }
      } else if (authRes[0] === SSH_MSG.USERAUTH_SUCCESS) {
        authMethod = "password";
      }
    }
    if (!authMethod) {
      throw new Error("SSH authentication failed");
    }

    // 5. Open session + PTY + shell
    await sendPacket(
      concatBytes(
        new Uint8Array([SSH_MSG.CHANNEL_OPEN]),
        writeString("session"),
        writeU32(0),
        writeU32(this.localWindow),
        writeU32(32768),
      ),
    );
    const openRes = await nextPacketSkippingControl();
    if (openRes[0] !== SSH_MSG.CHANNEL_OPEN_CONFIRMATION) {
      throw new Error("SSH server refused session channel");
    }
    // RFC 4254 §5.1: bytes 1..5 are our recipient_channel (0); bytes 5..9 are server's sender_channel.
    this.recipientChannel = readU32(openRes, 5);

    await sendPacket(
      concatBytes(
        new Uint8Array([SSH_MSG.CHANNEL_REQUEST]),
        writeU32(this.recipientChannel),
        writeString("pty-req"),
        new Uint8Array([0]),
        writeString("xterm-256color"),
        writeU32(cols),
        writeU32(rows),
        writeU32(0),
        writeU32(0),
        writeString(new Uint8Array([0])), // TTY_OP_END
      ),
    );

    await sendPacket(
      concatBytes(
        new Uint8Array([SSH_MSG.CHANNEL_REQUEST]),
        writeU32(this.recipientChannel),
        writeString("shell"),
        new Uint8Array([1]),
      ),
    );
    const earlyData = [];
    while (true) {
      const shellRes = await nextPacketSkippingControl();
      const st = shellRes[0];
      if (st === SSH_MSG.CHANNEL_WINDOW_ADJUST || st === SSH_MSG.CHANNEL_REQUEST) {
        continue;
      }
      if (st === SSH_MSG.CHANNEL_DATA) {
        earlyData.push(readString(shellRes, 5).value);
        continue;
      }
      if (st === SSH_MSG.CHANNEL_EXTENDED_DATA) {
        earlyData.push(readString(shellRes, 9).value);
        continue;
      }
      if (st === SSH_MSG.CHANNEL_SUCCESS) {
        break;
      }
      if (st === SSH_MSG.CHANNEL_FAILURE) {
        throw new Error("SSH server refused shell request");
      }
      throw new Error(`Unexpected packet ${st} waiting for shell confirmation`);
    }
    for (const chunk of earlyData) this.onData?.(chunk);

    // Start async read loop for channel data.
    void (async () => {
      try {
        while (!this.closed) {
          const msg = await nextPacketSkippingControl();
          const t = msg[0];
          if (t === SSH_MSG.CHANNEL_DATA) {
            const data = readString(msg, 5).value;
            this.localWindow -= data.length;
            if (this.localWindow < 1024 * 1024) {
              const inc = 1024 * 1024;
              this.localWindow += inc;
              await sendPacket(
                concatBytes(
                  new Uint8Array([SSH_MSG.CHANNEL_WINDOW_ADJUST]),
                  writeU32(this.recipientChannel),
                  writeU32(inc),
                ),
              );
            }
            this.onData?.(data);
          } else if (t === SSH_MSG.CHANNEL_EXTENDED_DATA) {
            const data = readString(msg, 9).value;
            this.onData?.(data);
          } else if (t === SSH_MSG.CHANNEL_EOF || t === SSH_MSG.CHANNEL_CLOSE) {
            this.closed = true;
            this.onClose?.();
            break;
          }
        }
      } catch {
        this.closed = true;
        this.onClose?.();
      }
    })();

    return { fingerprint, kexAlgorithm, authMethod };
  }

  async write(strOrBytes) {
    if (this.closed || !this.stream) return;
    const bytes = typeof strOrBytes === "string" ? ENC.encode(strOrBytes) : strOrBytes;
    const wire = await sealSshPacket(
      concatBytes(
        new Uint8Array([SSH_MSG.CHANNEL_DATA]),
        writeU32(this.recipientChannel),
        writeString(bytes),
      ),
      this.sendGcm,
    );
    await this.stream.send(wire);
  }

  async resize(cols, rows) {
    if (this.closed || !this.stream) return;
    const wire = await sealSshPacket(
      concatBytes(
        new Uint8Array([SSH_MSG.CHANNEL_REQUEST]),
        writeU32(this.recipientChannel),
        writeString("window-change"),
        new Uint8Array([0]),
        writeU32(cols),
        writeU32(rows),
        writeU32(0),
        writeU32(0),
      ),
      this.sendGcm,
    );
    await this.stream.send(wire);
  }

  async close() {
    if (this.closed) return;
    this.closed = true;
    try {
      if (this.sendGcm && this.stream) {
        const wire = await sealSshPacket(
          concatBytes(new Uint8Array([SSH_MSG.CHANNEL_CLOSE]), writeU32(this.recipientChannel)),
          this.sendGcm,
        );
        await this.stream.send(wire);
      }
    } catch {
      // Ignore close write errors.
    }
    await this.stream?.close?.();
  }
}
