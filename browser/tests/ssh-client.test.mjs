import test from 'node:test';
import assert from 'node:assert/strict';
import {
  SSH_CLIENT_BANNER,
  SshClient,
  concatBytes,
  generateSshEd25519Key,
  importStoredSshEd25519Key,
  incrementGcmIv,
  parseOpenSshPrivateKey,
  readString,
  readU32,
  sealSshPacket,
  tryOpenSshPacket,
  writeMpint,
  writeNameList,
  writeString,
  writeU32,
} from '../lib/ssh-client.js';
import { createMlKem768Encapsulator } from '../lib/pqc.bundle.js';

const ENC = new TextEncoder();
const DEC = new TextDecoder();

test('SSH wire primitives and AES-256-GCM packet encryption round-trip', async () => {
  assert.deepEqual([...writeMpint(new Uint8Array([0, 0, 0]))], [0, 0, 0, 0]);
  assert.deepEqual([...writeMpint(new Uint8Array([0x80]))], [0, 0, 0, 2, 0, 0x80]);

  const iv = new Uint8Array(12);
  iv[11] = 0xff;
  incrementGcmIv(iv);
  assert.equal(iv[10], 1);
  assert.equal(iv[11], 0);

  const key = await crypto.subtle.importKey('raw', new Uint8Array(32).fill(0x42), 'AES-GCM', false, [
    'encrypt',
    'decrypt',
  ]);
  const sendGcm = { key, iv: new Uint8Array(12).fill(1) };
  const recvGcm = { key, iv: new Uint8Array(12).fill(1) };
  const pkt = await sealSshPacket(ENC.encode('hello-ssh'), sendGcm);
  const opened = await tryOpenSshPacket(pkt, recvGcm);
  assert.equal(DEC.decode(opened.payload), 'hello-ssh');
  assert.equal(opened.rest.length, 0);
});

test('SshClient completes X25519 + Ed25519 KEX, password auth, shell, and data echo', async () => {
  const serverBanner = 'SSH-2.0-OpenSSH_9.9';
  const serverX25519 = await crypto.subtle.generateKey('X25519', true, ['deriveBits']);
  const qS = new Uint8Array(await crypto.subtle.exportKey('raw', serverX25519.publicKey));
  const serverEd = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const edPkRaw = new Uint8Array(await crypto.subtle.exportKey('raw', serverEd.publicKey));
  const kS = concatBytes(writeString('ssh-ed25519'), writeString(edPkRaw));

  const serverKexInit = concatBytes(
    new Uint8Array([20]),
    new Uint8Array(16).fill(9),
    writeNameList(['curve25519-sha256']),
    writeNameList(['ssh-ed25519']),
    writeNameList(['aes256-gcm@openssh.com']),
    writeNameList(['aes256-gcm@openssh.com']),
    writeNameList(['none']),
    writeNameList(['none']),
    writeNameList(['none']),
    writeNameList(['none']),
    writeNameList([]),
    writeNameList([]),
    new Uint8Array([0]),
    writeU32(0),
  );

  let handlers = null;
  let serverRecvBuf = new Uint8Array(0);
  let bannerRead = false;
  let clientKexInit = null;
  let serverSendGcm = null;
  let serverRecvGcm = null;
  let serverNewKeysReceived = false;

  const deriveKey = async (kMpint, h, letterChar, needed) => {
    const out = new Uint8Array(
      await crypto.subtle.digest('SHA-256', concatBytes(kMpint, h, new Uint8Array([letterChar.charCodeAt(0)]), h)),
    );
    return out.slice(0, needed);
  };

  const fakeStream = {
    setHandlers(h) {
      handlers = h;
      // Send server banner immediately
      queueMicrotask(() => handlers.onData(ENC.encode(`${serverBanner}\r\n`)));
    },
    async send(bytes) {
      serverRecvBuf = concatBytes(serverRecvBuf, bytes);
      if (!bannerRead) {
        const nl = serverRecvBuf.indexOf(0x0a);
        if (nl < 0) return;
        const line = DEC.decode(serverRecvBuf.slice(0, nl)).replace(/\r$/, '');
        assert.equal(line, SSH_CLIENT_BANNER);
        serverRecvBuf = serverRecvBuf.slice(nl + 1);
        bannerRead = true;
        handlers.onData(await sealSshPacket(serverKexInit, null));
      }
      while (true) {
        const pkt = await tryOpenSshPacket(serverRecvBuf, serverNewKeysReceived ? serverRecvGcm : null);
        if (!pkt) break;
        serverRecvBuf = pkt.rest;
        const msg = pkt.payload;
        const t = msg[0];
        if (t === 20) {
          clientKexInit = msg;
        } else if (t === 30) {
          const qC = readString(msg, 1).value;
          const peerX = await crypto.subtle.importKey('raw', qC, 'X25519', false, []);
          const ss = new Uint8Array(
            await crypto.subtle.deriveBits({ name: 'X25519', public: peerX }, serverX25519.privateKey, 256),
          );
          const kMpint = writeMpint(ss);
          const h = new Uint8Array(
            await crypto.subtle.digest(
              'SHA-256',
              concatBytes(
                writeString(SSH_CLIENT_BANNER),
                writeString(serverBanner),
                writeString(clientKexInit),
                writeString(serverKexInit),
                writeString(kS),
                writeString(qC),
                writeString(qS),
                kMpint,
              ),
            ),
          );
          const sig = new Uint8Array(await crypto.subtle.sign('Ed25519', serverEd.privateKey, h));
          const sigBlob = concatBytes(writeString('ssh-ed25519'), writeString(sig));
          handlers.onData(
            await sealSshPacket(concatBytes(new Uint8Array([31]), writeString(kS), writeString(qS), writeString(sigBlob)), null),
          );
          handlers.onData(await sealSshPacket(new Uint8Array([21]), null));

          const [c2sIv, s2cIv, c2sKeyBytes, s2cKeyBytes] = await Promise.all([
            deriveKey(kMpint, h, 'A', 12),
            deriveKey(kMpint, h, 'B', 12),
            deriveKey(kMpint, h, 'C', 32),
            deriveKey(kMpint, h, 'D', 32),
          ]);
          const [recvKey, sendKey] = await Promise.all([
            crypto.subtle.importKey('raw', c2sKeyBytes, 'AES-GCM', false, ['decrypt']),
            crypto.subtle.importKey('raw', s2cKeyBytes, 'AES-GCM', false, ['encrypt']),
          ]);
          serverRecvGcm = { key: recvKey, iv: c2sIv };
          serverSendGcm = { key: sendKey, iv: s2cIv };
        } else if (t === 21) {
          serverNewKeysReceived = true;
        } else if (t === 5) {
          handlers.onData(await sealSshPacket(concatBytes(new Uint8Array([6]), writeString('ssh-userauth')), serverSendGcm));
        } else if (t === 50) {
          const user = readString(msg, 1);
          const svc = readString(msg, user.nextOffset);
          const method = readString(msg, svc.nextOffset);
          assert.equal(DEC.decode(user.value), 'admin');
          assert.equal(DEC.decode(method.value), 'password');
          handlers.onData(await sealSshPacket(new Uint8Array([52]), serverSendGcm));
          // OpenSSH sends GLOBAL_REQUEST (80) hostkeys-00@openssh.com right after auth
          handlers.onData(
            await sealSshPacket(
              concatBytes(new Uint8Array([80]), writeString('hostkeys-00@openssh.com'), new Uint8Array([0])),
              serverSendGcm,
            ),
          );
        } else if (t === 90) {
          handlers.onData(
            await sealSshPacket(
              concatBytes(new Uint8Array([91]), writeU32(0), writeU32(7), writeU32(65536), writeU32(32768)),
              serverSendGcm,
            ),
          );
        } else if (t === 98) {
          const ch = readU32(msg, 1);
          assert.equal(ch, 7);
          const req = readString(msg, 5);
          if (DEC.decode(req.value) === 'shell') {
            // Interleave WINDOW_ADJUST (93) and xon-xoff CHANNEL_REQUEST (98) before CHANNEL_SUCCESS (99)
            handlers.onData(await sealSshPacket(concatBytes(new Uint8Array([93]), writeU32(0), writeU32(1024)), serverSendGcm));
            handlers.onData(
              await sealSshPacket(
                concatBytes(new Uint8Array([98]), writeU32(0), writeString('xon-xoff'), new Uint8Array([0]), new Uint8Array([1])),
                serverSendGcm,
              ),
            );
            handlers.onData(await sealSshPacket(concatBytes(new Uint8Array([99]), writeU32(0)), serverSendGcm));
          }
        } else if (t === 94) {
          assert.equal(readU32(msg, 1), 7);
          const data = readString(msg, 5).value;
          handlers.onData(
            await sealSshPacket(concatBytes(new Uint8Array([94]), writeU32(0), writeString(data)), serverSendGcm),
          );
        }
      }
    },
    async close() {},
  };

  const client = new SshClient();
  const received = [];
  let hostFp = '';
  let resolveEcho;
  const echoDone = new Promise((r) => {
    resolveEcho = r;
  });

  const { fingerprint, kexAlgorithm, authMethod } = await client.connect({
    stream: fakeStream,
    username: 'admin',
    password: 'pw',
    onHostKey: (fp) => {
      hostFp = fp;
    },
    onData: (chunk) => {
      received.push(DEC.decode(chunk));
      resolveEcho();
    },
  });

  assert.equal(kexAlgorithm, 'curve25519-sha256');
  assert.equal(authMethod, 'password');
  assert.match(fingerprint, /^SHA256:/);
  assert.equal(hostFp, fingerprint);
  await client.write('id\n');
  await echoDone;
  assert.equal(received.join(''), 'id\n');
  await client.close();
});

test('SshClient completes mlkem768x25519-sha256 KEX and publickey (Ed25519) auth', async () => {
  const serverBanner = 'SSH-2.0-OpenSSH_10.6';
  const serverX25519 = await crypto.subtle.generateKey('X25519', true, ['deriveBits']);
  const serverXPub = new Uint8Array(await crypto.subtle.exportKey('raw', serverX25519.publicKey));
  const serverEd = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const edPkRaw = new Uint8Array(await crypto.subtle.exportKey('raw', serverEd.publicKey));
  const kS = concatBytes(writeString('ssh-ed25519'), writeString(edPkRaw));

  const clientKey = await generateSshEd25519Key('test@pqpn');
  const reimportedKey = await importStoredSshEd25519Key({
    pkcs8B64: clientKey.pkcs8B64,
    pubB64: clientKey.pubB64,
    authorizedKey: clientKey.authorizedKey,
    fingerprint: clientKey.fingerprint,
  });

  const serverKexInit = concatBytes(
    new Uint8Array([20]),
    new Uint8Array(16).fill(5),
    writeNameList(['mlkem768x25519-sha256', 'curve25519-sha256']),
    writeNameList(['ssh-ed25519']),
    writeNameList(['aes256-gcm@openssh.com']),
    writeNameList(['aes256-gcm@openssh.com']),
    writeNameList(['none']),
    writeNameList(['none']),
    writeNameList(['none']),
    writeNameList(['none']),
    writeNameList([]),
    writeNameList([]),
    new Uint8Array([0]),
    writeU32(0),
  );

  let handlers = null;
  let serverRecvBuf = new Uint8Array(0);
  let bannerRead = false;
  let clientKexInit = null;
  let exchangeHash = null;
  let serverSendGcm = null;
  let serverRecvGcm = null;
  let serverNewKeysReceived = false;

  const deriveKey = async (kEncoded, h, letterChar, needed) => {
    const out = new Uint8Array(
      await crypto.subtle.digest('SHA-256', concatBytes(kEncoded, h, new Uint8Array([letterChar.charCodeAt(0)]), h)),
    );
    return out.slice(0, needed);
  };

  const fakeStream = {
    setHandlers(h) {
      handlers = h;
      queueMicrotask(() => handlers.onData(ENC.encode(`${serverBanner}\r\n`)));
    },
    async send(bytes) {
      serverRecvBuf = concatBytes(serverRecvBuf, bytes);
      if (!bannerRead) {
        const nl = serverRecvBuf.indexOf(0x0a);
        if (nl < 0) return;
        serverRecvBuf = serverRecvBuf.slice(nl + 1);
        bannerRead = true;
        handlers.onData(await sealSshPacket(serverKexInit, null));
      }
      while (true) {
        const pkt = await tryOpenSshPacket(serverRecvBuf, serverNewKeysReceived ? serverRecvGcm : null);
        if (!pkt) break;
        serverRecvBuf = pkt.rest;
        const msg = pkt.payload;
        const t = msg[0];
        if (t === 20) {
          clientKexInit = msg;
        } else if (t === 30) {
          const cInit = readString(msg, 1).value;
          assert.equal(cInit.length, 1184 + 32);
          const mlkemEk = cInit.slice(0, 1184);
          const clientXPub = cInit.slice(1184, 1216);

          const encap = await createMlKem768Encapsulator(mlkemEk);
          const [mlkemCt, kPq] = await encap.encap();
          const peerX = await crypto.subtle.importKey('raw', clientXPub, 'X25519', false, []);
          const kCl = new Uint8Array(
            await crypto.subtle.deriveBits({ name: 'X25519', public: peerX }, serverX25519.privateKey, 256),
          );
          const kCombined = new Uint8Array(await crypto.subtle.digest('SHA-256', concatBytes(kPq, kCl)));
          const kEncoded = writeString(kCombined);
          const sReply = concatBytes(mlkemCt, serverXPub);

          exchangeHash = new Uint8Array(
            await crypto.subtle.digest(
              'SHA-256',
              concatBytes(
                writeString(SSH_CLIENT_BANNER),
                writeString(serverBanner),
                writeString(clientKexInit),
                writeString(serverKexInit),
                writeString(kS),
                writeString(cInit),
                writeString(sReply),
                kEncoded,
              ),
            ),
          );
          const sig = new Uint8Array(await crypto.subtle.sign('Ed25519', serverEd.privateKey, exchangeHash));
          const sigBlob = concatBytes(writeString('ssh-ed25519'), writeString(sig));
          handlers.onData(
            await sealSshPacket(
              concatBytes(new Uint8Array([31]), writeString(kS), writeString(sReply), writeString(sigBlob)),
              null,
            ),
          );
          handlers.onData(await sealSshPacket(new Uint8Array([21]), null));

          const [c2sIv, s2cIv, c2sKeyBytes, s2cKeyBytes] = await Promise.all([
            deriveKey(kEncoded, exchangeHash, 'A', 12),
            deriveKey(kEncoded, exchangeHash, 'B', 12),
            deriveKey(kEncoded, exchangeHash, 'C', 32),
            deriveKey(kEncoded, exchangeHash, 'D', 32),
          ]);
          const [recvKey, sendKey] = await Promise.all([
            crypto.subtle.importKey('raw', c2sKeyBytes, 'AES-GCM', false, ['decrypt']),
            crypto.subtle.importKey('raw', s2cKeyBytes, 'AES-GCM', false, ['encrypt']),
          ]);
          serverRecvGcm = { key: recvKey, iv: c2sIv };
          serverSendGcm = { key: sendKey, iv: s2cIv };
        } else if (t === 21) {
          serverNewKeysReceived = true;
        } else if (t === 5) {
          handlers.onData(await sealSshPacket(concatBytes(new Uint8Array([6]), writeString('ssh-userauth')), serverSendGcm));
        } else if (t === 50) {
          const user = readString(msg, 1);
          const svc = readString(msg, user.nextOffset);
          const method = readString(msg, svc.nextOffset);
          assert.equal(DEC.decode(method.value), 'publickey');
          const hasSig = msg[method.nextOffset] !== 0;
          const pkAlg = readString(msg, method.nextOffset + 1);
          const pkBlob = readString(msg, pkAlg.nextOffset);
          assert.equal(DEC.decode(pkAlg.value), 'ssh-ed25519');
          assert.deepEqual(pkBlob.value, reimportedKey.publicKeyBlob);

          if (!hasSig) {
            handlers.onData(
              await sealSshPacket(
                concatBytes(new Uint8Array([60]), writeString(pkAlg.value), writeString(pkBlob.value)),
                serverSendGcm,
              ),
            );
          } else {
            const sigField = readString(msg, pkBlob.nextOffset);
            const sigAlg = readString(sigField.value, 0);
            const sigRaw = readString(sigField.value, sigAlg.nextOffset);
            assert.equal(DEC.decode(sigAlg.value), 'ssh-ed25519');
            const toVerify = concatBytes(
              writeString(exchangeHash),
              new Uint8Array([50]),
              writeString(user.value),
              writeString(svc.value),
              writeString('publickey'),
              new Uint8Array([1]),
              writeString(pkAlg.value),
              writeString(pkBlob.value),
            );
            const clientPubRaw = readString(pkBlob.value, readString(pkBlob.value, 0).nextOffset).value;
            const verifyKey = await crypto.subtle.importKey('raw', clientPubRaw, 'Ed25519', false, ['verify']);
            assert.equal(await crypto.subtle.verify('Ed25519', verifyKey, sigRaw.value, toVerify), true);
            handlers.onData(await sealSshPacket(new Uint8Array([52]), serverSendGcm));
          }
        } else if (t === 90) {
          handlers.onData(
            await sealSshPacket(
              concatBytes(new Uint8Array([91]), writeU32(0), writeU32(3), writeU32(65536), writeU32(32768)),
              serverSendGcm,
            ),
          );
        } else if (t === 98) {
          const req = readString(msg, 5);
          if (DEC.decode(req.value) === 'shell') {
            handlers.onData(await sealSshPacket(concatBytes(new Uint8Array([99]), writeU32(0)), serverSendGcm));
          }
        }
      }
    },
    async close() {},
  };

  const client = new SshClient();
  const res = await client.connect({
    stream: fakeStream,
    username: 'ipa-admin',
    privateKey: reimportedKey,
  });
  assert.equal(res.kexAlgorithm, 'mlkem768x25519-sha256');
  assert.equal(res.authMethod, 'publickey');
  assert.match(res.fingerprint, /^SHA256:/);
  await client.close();
});

test('parseOpenSshPrivateKey parses unencrypted Ed25519 and rejects encrypted keys', async () => {
  const buildOpenSshPem = (cipher, kdf, pubBlob, privBlock) => {
    const body = concatBytes(
      ENC.encode('openssh-key-v1\0'),
      writeString(cipher),
      writeString(kdf),
      writeString(new Uint8Array(0)),
      writeU32(1),
      writeString(pubBlob),
      writeString(privBlock),
    );
    const b64 = Buffer.from(body).toString('base64').match(/.{1,70}/g).join('\n');
    return `-----BEGIN OPENSSH PRIVATE KEY-----\n${b64}\n-----END OPENSSH PRIVATE KEY-----\n`;
  };

  const kp = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const pubRaw = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey));
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', kp.privateKey));
  const seed = pkcs8.slice(-32);
  const pubBlob = concatBytes(writeString('ssh-ed25519'), writeString(pubRaw));
  const privBlock = concatBytes(
    writeU32(0x11223344),
    writeU32(0x11223344),
    writeString('ssh-ed25519'),
    writeString(pubRaw),
    writeString(concatBytes(seed, pubRaw)),
    writeString('test'),
  );

  const pem = buildOpenSshPem('none', 'none', pubBlob, privBlock);
  const parsed = await parseOpenSshPrivateKey(pem);
  assert.equal(parsed.alg, 'ssh-ed25519');
  assert.deepEqual(parsed.publicKeyBlob, pubBlob);
  assert.match(parsed.fingerprint, /^SHA256:/);

  const sig = new Uint8Array(await crypto.subtle.sign('Ed25519', parsed.privateKey, ENC.encode('auth-msg')));
  assert.equal(await crypto.subtle.verify('Ed25519', kp.publicKey, sig, ENC.encode('auth-msg')), true);

  const encPem = buildOpenSshPem('aes256-ctr', 'bcrypt', pubBlob, privBlock);
  await assert.rejects(() => parseOpenSshPrivateKey(encPem), /Passphrase-encrypted/);
});
