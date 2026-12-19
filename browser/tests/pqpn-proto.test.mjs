import test from 'node:test';
import assert from 'node:assert/strict';
import {
  FRAME_KIND,
  PqpnEstablishedSession,
  SUITE_768,
  computePeerId,
  concatBytes,
  encodeClientHello,
  generateIdentity,
  startClientHandshake,
} from '../lib/pqpn-proto.js';
import {
  createMlDsa65Signer,
  createMlDsa65Verifier,
  createMlKem768Decapsulator,
  createMlKem768Encapsulator,
  generateMlKem768KeyPair,
} from '../lib/pqc.bundle.js';

function b32(bytes) {
  const out = new Uint8Array(4 + bytes.length);
  const view = new DataView(out.buffer);
  view.setUint32(0, bytes.length, false);
  out.set(bytes, 4);
  return out;
}

function decodeClientHello(bytes) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let off = 0;
  const version = bytes[off++];
  const suite = bytes[off++];
  const clientNonce = bytes.slice(off, off + 32);
  off += 32;
  const idLen = view.getUint32(off, false);
  off += 4;
  const clientIdentityPk = bytes.slice(off, off + idLen);
  off += idLen;
  const kemLen = view.getUint32(off, false);
  off += 4;
  const clientEphemeralKemPk = bytes.slice(off, off + kemLen);
  off += kemLen;
  assert.equal(off, bytes.length);
  return { version, suite, clientNonce, clientIdentityPk, clientEphemeralKemPk };
}

function decodeClientFinish(bytes) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let off = 0;
  const version = bytes[off++];
  const sessionId = bytes.slice(off, off + 16);
  off += 16;
  const ctLen = view.getUint32(off, false);
  off += 4;
  const kemCiphertext2 = bytes.slice(off, off + ctLen);
  off += ctLen;
  const sigLen = view.getUint32(off, false);
  off += 4;
  const clientSignature = bytes.slice(off, off + sigLen);
  off += sigLen;
  assert.equal(off, bytes.length);
  return { version, sessionId, kemCiphertext2, clientSignature };
}

async function hkdfExpand(ikm, salt, info, length) {
  const key = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, key, length * 8);
  return new Uint8Array(bits);
}

test('pqpn-proto completes full ML-KEM-768 + ML-DSA-65 handshake and AEAD frame round-trip', async () => {
  const clientId = await generateIdentity(SUITE_768);
  const serverId = await generateIdentity(SUITE_768);
  const [serverKemPk, serverKemSk] = await generateMlKem768KeyPair();

  assert.equal(clientId.peerId.length, 64);
  assert.equal(await computePeerId(0x01, serverId.pk), serverId.peerId);

  const hs = await startClientHandshake(SUITE_768, clientId, serverId.peerId);
  const ch = decodeClientHello(hs.clientHelloBytes);
  assert.equal(ch.version, 1);
  assert.equal(ch.suite, SUITE_768);

  // Simulate PQPN Gateway ServerHello generation.
  const sessionId = crypto.getRandomValues(new Uint8Array(16));
  const serverNonce = crypto.getRandomValues(new Uint8Array(32));
  const encap = await createMlKem768Encapsulator(ch.clientEphemeralKemPk);
  const [ct1, ss1] = await encap.encap();

  const enc = new TextEncoder();
  const h1 = new Uint8Array(
    await crypto.subtle.digest(
      'SHA-256',
      concatBytes(
        enc.encode('pqpn/v1'),
        enc.encode('h1'),
        hs.clientHelloBytes,
        sessionId,
        serverNonce,
        serverId.pk,
        serverKemPk,
        ct1,
      ),
    ),
  );
  const serverSigner = await createMlDsa65Signer(serverId.sk);
  const serverSig = await serverSigner.sign(h1, { context: enc.encode('pqpn/v1/server-hello') });
  serverSigner.destroy();

  const serverHelloBytes = concatBytes(
    new Uint8Array([1, SUITE_768]),
    sessionId,
    serverNonce,
    b32(serverId.pk),
    b32(serverKemPk),
    b32(ct1),
    b32(serverSig),
  );

  // Reject wrong pinned PeerId.
  const badHs = await startClientHandshake(SUITE_768, clientId, '00'.repeat(32));
  await assert.rejects(() => badHs.finishHandshake(serverHelloBytes), /PeerId mismatch/);

  // Complete handshake on client.
  const { clientFinishBytes, gatewayPeerId, session: clientSession } = await hs.finishHandshake(serverHelloBytes);
  assert.equal(gatewayPeerId, serverId.peerId);

  // Verify ClientFinish on simulated server and derive matching directional keys.
  const cf = decodeClientFinish(clientFinishBytes);
  assert.equal(cf.version, 1);
  const h2 = new Uint8Array(
    await crypto.subtle.digest('SHA-256', concatBytes(enc.encode('pqpn/v1'), enc.encode('h2'), h1, cf.kemCiphertext2)),
  );
  const clientVerifier = await createMlDsa65Verifier(clientId.pk);
  assert.equal(await clientVerifier.verify(cf.clientSignature, h2, { context: enc.encode('pqpn/v1/client-finish') }), true);

  const decap = await createMlKem768Decapsulator(serverKemSk);
  const ss2 = await decap.decap(cf.kemCiphertext2);
  decap.destroy();

  const derived = await hkdfExpand(
    concatBytes(ss1, ss2),
    enc.encode('pqpn/v1'),
    concatBytes(enc.encode('pqpn/v1 initial-traffic'), new Uint8Array([SUITE_768]), sessionId, h2),
    104,
  );
  const [serverRecvKey, serverSendKey] = await Promise.all([
    crypto.subtle.importKey('raw', derived.slice(0, 32), 'AES-GCM', false, ['decrypt']),
    crypto.subtle.importKey('raw', derived.slice(36, 68), 'AES-GCM', false, ['encrypt']),
  ]);
  const serverSession = new PqpnEstablishedSession({
    sessionId,
    sendKey: serverSendKey,
    sendIv: derived.slice(68, 72),
    recvKey: serverRecvKey,
    recvIv: derived.slice(32, 36),
    rekeySecret: derived.slice(72, 104),
  });

  // Client -> Server encrypted TcpOpen frame.
  const wire1 = await clientSession.sealFrame(FRAME_KIND.TcpOpen, 1, enc.encode('ipa.example.test:443'));
  const opened1 = await serverSession.openFrame(wire1);
  assert.equal(opened1.kind, FRAME_KIND.TcpOpen);
  assert.equal(opened1.streamId, 1);
  assert.equal(new TextDecoder().decode(opened1.payload), 'ipa.example.test:443');

  // Replay and tamper checks.
  await assert.rejects(() => serverSession.openFrame(wire1), /Replayed/);
  const tampered = wire1.slice();
  tampered[tampered.length - 1] ^= 0xff;
  const wire2 = await clientSession.sealFrame(FRAME_KIND.Keepalive, 0, new Uint8Array(0));
  const wire2Tampered = wire2.slice();
  wire2Tampered[wire2Tampered.length - 1] ^= 0xff;
  await assert.rejects(() => serverSession.openFrame(wire2Tampered));

  // Server -> Client encrypted TcpData frame.
  const replyWire = await serverSession.sealFrame(FRAME_KIND.TcpData, 1, enc.encode('ok'));
  const reply = await clientSession.openFrame(replyWire);
  assert.equal(new TextDecoder().decode(reply.payload), 'ok');
});

test('encodeClientHello produces expected version and suite header', () => {
  const ch = encodeClientHello({
    suite: SUITE_768,
    clientNonce: new Uint8Array(32).fill(7),
    clientIdentityPk: new Uint8Array([1, 2, 3]),
    clientEphemeralKemPk: new Uint8Array([4, 5]),
  });
  assert.equal(ch[0], 1);
  assert.equal(ch[1], SUITE_768);
});
