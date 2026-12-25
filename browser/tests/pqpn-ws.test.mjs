import test from 'node:test';
import assert from 'node:assert/strict';
import {
  FRAME_KIND,
  PqpnEstablishedSession,
  SUITE_768,
  concatBytes,
  generateIdentity,
} from '../lib/pqpn-proto.js';
import { PqpnWsClient } from '../lib/pqpn-ws.js';
import {
  createMlDsa65Signer,
  createMlKem768Decapsulator,
  createMlKem768Encapsulator,
  generateMlKem768KeyPair,
} from '../lib/pqc.bundle.js';

function b32(bytes) {
  const out = new Uint8Array(4 + bytes.length);
  new DataView(out.buffer).setUint32(0, bytes.length, false);
  out.set(bytes, 4);
  return out;
}

async function hkdfExpand(ikm, salt, info, length) {
  const key = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, key, length * 8);
  return new Uint8Array(bits);
}

async function buildServerHandshakeState(serverId) {
  const [serverKemPk, serverKemSk] = await generateMlKem768KeyPair();
  const sessionId = crypto.getRandomValues(new Uint8Array(16));
  const serverNonce = crypto.getRandomValues(new Uint8Array(32));
  const enc = new TextEncoder();

  let h1;
  let ss1;
  let serverSession;

  return {
    async onClientHello(clientHelloBytes) {
      const view = new DataView(clientHelloBytes.buffer, clientHelloBytes.byteOffset, clientHelloBytes.byteLength);
      let off = 2 + 32;
      const idLen = view.getUint32(off, false);
      off += 4 + idLen;
      const kemLen = view.getUint32(off, false);
      const clientEphemeralKemPk = clientHelloBytes.slice(off + 4, off + 4 + kemLen);

      const encap = await createMlKem768Encapsulator(clientEphemeralKemPk);
      let ct1;
      [ct1, ss1] = await encap.encap();

      h1 = new Uint8Array(
        await crypto.subtle.digest(
          'SHA-256',
          concatBytes(
            enc.encode('pqpn/v1'),
            enc.encode('h1'),
            clientHelloBytes,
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

      return concatBytes(
        new Uint8Array([1, SUITE_768]),
        sessionId,
        serverNonce,
        b32(serverId.pk),
        b32(serverKemPk),
        b32(ct1),
        b32(serverSig),
      );
    },

    async onClientFinish(clientFinishBytes) {
      const view = new DataView(clientFinishBytes.buffer, clientFinishBytes.byteOffset, clientFinishBytes.byteLength);
      const ctLen = view.getUint32(17, false);
      const kemCiphertext2 = clientFinishBytes.slice(21, 21 + ctLen);
      const h2 = new Uint8Array(
        await crypto.subtle.digest('SHA-256', concatBytes(enc.encode('pqpn/v1'), enc.encode('h2'), h1, kemCiphertext2)),
      );
      const decap = await createMlKem768Decapsulator(serverKemSk);
      const ss2 = await decap.decap(kemCiphertext2);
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
      serverSession = new PqpnEstablishedSession({
        epoch: 0,
        sessionId,
        sendKey: serverSendKey,
        sendIv: derived.slice(68, 72),
        recvKey: serverRecvKey,
        recvIv: derived.slice(32, 36),
      });
      return serverSession;
    },
  };
}

test('PqpnWsClient does not echo incoming Keepalive frames and sends periodic keepalives', async () => {
  const clientId = await generateIdentity(SUITE_768);
  const serverId = await generateIdentity(SUITE_768);
  const server = await buildServerHandshakeState(serverId);

  const sentFrames = [];
  let wsInstance = null;
  let step = 'hello';
  let serverSession = null; // a promise: the server may finish its handshake after the client

  class MockWebSocket {
    static OPEN = 1;
    static CLOSED = 3;
    constructor(url) {
      this.url = url;
      this.readyState = MockWebSocket.OPEN;
      this.binaryType = 'arraybuffer';
      wsInstance = this;
      queueMicrotask(() => this.onopen?.());
    }
    send(data) {
      const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
      if (step === 'hello') {
        step = 'finish';
        server.onClientHello(bytes).then((sh) => {
          this.onmessage?.({ data: sh.buffer });
        });
      } else if (step === 'finish') {
        step = 'established';
        serverSession = server.onClientFinish(bytes);
      } else {
        sentFrames.push(bytes);
      }
    }
    close() {
      this.readyState = MockWebSocket.CLOSED;
      this.onclose?.();
    }
  }

  const OrigWebSocket = globalThis.WebSocket;
  globalThis.WebSocket = MockWebSocket;
  try {
    // 1. Disable client timer first to verify incoming Keepalive probes are never echoed.
    const client = new PqpnWsClient({
      host: '127.0.0.1',
      port: 4443,
      identity: clientId,
      serverPeerId: serverId.peerId,
      keepaliveIntervalMs: 0,
    });
    const res = await client.connect(5000);
    assert.equal(res.gatewayPeerId, serverId.peerId);
    const session = await serverSession;

    for (let i = 0; i < 5; i++) {
      const probe = await session.sealFrame(FRAME_KIND.Keepalive, 0, new Uint8Array(0));
      await wsInstance.onmessage({ data: probe.buffer });
    }
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(sentFrames.length, 0, 'incoming Keepalive probes must not be echoed');
    client.close();

    // 2. Verify periodic client keepalive timer sends frames and stops on close().
    sentFrames.length = 0;
    step = 'hello';
    const server2 = await buildServerHandshakeState(serverId);
    // Rebind server state via a fresh MockWebSocket subclass.
    globalThis.WebSocket = class extends MockWebSocket {
      send(data) {
        const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
        if (step === 'hello') {
          step = 'finish';
          server2.onClientHello(bytes).then((sh) => this.onmessage?.({ data: sh.buffer }));
        } else if (step === 'finish') {
          step = 'established';
          serverSession = server2.onClientFinish(bytes);
        } else {
          sentFrames.push(bytes);
        }
      }
    };

    const client2 = new PqpnWsClient({
      host: '127.0.0.1',
      port: 4443,
      identity: clientId,
      serverPeerId: serverId.peerId,
      keepaliveIntervalMs: 25,
    });
    await client2.connect(5000);
    const session2 = await serverSession;
    for (const start = Date.now(); sentFrames.length < 2 && Date.now() - start < 5000;) {
      await new Promise((r) => setTimeout(r, 10));
    }
    const countBeforeClose = sentFrames.length;
    assert.ok(countBeforeClose >= 2, `expected >= 2 periodic keepalives, got ${countBeforeClose}`);

    for (const wire of sentFrames) {
      const opened = await session2.openFrame(wire);
      assert.equal(opened.kind, FRAME_KIND.Keepalive);
    }

    client2.close();
    await new Promise((r) => setTimeout(r, 60));
    assert.equal(sentFrames.length, countBeforeClose, 'keepalive timer must stop after close()');
  } finally {
    globalThis.WebSocket = OrigWebSocket;
  }
});
