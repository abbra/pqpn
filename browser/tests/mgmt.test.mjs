import test from 'node:test';
import assert from 'node:assert/strict';

import { runMgmtRpc, formatUptime } from '../lib/mgmt.js';
import { encodeMatrix, toSvg } from '../lib/qrcode.js';

test('invite QR SVG renders each encoded module with a four-module quiet zone', () => {
  const invite = `pqpn://join?server=vpn.example:443&peer=${'a'.repeat(64)}&token=secret`;
  const matrix = encodeMatrix(invite);
  const svg = toSvg(invite);
  assert.match(svg, new RegExp(`viewBox="0 0 ${matrix.size + 8} ${matrix.size + 8}"`));
  assert.match(svg, /fill="#fff"/);
  assert.doesNotMatch(svg, /secret/);
  const modules = [...svg.matchAll(/M(\d+),(\d+)h1v1h-1z/g)];
  const black = new Set(modules.map(([, x, y]) => `${Number(y) - 4},${Number(x) - 4}`));
  for (let row = 0; row < matrix.size; row++) {
    for (let col = 0; col < matrix.size; col++) {
      assert.equal(black.has(`${row},${col}`), Boolean(matrix.modules[row][col]));
    }
  }
  assert.equal(black.size, modules.length);
});

test('oversized invite QR is rejected rather than truncated', () => {
  assert.throws(() => toSvg('x'.repeat(5000)), /too long/i);
});

function makeMockStream(chunks, { closeAfterMs = null } = {}) {
  const sent = [];
  let closed = false;
  let onDataCb = null;
  let onCloseCb = null;
  const stream = {
    setHandlers({ onData, onClose }) {
      onDataCb = onData;
      onCloseCb = onClose;
    },
    send(bytes) {
      sent.push(new TextDecoder().decode(bytes));
      if (chunks.length > 0) {
        queueMicrotask(() => {
          for (const chunk of chunks) {
            onDataCb?.(new TextEncoder().encode(chunk));
          }
        });
      } else if (closeAfterMs !== null) {
        setTimeout(() => onCloseCb?.(), closeAfterMs);
      }
      return Promise.resolve();
    },
    close() {
      closed = true;
    },
    get closed() {
      return closed;
    },
    get sent() {
      return sent;
    },
  };
  return stream;
}

test('runMgmtRpc sends NDJSON request and parses chunked response', async () => {
  const stream = makeMockStream([
    '{"id":1,"ok":true,"res',
    'ult":{"role":"admin","uptime_secs":42}}\n',
  ]);
  const res = await runMgmtRpc(stream, 'gateway.info', { verbose: true }, 1000);
  assert.deepEqual(res, { role: 'admin', uptime_secs: 42 });
  assert.equal(stream.sent.length, 1);
  assert.equal(stream.sent[0].endsWith('\n'), true);
  assert.deepEqual(JSON.parse(stream.sent[0]), {
    id: 1,
    method: 'gateway.info',
    params: { verbose: true },
  });
});

test('runMgmtRpc rejects with server error when ok is false', async () => {
  const stream = makeMockStream([
    '{"id":1,"ok":false,"error":"admin role required"}\n',
  ]);
  await assert.rejects(
    () => runMgmtRpc(stream, 'sessions.kick', { session_id: 'abc' }, 1000),
    /admin role required/
  );
});

test('runMgmtRpc rejects when stream closes before newline', async () => {
  const stream = makeMockStream([], { closeAfterMs: 5 });
  await assert.rejects(
    () => runMgmtRpc(stream, 'gateway.info', {}, 1000),
    /closed/
  );
});

test('formatUptime formats seconds, minutes, hours, and days', () => {
  assert.equal(formatUptime(0), '0s');
  assert.equal(formatUptime(59), '59s');
  assert.equal(formatUptime(65), '1m 5s');
  assert.equal(formatUptime(3661), '1h 1m 1s');
  assert.equal(formatUptime(90061), '1d 1h 1m');
});
