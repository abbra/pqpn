import test from 'node:test';
import assert from 'node:assert/strict';

import {
  approveQuestion, formatUptime, historyRows, peerRows, revokeNotice, runMgmtRpc,
  screenshareHostRows, screenshareSessionRows, suspendNotice, tokenMintParams, tokenRows,
} from '../lib/mgmt.js';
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

test('token rows show label, expiry and last use, and tolerate gateways without metadata', () => {
  const a = 'aa'.repeat(32);
  const b = 'bb'.repeat(32);
  const c = 'cc'.repeat(32);
  const rows = tokenRows(
    {
      digests: [a, b, c],
      tokens: [
        { digest: a, label: 'CI', expires_at: 1000 + 3600, expired: false, last_used: 1000 - 90 },
        { digest: b, expired: true, expires_at: 10 },
      ],
    },
    1000,
  );
  assert.deepEqual(rows.map((r) => [r.label, r.expiry, r.lastUsed]), [
    ['CI', 'in 1h 0m 0s', '1m 30s ago'],
    ['', 'expired', 'never'],
    ['', 'never', 'never'],
  ]);
  assert.deepEqual(tokenRows({ digests: [c] }, 0).map((r) => r.digest), [c]);
});

test('token mint params omit empty labels and zero lifetimes', () => {
  assert.deepEqual(tokenMintParams('  ', 0), {});
  assert.deepEqual(tokenMintParams(' CI runner ', 90), { label: 'CI runner', ttl_secs: '5400' });
});

test('peer rows list suspended devices outside the allowlist, so they can be resumed', () => {
  const [a, b, c] = ['aa', 'bb', 'cc'].map((x) => x.repeat(32));
  const rows = peerRows({
    peers: [a, b],
    suspended_peers: [c, a],
    peer_labels: { [a]: 'laptop' },
    peer_routes: { [b]: ['10.0.0.0/24'] },
    peer_expiry: { [b]: 1060 },
  }, 1000);
  assert.deepEqual(rows.map((r) => r.peerId), [a, b, c]);
  assert.deepEqual(rows.map((r) => r.suspended), [true, false, true]);
  assert.deepEqual(rows.map((r) => r.listed), [true, true, false]);
  assert.equal(rows[0].label, 'laptop');
  assert.deepEqual(rows.map((r) => r.detail), [
    'suspended',
    'routes: 10.0.0.0/24 · access ends in 1m 0s',
    'suspended · not in the allowlist',
  ]);
});

test('a revoked device is listed once, last, with its old name', () => {
  const [a, b] = ['aa', 'bb'].map((x) => x.repeat(32));
  const rows = peerRows({
    peers: [a, b],
    suspended_peers: [a],
    revoked_peers: [{ peer_id: a, revoked_unix: 940, label: 'phone' }],
  }, 1000);
  assert.deepEqual(rows.map((r) => [r.peerId, r.revoked, r.suspended]), [[b, false, false], [a, true, false]]);
  assert.equal(rows[1].label, 'phone');
  assert.equal(rows[1].detail, 'revoked 1m 0s ago');
  assert.match(revokeNotice({ admission: { other_sources: true } }), /another device/);
  assert.equal(revokeNotice({ admission: { other_sources: false } }), '');
});

test('a suspension that a restart lifts is pointed out', () => {
  assert.match(suspendNotice({ suspended: true, persistent: false }), /until the gateway restarts/);
  assert.equal(suspendNotice({ suspended: true, persistent: true }), '');
  assert.equal(suspendNotice({ resumed: true, persistent: false }), '');
});

test('approving shows the full device ID and what is replaced', () => {
  const id = 'aa'.repeat(32);
  assert.ok(approveQuestion({ label: 'tv', peer_id: id }).includes(id));
  assert.doesNotMatch(approveQuestion({ label: 'tv', peer_id: id }), /loses access/);
  assert.match(approveQuestion({ label: 'tv', peer_id: id, replaces: 'bb'.repeat(32) }), /bbbb.*loses access/);
});

test('invite history is newest first and keeps unknown events', () => {
  const rows = historyRows({ events: [
    { unix: 1, event: 'minted', label: 'phone', actor: 'cc'.repeat(32) },
    { unix: 2, event: 'revoked', label: '-' },
    { unix: 3, event: 'constructor', label: 'x' },
  ] });
  assert.deepEqual(rows.map((r) => r.event), ['constructor', 'Invite revoked', 'Invite created']);
  assert.equal(rows[1].label, '');
  assert.match(rows[2].detail, /^by cccc/);
});

test('screenshare host and session rows format capabilities and ages', () => {
  const hostId = 'ab'.repeat(32);
  const viewerId = 'cd'.repeat(32);
  const state = {
    enabled: true,
    hosts: [{
      peer_id: hostId,
      name: 'sandbox-gw',
      os: 'linux',
      arch: 'x86_64',
      max_sessions: 4,
      active_sessions: 1,
      connected_unix: 900,
      backends: ['rdp'],
      profiles: [{ name: 'desktop' }, { name: 'app:firefox' }],
    }],
    sessions: [{
      session_id: 'ss-0123456789abcdef0123',
      host_peer_id: hostId,
      host_name: 'sandbox-gw',
      viewer_peer_id: viewerId,
      viewer_name: 'alice-laptop',
      profile: 'desktop',
      backend: 'rdp',
      persistent: true,
      state: 'active',
      created_unix: 940,
      capabilities: { view_only: false, clipboard: 'bidirectional', audio: true },
    }],
  };
  const hosts = screenshareHostRows(state, 1000);
  assert.equal(hosts.length, 1);
  assert.equal(hosts[0].selector, 'sandbox-gw');
  assert.equal(hosts[0].usage, '1/4');
  assert.equal(hosts[0].osArch, 'linux/x86_64');
  assert.deepEqual(hosts[0].profiles, ['desktop', 'app:firefox']);
  assert.equal(hosts[0].uptime, '1m 40s');

  const sessions = screenshareSessionRows(state, 1000);
  assert.equal(sessions.length, 1);
  assert.equal(sessions[0].hostName, 'sandbox-gw');
  assert.equal(sessions[0].viewerName, 'alice-laptop');
  assert.equal(sessions[0].detail, 'rdp · persistent · clipboard:bidirectional · audio');
  assert.equal(sessions[0].age, '1m 0s');
});
