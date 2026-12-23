import test from 'node:test';
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { deviceInviteUri, parseBrowserInvite, redeemBrowserInvite } from '../lib/invite.js';

globalThis.crypto ??= webcrypto;
const code = `browser-${'ab'.repeat(16)}`;
const link = `pqpn-browser://join?server=vpn.example.com:443&token=${code}`;

test('device invite contains only the gateway identity and one-time credential', () => {
  const gateway = { id: 'profile', host: '2001:db8::1', port: 8444, peerId: 'aa'.repeat(32),
    token: 'existing-proxy-secret', clientIdentity: { skHex: 'existing-private-key' } };
  const uri = deviceInviteUri(gateway, 'abcd1234', 'bb'.repeat(32));
  assert.equal(uri, `pqpn://join?server=[2001:db8::1]:8444&peer=${gateway.peerId}&token=abcd1234&ca_sha256=${'bb'.repeat(32)}`);
  assert.doesNotMatch(uri, /existing/);
  assert.throws(() => deviceInviteUri({ ...gateway, host: 'evil.example/path' }, 'abcd'), /cannot be used/);
  assert.throws(() => deviceInviteUri(gateway, 'abc&peer=evil'), /cannot be used/);
  assert.throws(() => deviceInviteUri(gateway, undefined), /cannot be used/);
  assert.throws(() => deviceInviteUri(gateway, 'abcd', 'bad'), /cannot be used/);
});

test('redeems over HTTPS without putting the reusable credential in a URL', async () => {
  let request;
  const profile = await redeemBrowserInvite(link, async (url, options) => {
    request = { url, options };
    return { ok: true, status: 204 };
  });
  assert.equal(request.url, 'https://vpn.example.com/pqpn/v1/browser/join');
  assert.equal(profile.port, 443);
  assert.match(profile.token, /^[0-9a-f]{64}$/);
  assert.equal(request.options.body, `${code}\n${profile.token}`);
  assert.ok(!request.url.includes(profile.token));
  assert.ok(!link.includes(profile.token));
  assert.equal(request.options.redirect, 'error');
  assert.equal(request.options.credentials, 'omit');
});

test('rejects malformed, ambiguous, or unsafe invites and failed redemption', async () => {
  for (const bad of [
    link + '&token=other', link + '#fragment',
    `pqpn-browser://join?server=evil.com%2Fpath:443&token=${code}`,
    `pqpn-browser://join?server=user@evil.com:443&token=${code}`,
    `pqpn-browser://join?server=evil.com:0&token=${code}`,
    `pqpn://join?server=vpn.example.com:443&token=${code}`,
  ]) assert.throws(() => parseBrowserInvite(bad), undefined, bad);
  await assert.rejects(redeemBrowserInvite(link, async () => ({ ok: false, status: 403 })), /403/);
});
