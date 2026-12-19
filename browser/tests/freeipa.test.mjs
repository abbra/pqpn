import test from 'node:test';
import assert from 'node:assert/strict';
import { FreeIpaClient, FreeIpaError, normalizeIpaUrl } from '../lib/freeipa.js';

test('normalizeIpaUrl validates https:// origin and rejects plain http', () => {
  assert.equal(normalizeIpaUrl('https://ipa.example.test/ipa/ui/'), 'https://ipa.example.test');
  assert.equal(normalizeIpaUrl('https://ipa.example.test:8443'), 'https://ipa.example.test:8443');
  assert.throws(() => normalizeIpaUrl('http://ipa.example.test'), /https:\/\//);
  assert.throws(() => normalizeIpaUrl(''), /required/);
});

test('FreeIpaClient.login submits form-urlencoded credentials and rejects 401', async () => {
  const calls = [];
  const client = new FreeIpaClient('https://ipa.example.test/ipa', {
    fetchImpl: async (url, init) => {
      calls.push({ url, init });
      return { ok: true, status: 200 };
    },
  });
  await client.login('admin', 'secret-pw');
  assert.equal(calls[0].url, 'https://ipa.example.test/ipa/session/login_password');
  assert.equal(calls[0].init.credentials, 'include');
  assert.equal(calls[0].init.headers['Content-Type'], 'application/x-www-form-urlencoded');
  assert.equal(calls[0].init.body, 'user=admin&password=secret-pw');

  const badClient = new FreeIpaClient('https://ipa.example.test', {
    fetchImpl: async () => ({ ok: false, status: 401 }),
  });
  await assert.rejects(() => badClient.login('admin', 'wrong'), FreeIpaError);
});

test('FreeIpaClient.call sends JSON-RPC payload, handles errors, and supports helpers', async () => {
  const requests = [];
  const client = new FreeIpaClient('https://ipa.example.test', {
    fetchImpl: async (url, init) => {
      requests.push({ url, body: JSON.parse(init.body) });
      if (requests.length === 1) {
        return {
          ok: true,
          status: 200,
          async json() {
            return { result: { result: [{ uid: ['alice'] }], count: 1 }, error: null };
          },
        };
      }
      if (requests.length === 2) {
        return {
          ok: true,
          status: 200,
          async json() {
            return { result: null, error: { code: 4002, name: 'DuplicateEntry', message: 'already exists' } };
          },
        };
      }
      return { ok: false, status: 401 };
    },
  });

  const found = await client.userFind('alice');
  assert.equal(requests[0].url, 'https://ipa.example.test/ipa/session/json');
  assert.equal(requests[0].body.method, 'user_find');
  assert.equal(requests[0].body.params[1].version, '2.251');
  assert.equal(found.count, 1);

  await assert.rejects(
    () => client.hostAdd('client1.ipa.test', { random: true }),
    (err) => err instanceof FreeIpaError && err.name === 'DuplicateEntry' && err.code === 4002,
  );

  await assert.rejects(
    () => client.ping(),
    (err) => err instanceof FreeIpaError && err.status === 401,
  );
});

test('FreeIpaClient invokes globalThis.fetch without binding this to the client instance', async () => {
  const originalFetch = globalThis.fetch;
  let observedThis = null;
  globalThis.fetch = function () {
    observedThis = this;
    return Promise.resolve({
      ok: true,
      status: 200,
      async json() {
        return { result: { summary: 'ok' }, error: null };
      },
    });
  };
  try {
    const client = new FreeIpaClient('https://ipa.example.test');
    const res = await client.ping();
    assert.equal(res.summary, 'ok');
    assert.notEqual(observedThis, client);
  } finally {
    globalThis.fetch = originalFetch;
  }
});
