import test from 'node:test';
import assert from 'node:assert/strict';

function storage(initial = {}) {
  const data = structuredClone(initial);
  return {
    data,
    async get(key) { return { [key]: structuredClone(data[key]) }; },
    async set(values) { Object.assign(data, structuredClone(values)); },
  };
}

const sync = storage();
const local = storage();
const messages = [];
let status = { ok: true, state: 'disconnected' };
let openedOptions = 0;
globalThis.browser = {
  storage: { sync, local },
  runtime: {
    openOptionsPage() { openedOptions++; },
    async sendMessage(message) {
      messages.push(message);
      if (message.type === 'status') return status;
      return { ok: true };
    },
  },
};
const store = await import('../lib/store.js');

test('seedDefault does not create a loopback proxy profile and storage stays local', async () => {
  await store.seedDefault();
  assert.deepEqual(await store.list(), []);
  await store.save({
    id: 'a',
    name: 'A',
    host: 'vpn.example.com',
    port: 8444,
    token: 'secret-a',
    tlsCertSha256: '',
    httpsOnly: true,
    active: true,
  });
  await store.save({
    id: 'b',
    name: 'B',
    host: 'vpn2.example.com',
    port: 8444,
    token: 'secret-b',
    tlsCertSha256: '',
    httpsOnly: true,
    active: true,
  });
  assert.equal((await store.activeProfile()).id, 'b');
  assert.equal((await store.get('a')).active, false);
  await store.saveSession(true, 'b');
  assert.deepEqual(await store.loadSession(), { wanted: true, profileId: 'b' });
  assert.equal(sync.data['pqpn-profiles'], undefined);
  assert.equal(sync.data['pqpn-session'], undefined);
});

test('options validates gateway host, token, and optional SHA-256 without exposing tokens', async () => {
  const radio = { value: 'a' };
  const listEl = { innerHTML: '', querySelectorAll(selector) {
    return selector === 'input[name="active"]' ? [radio] : [];
  } };
  const form = {
    elements: {
      id: { value: '' },
      name: { value: 'Corp' },
      host: { value: 'https://bad host' },
      port: { value: '8444' },
      token: { value: 'tok-corp' },
      tlsCertSha256: { value: '' },
      httpsOnly: { checked: true },
    },
    reset() {},
  };
  const error = { textContent: '' };
  globalThis.document = {
    getElementById(id) { return { 'profile-form': form, 'profile-list': listEl, error }[id]; },
  };
  const optionsMod = await import('../options/options.js');
  await new Promise(setImmediate);

  assert.deepEqual(optionsMod.parseGatewayAddress('https://vpn.example.com:9443/path'), {
    host: 'vpn.example.com',
    port: 9443,
  });
  assert.deepEqual(optionsMod.parseGatewayAddress('[::1]:8445'), { host: '::1', port: 8445 });

  form.onsubmit({ preventDefault() {} });
  assert.match(error.textContent, /valid gateway hostname/);

  form.elements.host.value = 'corp.example.com';
  form.elements.tlsCertSha256.value = 'not-hex';
  form.onsubmit({ preventDefault() {} });
  assert.match(error.textContent, /64 hex/);

  form.elements.tlsCertSha256.value = 'AB'.repeat(32);
  await form.onsubmit({ preventDefault() {} });
  const saved = (await store.list()).find((p) => p.name === 'Corp');
  assert.ok(saved);
  assert.equal(saved.host, 'corp.example.com');
  assert.equal(saved.tlsCertSha256, 'ab'.repeat(32));
  assert.doesNotMatch(listEl.innerHTML, /tok-corp/);
  assert.doesNotMatch(listEl.innerHTML, /secret-a/);

  await radio.onchange();
  assert.equal((await store.activeProfile()).id, 'a');
  assert.deepEqual(messages.at(-1), { type: 'profilesChanged', profileId: 'a' });
});

test('popup renders gatewayPeerId and HTTPS-only status when connected', async () => {
  let html = '';
  const elements = {};
  const ui = {
    get innerHTML() { return html; },
    set innerHTML(value) {
      html = value;
      for (const key of Object.keys(elements)) delete elements[key];
      for (const id of ['profile', 'connect', 'disconnect', 'retry', 'add-profile']) {
        if (value.includes(`id="${id}"`)) elements[`#${id}`] = { value: 'a' };
      }
    },
    querySelector(selector) { return elements[selector] ?? null; },
  };
  globalThis.document = { getElementById() { return ui; } };
  let tick;
  const originalInterval = globalThis.setInterval;
  globalThis.setInterval = (callback) => { tick = callback; };
  try {
    await import('../popup/popup.js');
    await new Promise(setImmediate);
    elements['#profile'].value = 'b';
    await tick();
    assert.equal(elements['#profile'].value, 'b');

    status = {
      ok: true,
      state: 'connected',
      profile: { id: 'a', name: 'A', host: 'vpn.example.com', port: 8444, httpsOnly: true },
      gatewayPeerId: '1234567890abcdef'.repeat(4),
    };
    await tick();
    assert.match(html, /Connected/);
    assert.match(html, /Gateway 1234567890ab…/);
    assert.match(html, /HTTPS-only/);

    // Empty state renders "Add Gateway Profile" button and opens Options.
    await store.remove('a');
    await store.remove('b');
    await store.remove((await store.list())[0].id);
    status = { ok: true, state: 'disconnected' };
    await tick();
    assert.ok(elements['#add-profile']);
    elements['#add-profile'].onclick();
    assert.equal(openedOptions, 1);
  } finally {
    globalThis.setInterval = originalInterval;
  }
});

test('seedDefault loads demo-profile.json when present without stealing active profile', async () => {
  const origGetUrl = globalThis.browser.runtime.getURL;
  const origFetch = globalThis.fetch;
  try {
    globalThis.browser.runtime.getURL = (p) => `moz-extension://test/${p}`;

    // 404 is a silent no-op.
    globalThis.fetch = async () => ({ ok: false, status: 404 });
    await store.seedDefault();
    assert.deepEqual(await store.list(), []);

    // Present demo-profile.json seeds and activates local-demo when no profile is active.
    const demoSeed = {
      id: 'local-demo',
      name: 'Local Demo Gateway',
      host: '127.0.0.1',
      port: 8444,
      token: 'demo-token',
      tlsCertSha256: 'ab'.repeat(32),
      httpsOnly: true,
      ipaServer: 'https://ipa.demo.test',
      serverPeerId: 'cd'.repeat(32),
      active: true,
    };
    globalThis.fetch = async (url) => {
      assert.equal(url, 'moz-extension://test/demo-profile.json');
      return { ok: true, async json() { return demoSeed; } };
    };
    await store.seedDefault();
    const seeded = await store.get('local-demo');
    assert.equal(seeded.host, '127.0.0.1');
    assert.equal(seeded.port, 8444);
    assert.equal(seeded.token, 'demo-token');
    assert.equal(seeded.tlsCertSha256, 'ab'.repeat(32));
    assert.equal(seeded.serverPeerId, 'cd'.repeat(32));
    assert.equal(seeded.ipaServer, 'https://ipa.demo.test');
    assert.equal(seeded.active, true);

    // If another profile is already active, seedDefault updates local-demo without stealing active.
    await store.save({
      id: 'custom',
      name: 'Custom',
      host: 'gw.example.com',
      port: 8444,
      token: 'custom-token',
      tlsCertSha256: '',
      httpsOnly: true,
      active: true,
    });
    await store.seedDefault();
    assert.equal((await store.activeProfile()).id, 'custom');
    assert.equal((await store.get('local-demo')).active, false);
  } finally {
    globalThis.browser.runtime.getURL = origGetUrl;
    globalThis.fetch = origFetch;
  }
});

test('seedDefault seeds an array of normal and admin profiles with clientIdentity', async () => {
  for (const p of await store.list()) await store.remove(p.id);
  const origGetUrl = globalThis.browser.runtime.getURL;
  const origFetch = globalThis.fetch;
  try {
    globalThis.browser.runtime.getURL = (p) => `moz-extension://test/${p}`;
    const seeds = [
      {
        id: 'local-demo',
        name: 'Local Demo Gateway',
        host: '127.0.0.1',
        port: 8444,
        token: 'demo-token',
        active: true,
      },
      {
        id: 'local-demo-admin',
        name: 'Local Demo Gateway (Admin)',
        host: '127.0.0.1',
        port: 8444,
        token: 'demo-token',
        clientIdentity: {
          suite: 1,
          sigAlgId: 1,
          pkHex: 'aa'.repeat(16),
          skHex: 'bb'.repeat(32),
          peerId: 'cc'.repeat(32),
        },
        active: false,
      },
    ];
    globalThis.fetch = async () => ({ ok: true, async json() { return seeds; } });
    await store.seedDefault();
    const normal = await store.get('local-demo');
    const admin = await store.get('local-demo-admin');
    assert.equal(normal.active, true);
    assert.equal(normal.clientIdentity, undefined);
    assert.equal(admin.active, false);
    assert.equal(admin.clientIdentity.peerId, 'cc'.repeat(32));
  } finally {
    globalThis.browser.runtime.getURL = origGetUrl;
    globalThis.fetch = origFetch;
  }
});
