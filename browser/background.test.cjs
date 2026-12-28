const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const source = fs.readFileSync(`${__dirname}/background.js`, 'utf8')
  .replace(/^import .+;\r?\n/gm, '');
const first = {
  id: 'one',
  name: 'Gateway One',
  host: 'vpn.example.com',
  port: 8444,
  token: 'tok-one',
  tlsCertSha256: '',
  httpsOnly: true,
  active: true,
};
const second = {
  id: 'two',
  name: 'Gateway Two',
  host: '::1',
  port: 8445,
  token: 'tok-two',
  tlsCertSha256: 'aa'.repeat(32),
  httpsOnly: false,
};

function setup({
  firefox = false,
  session = null,
  controlled = false,
  failFirstSet = false,
  fetch: fetchImpl,
  securityCertSha256 = null,
  chromeSecurityInfo = false,
  enabledApps = { ipa: true, ldap: true, ssh: true, mgmt: true, screenshare: true },
  extraProfiles = [],
} = {}) {
  const profiles = new Map([[first.id, { ...first }], [second.id, { ...second }]]);
  for (const p of extraProfiles) profiles.set(p.id, { ...p });
  let listener, authListener, firefoxProxyListener, headersListener, nextTimer = 0;
  let contextSessions = {};
  const timers = new Map();
  const calls = [];
  const dnrCalls = [];
  const badgeCalls = [];
  let headersFilter = null;
  let firstSetDone = false;
  const settings = {
    async get() { return { levelOfControl: controlled ? 'controlled_by_this_extension' : 'controllable_by_this_extension' }; },
    async set(value) {
      calls.push(['set', value]);
      if (failFirstSet && !firstSetDone) { firstSetDone = true; throw new Error('https unsupported'); }
      controlled = true;
    },
    async clear(value) { calls.push(['clear', value]); controlled = false; },
  };
  const api = {
    proxy: firefox
      ? {
          onRequest: {
            addListener(fn) { firefoxProxyListener = fn; },
            removeListener(fn) { if (firefoxProxyListener === fn) firefoxProxyListener = null; },
          },
        }
      : { settings },
    webRequest: firefox
      ? {
          onHeadersReceived: {
            addListener(fn, filter) { headersListener = fn; headersFilter = filter; },
            removeListener(fn) { if (headersListener === fn) headersListener = null; },
          },
          async getSecurityInfo() {
            if (!securityCertSha256) return { certificates: [] };
            const formatted = securityCertSha256.match(/../g).join(':').toUpperCase();
            return { certificates: [{ fingerprint: { sha256: formatted } }] };
          },
        }
      : {
          onHeadersReceived: {
            addListener(fn, filter, extra) {
              if (!chromeSecurityInfo || !extra?.includes('securityInfo')) throw new TypeError('unsupported');
              headersListener = fn; headersFilter = filter;
            },
            removeListener(fn) { if (headersListener === fn) headersListener = null; },
          },
          onAuthRequired: { addListener(fn) { authListener = fn; } },
          onCompleted: { addListener() {} },
          onErrorOccurred: { addListener() {} },
        },
    declarativeNetRequest: {
      async updateDynamicRules(update) { dnrCalls.push(update); },
    },
    action: {
      async setBadgeText(details) { badgeCalls.push(['text', details.text]); },
      async setBadgeBackgroundColor(details) { badgeCalls.push(['color', details.color]); },
    },
    runtime: { onMessage: { addListener(fn) { listener = fn; } } },
  };
  if (firefox) api.runtime.getBrowserInfo = async () => ({ name: 'Firefox' });

  const defaultFetch = async (url, init) => {
    if (firefox && headersListener) {
      await headersListener({ requestId: 'probe-1', url });
    } else if (headersListener) {
      const formatted = securityCertSha256.match(/../g).join(':').toUpperCase();
      await headersListener({ requestId: 'probe-1', url, tabId: -1, securityInfo: { certificates: [{ fingerprint: { sha256: formatted } }] } });
    }
    assert.equal(init.headers.Authorization, `Bearer ${url.includes('8445') ? 'tok-two' : 'tok-one'}`);
    return {
      status: 200,
      ok: true,
      async json() {
        return {
          status: 'ok',
          gateway_peer_id: 'cd'.repeat(32),
          tls_cert_sha256: securityCertSha256 || 'aa'.repeat(32),
          proxy_protocol: true,
        };
      },
    };
  };

  const context = {
    browser: api,
    ...(!firefox && { chrome: api }),
    activeProfile: async () => profiles.get('one'),
    get: async (id) => profiles.get(id),
    loadSession: async () => session,
    saveSession: async (wanted, profileId) => { session = { wanted, profileId }; },
    loadContextSessions: async () => contextSessions,
    saveContextSessions: async (s) => { contextSessions = s; },
    loadIdentity: async () => null,
    saveIdentity: async () => {},
    seedDefault: async () => {},
    ENABLED_APPS: enabledApps,
    SUITE_768: 1,
    fromHex: (h) => Buffer.from(h, 'hex'),
    toHex: (b) => Buffer.from(b).toString('hex'),
    generateIdentity: async () => ({ suite: 1, sigAlgId: 1, pk: new Uint8Array(32), sk: new Uint8Array(32), peerId: 'ee'.repeat(32) }),
    PqpnWsClient: class {},
    runLdapSearch: async () => ({ entries: [], resultCode: 0, diagnosticMessage: '' }),
    fetch: fetchImpl || defaultFetch,
    AbortController, Error, URL, btoa: (s) => Buffer.from(s, 'binary').toString('base64'),
    setTimeout(fn, ms) { const id = ++nextTimer; timers.set(id, { fn, ms }); return id; },
    clearTimeout(id) { timers.delete(id); },
  };
  vm.runInNewContext(source, context);
  function send(msg, sender = {}) { return new Promise((resolve) => listener(msg, sender, resolve)); }
  async function fire(ms) {
    const entry = [...timers].find(([, timer]) => timer.ms === ms);
    assert.ok(entry, `no timer for ${ms}ms`);
    timers.delete(entry[0]);
    entry[1].fn();
    for (let i = 0; i < 10; i++) await Promise.resolve();
  }
  return {
    send,
    fire,
    calls,
    dnrCalls,
    badgeCalls,
    profiles,
    settings,
    getSession: () => session,
    getAuthListener: () => authListener,
    getFirefoxProxyListener: () => firefoxProxyListener,
    getHeadersFilter: () => headersFilter,
  };
}

test('invite creation rejects a changed container gateway before connecting', async () => {
  const b = setup({ firefox: true, extraProfiles: [
    { ...second, serverPeerId: 'cd'.repeat(32) },
  ] });
  await b.send({ type: 'connect', profileId: 'two', cookieStoreId: 'firefox-container-1' });
  const result = await b.send({
    type: 'mgmtRpc', method: 'invites.create', cookieStoreId: 'firefox-container-1',
    expectedGateway: { id: 'one', host: first.host, port: first.port, peerId: 'cd'.repeat(32) },
  });
  assert.equal(result.ok, false);
  assert.match(result.error, /Gateway profile changed/);
});

test('Chrome connect configures HTTPS fixed_servers, bypassList, HTTPS-only DNR rule, and auth listener', async () => {
  const b = setup();
  assert.equal((await b.send({ type: 'status' })).state, 'disconnected');
  assert.equal((await b.send({ type: 'connect', profileId: 'one' })).state, 'connecting');
  assert.deepEqual(JSON.parse(JSON.stringify(b.calls[0][1].value)), {
    mode: 'fixed_servers',
    rules: {
      singleProxy: { scheme: 'https', host: 'vpn.example.com', port: 8444 },
      bypassList: ['vpn.example.com'],
    },
  });
  assert.equal(b.dnrCalls.at(-1).addRules[0].action.type, 'upgradeScheme');
  await b.fire(0);

  const status = await b.send({ type: 'status' });
  assert.equal(status.state, 'connected');
  assert.equal(status.gatewayPeerId, 'cd'.repeat(32));
  assert.equal(status.profile.token, undefined);

  // onAuthRequired supplies credentials once per requestId, then cancels on repeat (407 loop guard).
  const onAuth = b.getAuthListener();
  let creds1;
  onAuth({ isProxy: true, requestId: 'req-1', challenger: { host: 'vpn.example.com', port: 8444 } }, (r) => { creds1 = r; });
  assert.deepEqual(JSON.parse(JSON.stringify(creds1)), { authCredentials: { username: 'pqpn', password: 'tok-one' } });

  let creds2;
  onAuth({ isProxy: true, requestId: 'req-1', challenger: { host: 'vpn.example.com', port: 8444 } }, (r) => { creds2 = r; });
  assert.deepEqual(JSON.parse(JSON.stringify(creds2)), { cancel: true });

  assert.equal((await b.send({ type: 'disconnect' })).state, 'disconnected');
  assert.equal(b.calls.at(-1)[0], 'clear');
  assert.deepEqual(JSON.parse(JSON.stringify(b.dnrCalls.at(-1))), { removeRuleIds: [1] });
  assert.equal(b.getSession().wanted, false);
});

test('Firefox proxy.onRequest routes traffic via HTTPS with Basic auth and detaches on disconnect', async () => {
  const b = setup({
    firefox: true,
    session: { wanted: true, profileId: 'two' },
    securityCertSha256: 'aa'.repeat(32),
  });
  assert.equal((await b.send({ type: 'status' })).state, 'connecting');
  assert.deepEqual(JSON.parse(JSON.stringify(b.getHeadersFilter())), {
    urls: ['https://[::1]:8445/pqpn/v1/proxy/status'],
  });
  await b.fire(0);
  assert.equal((await b.send({ type: 'status' })).state, 'connected');

  const onReq = b.getFirefoxProxyListener();
  assert.deepEqual(JSON.parse(JSON.stringify(onReq({ url: 'https://[::1]:8445/pqpn/v1/proxy/status' }))), { type: 'direct' });
  assert.deepEqual(JSON.parse(JSON.stringify(onReq({ url: 'https://example.com/' }))), {
    type: 'https',
    host: '::1',
    port: 8445,
    proxyAuthorizationHeader: `Basic ${Buffer.from('pqpn:tok-two').toString('base64')}`,
  });

  await b.send({ type: 'disconnect' });
  assert.equal(b.getFirefoxProxyListener(), null);
});

test('Firefox getSecurityInfo detects TLS certificate mismatch (CDN/MITM termination)', async () => {
  const b = setup({
    firefox: true,
    session: { wanted: true, profileId: 'two' },
    securityCertSha256: 'ff'.repeat(32),
  });
  assert.equal((await b.send({ type: 'status' })).state, 'connecting');
  await b.fire(0);
  const status = await b.send({ type: 'status' });
  assert.equal(status.state, 'failed');
  assert.match(status.message, /TLS certificate mismatch/);
});

test('a pinned profile fails closed where the certificate cannot be read (Chrome)', async () => {
  const b = setup({ firefox: false, session: { wanted: true, profileId: 'two' } });
  assert.equal((await b.send({ type: 'status' })).state, 'connecting');
  await b.fire(0);
  const status = await b.send({ type: 'status' });
  assert.equal(status.state, 'failed');
  assert.match(status.message, /pin cannot be verified/);
});

test('Chrome webRequest securityInfo enforces the pin', async () => {
  const ok = setup({ chromeSecurityInfo: true, controlled: true, session: { wanted: true, profileId: 'two' }, securityCertSha256: 'aa'.repeat(32) });
  await ok.send({ type: 'status' });
  await ok.fire(0);
  const okStatus = await ok.send({ type: 'status' });
  assert.equal(okStatus.state, 'connected', okStatus.message);

  const bad = setup({ chromeSecurityInfo: true, session: { wanted: true, profileId: 'two' }, securityCertSha256: 'ff'.repeat(32) });
  await bad.send({ type: 'status' });
  await bad.fire(0);
  const status = await bad.send({ type: 'status' });
  assert.equal(status.state, 'failed');
  assert.match(status.message, /TLS certificate mismatch/);
});

test('401 from gateway status endpoint surfaces token rejection', async () => {
  const b = setup({ fetch: async () => ({ status: 401, ok: false }) });
  await b.send({ type: 'connect', profileId: 'one' });
  await b.fire(0);
  const status = await b.send({ type: 'status' });
  assert.equal(status.state, 'failed');
  assert.match(status.message, /rejected access token/);
});

test('stale probe cannot reconnect after disconnect', async () => {
  let resolveProbe;
  const b = setup({ fetch: () => new Promise((resolve) => { resolveProbe = resolve; }) });
  await b.send({ type: 'connect', profileId: 'one' });
  await b.fire(0);
  await b.send({ type: 'disconnect' });
  resolveProbe({ status: 200, ok: true, async json() { return { status: 'ok' }; } });
  for (let i = 0; i < 10; i++) await Promise.resolve();
  assert.equal((await b.send({ type: 'status' })).state, 'disconnected');
  assert.deepEqual(b.calls.map(([name]) => name), ['set', 'clear']);
});

test('falls back to a PAC script when fixed_servers HTTPS proxy is rejected', async () => {
  const b = setup({ failFirstSet: true });
  await b.send({ type: 'connect', profileId: 'one' });
  assert.equal(b.calls.length, 2);
  assert.equal(b.calls[1][1].value.mode, 'pac_script');
  assert.match(b.calls[1][1].value.pacScript, /HTTPS vpn\.example\.com:8444/);
});

test('rejects profiles without a token or invalid SHA-256 without modifying proxy', async () => {
  const b = setup({ session: { wanted: false, profileId: null } });
  await b.send({ type: 'status' });
  b.calls.length = 0;
  b.profiles.set('bad', { id: 'bad', name: 'Bad', host: 'vpn.example.com', port: 8444, token: '' });
  const res = await b.send({ type: 'connect', profileId: 'bad' });
  assert.equal(res.ok, false);
  assert.match(res.error, /token/i);
  assert.equal(b.calls.length, 0);
});

test('testProfile probes gateway without changing proxy settings or session', async () => {
  const b = setup();
  const res = await b.send({ type: 'testProfile', profile: first });
  assert.equal(res.ok, true);
  assert.equal(res.gatewayPeerId, 'cd'.repeat(32));
  assert.equal(res.tlsCertSha256, 'aa'.repeat(32));
  assert.equal(b.calls.length, 0);
  assert.equal((await b.send({ type: 'status' })).state, 'disconnected');

  const bad = setup({ fetch: async () => ({ status: 401, ok: false }) });
  const errRes = await bad.send({ type: 'testProfile', profile: first });
  assert.equal(errRes.ok, false);
  assert.match(errRes.error, /rejected access token/);
});

test('toolbar badge tracks connecting, connected, failed, and disconnected states', async () => {
  let ok = true;
  const b = setup({
    fetch: async () => ok
      ? { status: 200, ok: true, async json() { return { status: 'ok', gateway_peer_id: 'ab'.repeat(32) }; } }
      : { status: 500, ok: false },
  });
  await b.send({ type: 'connect', profileId: 'one' });
  assert.deepEqual(b.badgeCalls.filter(([k]) => k === 'text').map(([, v]) => v), ['…']);
  await b.fire(0);
  assert.equal(b.badgeCalls.filter(([k]) => k === 'text').at(-1)[1], 'ON');
  ok = false;
  await b.fire(15000);
  assert.equal(b.badgeCalls.filter(([k]) => k === 'text').at(-1)[1], '!');
  await b.send({ type: 'disconnect' });
  assert.equal(b.badgeCalls.filter(([k]) => k === 'text').at(-1)[1], '');
});

test('configureIpaOrigin installs and clears FreeIPA Referer DNR rule', async () => {
  const b = setup();
  const res = await b.send({ type: 'configureIpaOrigin', serverUrl: 'https://ipa.example.test/ipa' });
  assert.equal(res.ok, true);
  const last = JSON.parse(JSON.stringify(b.dnrCalls.at(-1)));
  assert.deepEqual(last.removeRuleIds, [2]);
  assert.equal(last.addRules[0].id, 2);
  assert.equal(last.addRules[0].action.requestHeaders[0].value, 'https://ipa.example.test/ipa');
  assert.equal(last.addRules[0].condition.urlFilter, 'https://ipa.example.test/ipa/');

  const cleared = await b.send({ type: 'configureIpaOrigin', serverUrl: '' });
  assert.equal(cleared.ok, true);
  assert.deepEqual(JSON.parse(JSON.stringify(b.dnrCalls.at(-1))), { removeRuleIds: [2] });
});

test('disabled native apps return clear error while core VPN continues to work', async () => {
  const b = setup({ enabledApps: { ipa: false, ldap: false, ssh: false, mgmt: false } });
  const conn = await b.send({ type: 'connect', profileId: 'one' });
  assert.equal(conn.ok, true);
  const ipaRes = await b.send({ type: 'configureIpaOrigin', serverUrl: 'https://ipa.example.test' });
  assert.equal(ipaRes.ok, false);
  assert.match(ipaRes.error, /not included/);
  const probeRes = await b.send({ type: 'probeIpaPorts', host: 'ipa.example.test' });
  assert.equal(probeRes.ok, false);
  assert.match(probeRes.error, /not included/);
  const ldapRes = await b.send({ type: 'ldapQuery', host: 'ipa.example.test' });
  assert.equal(ldapRes.ok, false);
  assert.match(ldapRes.error, /not included/);
  const mgmtRes = await b.send({ type: 'mgmtRpc', method: 'gateway.info' });
  assert.equal(mgmtRes.ok, false);
  assert.match(mgmtRes.error, /not included/);
  const idRes = await b.send({ type: 'getIdentity' });
  assert.equal(idRes.ok, false);
  assert.match(idRes.error, /not included/);
});

test('getIdentity honors active profile clientIdentity and switches back to default identity', async () => {
  const adminProfile = {
    id: 'admin-demo',
    name: 'Local Demo Gateway (Admin)',
    host: 'gw.example.com',
    port: 443,
    token: 'tok',
    tlsCertSha256: '',
    httpsOnly: true,
    clientIdentity: {
      suite: 1,
      sigAlgId: 1,
      pkHex: '11'.repeat(32),
      skHex: '22'.repeat(32),
      peerId: 'aa'.repeat(32),
    },
    active: false,
  };
  const b = setup({
    extraProfiles: [adminProfile],
  });

  const normalId = await b.send({ type: 'getIdentity' });
  assert.equal(normalId.ok, true);
  assert.equal(normalId.peerId, 'ee'.repeat(32));

  await b.send({ type: 'connect', profileId: 'admin-demo' });
  const adminId = await b.send({ type: 'getIdentity' });
  assert.equal(adminId.ok, true);
  assert.equal(adminId.peerId, 'aa'.repeat(32));

  await b.send({ type: 'connect', profileId: 'one' });
  const switchedBack = await b.send({ type: 'getIdentity' });
  assert.equal(switchedBack.ok, true);
  assert.equal(switchedBack.peerId, 'ee'.repeat(32));
});

test('Firefox container tabs maintain independent gateway connections and proxy routing', async () => {
  const adminProfile = {
    id: 'admin-demo',
    name: 'Local Demo Gateway (Admin)',
    host: 'admin-gw.example.com',
    port: 8444,
    token: 'tok-one',
    tlsCertSha256: '',
    httpsOnly: false,
    clientIdentity: {
      suite: 1,
      sigAlgId: 1,
      pkHex: '11'.repeat(32),
      skHex: '22'.repeat(32),
      peerId: 'aa'.repeat(32),
    },
    active: false,
  };
  const b = setup({ firefox: true, extraProfiles: [adminProfile] });

  // Connect default container to profile 'one' and container-1 to 'admin-demo'.
  const c1 = await b.send({ type: 'connect', profileId: 'one', cookieStoreId: 'firefox-default' });
  assert.equal(c1.ok, true);
  const c2 = await b.send({ type: 'connect', profileId: 'admin-demo', cookieStoreId: 'firefox-container-1' });
  assert.equal(c2.ok, true);
  await b.fire(0);
  await b.fire(0);

  // Proxy routing is isolated per cookieStoreId; unconnected container-2 stays direct.
  const proxyFn = b.getFirefoxProxyListener();
  const defProxy = proxyFn({ url: 'https://example.org/', cookieStoreId: 'firefox-default' });
  assert.equal(defProxy.host, 'vpn.example.com');
  assert.equal(defProxy.port, 8444);

  const c1Proxy = proxyFn({ url: 'https://example.org/', cookieStoreId: 'firefox-container-1' });
  assert.equal(c1Proxy.host, 'admin-gw.example.com');
  assert.equal(c1Proxy.port, 8444);

  const c2Proxy = proxyFn({ url: 'https://example.org/', cookieStoreId: 'firefox-container-2' });
  assert.equal(c2Proxy.type, 'direct');

  // getIdentity resolves per-container profile identity.
  const defId = await b.send({ type: 'getIdentity' }, { tab: { cookieStoreId: 'firefox-default' } });
  assert.equal(defId.ok, true);
  assert.equal(defId.peerId, 'ee'.repeat(32));

  const c1Id = await b.send({ type: 'getIdentity' }, { tab: { cookieStoreId: 'firefox-container-1' } });
  assert.equal(c1Id.ok, true);
  assert.equal(c1Id.peerId, 'aa'.repeat(32));

  // Background probe for container-1's gateway URL stays direct even from firefox-default.
  assert.equal(
    proxyFn({ url: 'https://admin-gw.example.com:8444/pqpn/v1/proxy/status', cookieStoreId: 'firefox-default' }).type,
    'direct',
  );

  // Extension tab with ?ctx=firefox-container-1 resolves to container-1 even though tab cookieStoreId is firefox-default.
  const extSender = {
    url: 'moz-extension://ext/mgmt/mgmt.html?ctx=firefox-container-1',
    tab: { cookieStoreId: 'firefox-default', url: 'moz-extension://ext/mgmt/mgmt.html?ctx=firefox-container-1' },
  };
  const extStatus = await b.send({ type: 'status' }, extSender);
  assert.equal(extStatus.state, 'connected');
  assert.equal(extStatus.profile.id, 'admin-demo');
  assert.equal(extStatus.activeConnections.length, 2);
  const extId = await b.send({ type: 'getIdentity' }, extSender);
  assert.equal(extId.ok, true);
  assert.equal(extId.peerId, 'aa'.repeat(32));

  // Disconnecting default container leaves container-1 connected and proxied.
  const disc = await b.send({ type: 'disconnect', cookieStoreId: 'firefox-default' });
  assert.equal(disc.ok, true);
  assert.equal(
    b.getFirefoxProxyListener()({ url: 'https://example.org/', cookieStoreId: 'firefox-default' }).type,
    'direct',
  );
  assert.equal(
    b.getFirefoxProxyListener()({ url: 'https://example.org/', cookieStoreId: 'firefox-container-1' }).host,
    'admin-gw.example.com',
  );
});
