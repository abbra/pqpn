import test from 'node:test';
import assert from 'node:assert/strict';

test('an administrator creates and displays a gateway-bound one-time device invite', async () => {
  const peerId = 'ab'.repeat(32);
  const gateway = { id: 'container-profile', host: 'vpn.example.com', port: 8444, peerId };
  const calls = [];
  const nodes = Object.fromEntries(['role-pill', 'refresh-btn', 'gw-label', 'my-peer-chip',
    'mgmt-error', 'open-options'].map((id) => [id, { textContent: '', hidden: false }]));
  const submit = { disabled: false };
  const form = {
    elements: { label: { value: 'tablet' }, ttl: { value: '5' }, ca: { value: '' } },
    querySelector: () => submit,
  };
  const qr = { innerHTML: '', firstElementChild: { style: {} } };
  const copy = {};
  let waiting = [{ peer_id: 'ef'.repeat(32), label: '<b>phone</b>', requested_unix: 1 }];
  const approve = { dataset: { index: '0', method: 'enrollments.approve' } };
  const panel = {
    innerHTML: '',
    querySelectorAll(selector) {
      return selector === '.enroll-btn' && this.innerHTML.includes('enroll-btn') ? [approve] : [];
    },
  };
  nodes['tab-panel'] = panel;
  const tabs = ['overview', 'invites'].map((tab) => ({
    dataset: { tab }, classList: { toggle() {} },
  }));
  globalThis.document = {
    getElementById(id) {
      if (id === 'invite-form') return panel.innerHTML.includes('id="invite-form"') ? form : null;
      if (id === 'invite-qr') return qr;
      if (id === 'copy-invite-btn') return copy;
      return nodes[id] ?? null;
    },
    querySelectorAll(selector) { return selector === '.tab-btn' ? tabs : []; },
  };
  globalThis.browser = { runtime: { async sendMessage(msg) {
    if (msg.type === 'getIdentity') return { ok: true, peerId: 'cd'.repeat(32) };
    calls.push(msg);
    const result = {
      'gateway.info': { role: 'admin', peer_id: peerId },
      'router.status': {}, 'sessions.list': {}, 'peers.list': {}, 'browser_tokens.list': {},
      'invites.list': { enabled: true, count: 0, invites: [] },
      'invites.create': { token: '0123456789abcdef0123456789abcdef' },
      'enrollments.list': { enrollments: waiting },
      'invites.history': { events: [{ unix: 1, event: 'pending', label: '<b>phone</b>' }] },
      'enrollments.approve': { approved: true },
    }[msg.method];
    return { ok: true, gatewayPeerId: peerId, gateway, result };
  } } };
  await import('../mgmt/mgmt.js');
  await new Promise(setImmediate);
  tabs[1].onclick();
  await form.onsubmit({ preventDefault() {} });
  const create = calls.find((call) => call.method === 'invites.create');
  assert.deepEqual(create.expectedGateway, gateway);
  assert.deepEqual(create.params, { label: 'tablet', ttl_secs: '300' });
  assert.match(panel.innerHTML, /pqpn:\/\/join\?server=vpn\.example\.com:8444/);
  assert.match(panel.innerHTML, /token=0123456789abcdef0123456789abcdef/);
  tabs[0].onclick();
  tabs[1].onclick();
  assert.doesNotMatch(panel.innerHTML, /0123456789abcdef0123456789abcdef/);

  assert.equal(tabs[1].textContent, 'Connect another device (1 waiting)');
  assert.match(panel.innerHTML, /Device asked to join/);
  assert.doesNotMatch(panel.innerHTML, /<b>phone/);
  let asked = '';
  globalThis.confirm = (text) => { asked = text; return false; };
  approve.onclick();
  assert.match(asked, /(ef){32}/);
  assert.ok(!calls.some((call) => call.method === 'enrollments.approve'));
  globalThis.confirm = () => true;
  waiting = [];
  approve.onclick();
  await new Promise(setImmediate);
  await new Promise(setImmediate);
  const approved = calls.find((call) => call.method === 'enrollments.approve');
  assert.deepEqual(approved.params, { peer_id: 'ef'.repeat(32) });
  assert.deepEqual(approved.expectedGateway, gateway);
  assert.equal(tabs[1].textContent, 'Connect another device');
  assert.doesNotMatch(panel.innerHTML, /Waiting for approval/);
});
