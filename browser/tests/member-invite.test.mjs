import test from 'node:test';
import assert from 'node:assert/strict';

test('a member sees only the invite action and calls only methods the gateway allows', async () => {
  const peerId = 'ab'.repeat(32);
  const gateway = { id: 'p', host: 'vpn.example.com', port: 8444, peerId };
  const calls = [];
  const nodes = Object.fromEntries(['role-pill', 'refresh-btn', 'gw-label', 'my-peer-chip',
    'mgmt-error', 'open-options'].map((id) => [id, { textContent: '', hidden: false }]));
  const submit = { disabled: false };
  const form = {
    elements: { label: { value: 'phone' }, ttl: { value: '30' }, ca: { value: '' } },
    querySelector: () => submit,
  };
  const panel = { innerHTML: '', querySelectorAll: () => [] };
  nodes['tab-panel'] = panel;
  const tabs = ['overview', 'invites'].map((tab) => ({
    dataset: { tab }, hidden: false, classList: { toggle() {} },
  }));
  globalThis.document = {
    getElementById(id) {
      if (id === 'invite-form') return panel.innerHTML.includes('id="invite-form"') ? form : null;
      if (id === 'invite-qr') return { innerHTML: '', firstElementChild: { style: {} } };
      if (id === 'copy-invite-btn') return {};
      return nodes[id] ?? null;
    },
    querySelectorAll(selector) { return selector === '.tab-btn' ? tabs : []; },
  };
  globalThis.browser = { runtime: { async sendMessage(msg) {
    if (msg.type === 'getIdentity') return { ok: true, peerId: 'cd'.repeat(32) };
    calls.push(msg.method);
    if (!['gateway.info', 'invites.create'].includes(msg.method)) {
      return { ok: false, error: 'forbidden: member role may only create invites' };
    }
    const result = {
      'gateway.info': { role: 'member', peer_id: peerId },
      'invites.create': { token: '0123456789abcdef0123456789abcdef' },
    }[msg.method];
    return { ok: true, gatewayPeerId: peerId, gateway, result };
  } } };
  await import('../mgmt/mgmt.js');
  await new Promise(setImmediate);
  assert.equal(tabs[0].hidden, true);
  assert.equal(tabs[1].hidden, false);
  assert.match(panel.innerHTML, /id="invite-form"/);
  await form.onsubmit({ preventDefault() {} });
  assert.match(panel.innerHTML, /token=0123456789abcdef0123456789abcdef/);
  assert.deepEqual([...new Set(calls)].sort(), ['gateway.info', 'invites.create']);
});
