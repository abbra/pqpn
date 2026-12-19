import test from 'node:test';
import assert from 'node:assert/strict';
import {
  berDecodeAll,
  berDecodeOne,
  berInt,
  berLength,
  berOctetString,
  berReadInt,
  berSequence,
  berTlv,
  decodeLdapMessage,
  encodeBindRequest,
  encodeFilter,
  encodeSearchRequest,
  entryToLdif,
  runLdapSearch,
} from '../lib/ldap.js';

test('BER length and integer encode/decode round-trip across partial buffers', () => {
  assert.deepEqual([...berLength(5)], [5]);
  assert.deepEqual([...berLength(200)], [0x81, 200]);
  assert.deepEqual([...berLength(300)], [0x82, 0x01, 0x2c]);

  const seq = berSequence([berInt(1), berOctetString('x'.repeat(200))]);
  assert.equal(berDecodeOne(seq.slice(0, 10), 0), null);
  const decoded = berDecodeOne(seq, 0);
  assert.equal(decoded.nextOffset, seq.length);
  const items = berDecodeAll(decoded.value);
  assert.equal(berReadInt(items[0].value), 1);
  assert.equal(items[1].value.length, 200);
});

test('encodeFilter handles presence, equality, substring, comparison, and compound filters', () => {
  assert.equal(encodeFilter('(objectClass=*)')[0], 0x87);
  assert.equal(encodeFilter('(uid=alice)')[0], 0xa3);
  assert.equal(encodeFilter('(cn=ali*ce*)')[0], 0xa4);
  assert.equal(encodeFilter('(uidNumber>=1000)')[0], 0xa5);
  assert.equal(encodeFilter('(uidNumber<=2000)')[0], 0xa6);
  assert.equal(encodeFilter('(&(objectClass=person)(|(uid=alice)(!(nsAccountLock=TRUE))))')[0], 0xa0);
  assert.throws(() => encodeFilter('(broken'), /Unterminated/);
});

test('runLdapSearch performs Bind, fragmented SearchResultEntry, SearchResultDone, and Unbind', async () => {
  const sent = [];
  let handlers = null;
  const fakeStream = {
    setHandlers(h) {
      handlers = h;
    },
    async send(bytes) {
      sent.push(bytes);
      const msg = berDecodeOne(bytes, 0);
      const [idTlv, opTlv] = berDecodeAll(msg.value);
      const msgId = berReadInt(idTlv.value);
      if (opTlv.tag === 0x60) {
        // BindResponse success
        const bindResp = berSequence([berInt(msgId), berSequence([berInt(0, 0x0a), berOctetString(''), berOctetString('')], 0x61)]);
        handlers.onData(bindResp);
      } else if (opTlv.tag === 0x63) {
        // SearchResultEntry + SearchResultDone split across two TCP chunks
        const entry = berSequence([
          berInt(msgId),
          berSequence(
            [
              berOctetString('uid=alice,cn=users,cn=accounts,dc=ipa,dc=test'),
              berSequence([
                berSequence([berOctetString('uid'), berSequence([berOctetString('alice')], 0x31)]),
                berSequence([berOctetString('cn'), berSequence([berOctetString('Alice User')], 0x31)]),
              ]),
            ],
            0x64,
          ),
        ]);
        const done = berSequence([berInt(msgId), berSequence([berInt(0, 0x0a), berOctetString(''), berOctetString('')], 0x65)]);
        const combined = new Uint8Array(entry.length + done.length);
        combined.set(entry, 0);
        combined.set(done, entry.length);
        const split = Math.floor(combined.length / 2);
        handlers.onData(combined.slice(0, split));
        handlers.onData(combined.slice(split));
      }
    },
    async close() {},
  };

  const res = await runLdapSearch(fakeStream, {
    bindDn: 'uid=admin,cn=users,cn=accounts,dc=ipa,dc=test',
    password: 'secret',
    baseDn: 'dc=ipa,dc=test',
    scope: 'sub',
    filter: '(uid=alice)',
    attributes: ['uid', 'cn'],
  });

  assert.equal(res.resultCode, 0);
  assert.equal(res.entries.length, 1);
  assert.equal(res.entries[0].dn, 'uid=alice,cn=users,cn=accounts,dc=ipa,dc=test');
  assert.deepEqual(res.entries[0].attributes.uid, ['alice']);
  assert.equal(sent.length, 3); // Bind, Search, Unbind

  const ldif = entryToLdif(res.entries[0]);
  assert.match(ldif, /^dn: uid=alice,cn=users,cn=accounts,dc=ipa,dc=test/m);
  assert.match(ldif, /^uid: alice$/m);

  // Also test decodeLdapMessage directly on BindResponse
  const decodedBind = decodeLdapMessage(
    berDecodeOne(berSequence([berInt(1), berTlv(0x61, [0x0a, 1, 0, 0x04, 0, 0x04, 0])]), 0),
  );
  assert.equal(decodedBind.type, 'bindResponse');
  assert.equal(decodedBind.resultCode, 0);
});
