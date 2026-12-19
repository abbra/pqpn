// Pure-JS ASN.1 BER + LDAPv3 client for querying FreeIPA 389-DS over pqpn/v1 TcpOpen.
// Zero dependencies.

const ENC = new TextEncoder();
const DEC = new TextDecoder();

export const LDAP_SCOPE = Object.freeze({
  base: 0,
  one: 1,
  sub: 2,
});

function concat(...parts) {
  let len = 0;
  for (const p of parts) len += p.length;
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

export function berLength(len) {
  if (len < 0x80) return new Uint8Array([len]);
  const bytes = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>>= 8;
  }
  return new Uint8Array([0x80 | bytes.length, ...bytes]);
}

export function berTlv(tag, body) {
  const payload = body instanceof Uint8Array ? body : new Uint8Array(body);
  return concat(new Uint8Array([tag]), berLength(payload.length), payload);
}

export function berInt(n, tag = 0x02) {
  if (n === 0) return berTlv(tag, [0]);
  const bytes = [];
  let v = n;
  while (v > 0) {
    bytes.unshift(v & 0xff);
    v >>>= 8;
  }
  if (bytes[0] & 0x80) bytes.unshift(0);
  return berTlv(tag, bytes);
}

export function berEnum(n) {
  return berInt(n, 0x0a);
}

export function berBool(val) {
  return berTlv(0x01, [val ? 0xff : 0x00]);
}

export function berOctetString(strOrBytes, tag = 0x04) {
  const bytes = typeof strOrBytes === "string" ? ENC.encode(strOrBytes) : strOrBytes;
  return berTlv(tag, bytes);
}

export function berSequence(items, tag = 0x30) {
  return berTlv(tag, concat(...items));
}

export function berDecodeOne(bytes, offset = 0) {
  if (offset + 2 > bytes.length) return null;
  const tag = bytes[offset];
  const lenByte = bytes[offset + 1];
  let len = 0;
  let hdrLen = 2;
  if (lenByte < 0x80) {
    len = lenByte;
  } else {
    const count = lenByte & 0x7f;
    if (count === 0 || count > 4) throw new Error(`Unsupported BER length octets: ${count}`);
    if (offset + 2 + count > bytes.length) return null;
    for (let i = 0; i < count; i++) {
      len = (len << 8) | bytes[offset + 2 + i];
    }
    len = len >>> 0;
    hdrLen = 2 + count;
  }
  if (offset + hdrLen + len > bytes.length) return null;
  return {
    tag,
    value: bytes.slice(offset + hdrLen, offset + hdrLen + len),
    nextOffset: offset + hdrLen + len,
  };
}

export function berDecodeAll(bytes) {
  const out = [];
  let off = 0;
  while (off < bytes.length) {
    const item = berDecodeOne(bytes, off);
    if (!item) throw new Error("Truncated BER element");
    out.push(item);
    off = item.nextOffset;
  }
  return out;
}

export function berReadInt(bytes) {
  let v = 0;
  for (let i = 0; i < bytes.length; i++) {
    v = (v << 8) | bytes[i];
  }
  return v;
}

function unescapeFilterVal(s) {
  return s.replace(/\\([0-9a-fA-F]{2})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)));
}

function parseFilterNode(input, pos) {
  while (pos < input.length && /\s/.test(input[pos])) pos++;
  if (input[pos] !== "(") throw new Error(`Expected '(' at position ${pos}`);
  pos++;
  while (pos < input.length && /\s/.test(input[pos])) pos++;
  const ch = input[pos];
  if (ch === "&" || ch === "|") {
    pos++;
    const children = [];
    while (true) {
      while (pos < input.length && /\s/.test(input[pos])) pos++;
      if (input[pos] === ")") {
        pos++;
        break;
      }
      if (pos >= input.length) throw new Error("Unterminated compound LDAP filter");
      const child = parseFilterNode(input, pos);
      children.push(child.tlv);
      pos = child.pos;
    }
    return { tlv: berSequence(children, ch === "&" ? 0xa0 : 0xa1), pos };
  }
  if (ch === "!") {
    pos++;
    const child = parseFilterNode(input, pos);
    pos = child.pos;
    while (pos < input.length && /\s/.test(input[pos])) pos++;
    if (input[pos] !== ")") throw new Error("Expected ')' after '!' filter");
    return { tlv: berTlv(0xa2, child.tlv), pos: pos + 1 };
  }

  const closeIdx = input.indexOf(")", pos);
  if (closeIdx < 0) throw new Error("Unterminated LDAP filter");
  const expr = input.slice(pos, closeIdx);
  pos = closeIdx + 1;

  for (const [op, tag] of [
    [">=", 0xa5],
    ["<=", 0xa6],
    ["~=", 0xa8],
  ]) {
    const idx = expr.indexOf(op);
    if (idx > 0) {
      const attr = expr.slice(0, idx).trim();
      const val = unescapeFilterVal(expr.slice(idx + op.length));
      return {
        tlv: berSequence([berOctetString(attr), berOctetString(val)], tag),
        pos,
      };
    }
  }

  const eqIdx = expr.indexOf("=");
  if (eqIdx <= 0) throw new Error(`Invalid LDAP filter term: (${expr})`);
  const attr = expr.slice(0, eqIdx).trim();
  const rawVal = expr.slice(eqIdx + 1);
  if (rawVal === "*") {
    return { tlv: berOctetString(attr, 0x87), pos };
  }
  if (rawVal.includes("*")) {
    const parts = rawVal.split("*");
    const subs = [];
    if (parts[0]) subs.push(berOctetString(unescapeFilterVal(parts[0]), 0x80));
    for (let i = 1; i < parts.length - 1; i++) {
      if (parts[i]) subs.push(berOctetString(unescapeFilterVal(parts[i]), 0x81));
    }
    if (parts[parts.length - 1]) {
      subs.push(berOctetString(unescapeFilterVal(parts[parts.length - 1]), 0x82));
    }
    return { tlv: berSequence([berOctetString(attr), berSequence(subs)], 0xa4), pos };
  }
  return {
    tlv: berSequence([berOctetString(attr), berOctetString(unescapeFilterVal(rawVal))], 0xa3),
    pos,
  };
}

export function encodeFilter(filterStr) {
  const trimmed = String(filterStr ?? "(objectClass=*)").trim();
  const { tlv, pos } = parseFilterNode(trimmed, 0);
  if (trimmed.slice(pos).trim().length > 0) {
    throw new Error("Trailing characters in LDAP filter");
  }
  return tlv;
}

export function encodeBindRequest(msgId, dn = "", password = "") {
  const bindOp = berSequence(
    [berInt(3), berOctetString(dn), berOctetString(password, 0x80)],
    0x60,
  );
  return berSequence([berInt(msgId), bindOp]);
}

export function encodeSearchRequest(
  msgId,
  {
    baseDn = "",
    scope = "sub",
    filter = "(objectClass=*)",
    attributes = ["*"],
    sizeLimit = 100,
    timeLimit = 10,
  } = {},
) {
  const scopeNum = typeof scope === "number" ? scope : (LDAP_SCOPE[scope] ?? LDAP_SCOPE.sub);
  const attrList = berSequence((attributes ?? []).map((a) => berOctetString(a)));
  const searchOp = berSequence(
    [
      berOctetString(baseDn),
      berEnum(scopeNum),
      berEnum(0), // neverDerefAliases
      berInt(sizeLimit),
      berInt(timeLimit),
      berBool(false), // typesOnly
      encodeFilter(filter),
      attrList,
    ],
    0x63,
  );
  return berSequence([berInt(msgId), searchOp]);
}

export function encodeUnbindRequest(msgId) {
  return berSequence([berInt(msgId), berTlv(0x42, [])]);
}

export function decodeLdapMessage(tlv) {
  if (tlv.tag !== 0x30) throw new Error("Expected LDAPMessage SEQUENCE");
  const fields = berDecodeAll(tlv.value);
  if (fields.length < 2) throw new Error("Malformed LDAPMessage");
  const messageId = berReadInt(fields[0].value);
  const op = fields[1];

  if (op.tag === 0x61 || op.tag === 0x65) {
    const parts = berDecodeAll(op.value);
    return {
      messageId,
      type: op.tag === 0x61 ? "bindResponse" : "searchResultDone",
      resultCode: berReadInt(parts[0].value),
      matchedDn: DEC.decode(parts[1]?.value ?? new Uint8Array(0)),
      diagnosticMessage: DEC.decode(parts[2]?.value ?? new Uint8Array(0)),
    };
  }

  if (op.tag === 0x64) {
    const parts = berDecodeAll(op.value);
    const dn = DEC.decode(parts[0].value);
    const attrsSeq = berDecodeAll(parts[1].value);
    const attributes = {};
    for (const attrTlv of attrsSeq) {
      const [nameTlv, valsTlv] = berDecodeAll(attrTlv.value);
      const name = DEC.decode(nameTlv.value);
      const vals = berDecodeAll(valsTlv.value).map((v) => DEC.decode(v.value));
      attributes[name] = vals;
    }
    return { messageId, type: "searchResultEntry", dn, attributes };
  }

  return { messageId, type: "other", tag: op.tag };
}

export function entryToLdif(entry) {
  const lines = [`dn: ${entry.dn}`];
  for (const [k, vals] of Object.entries(entry.attributes ?? {})) {
    for (const v of vals) lines.push(`${k}: ${v}`);
  }
  return lines.join("\n");
}

export async function runLdapSearch(
  stream,
  {
    bindDn = "",
    password = "",
    baseDn = "",
    scope = "sub",
    filter = "(objectClass=*)",
    attributes = ["*"],
    sizeLimit = 100,
    timeoutMs = 10000,
  } = {},
) {
  let recvBuf = new Uint8Array(0);
  const msgQueue = [];
  let waiters = [];
  let streamClosed = false;

  const notify = () => {
    while (waiters.length > 0 && (msgQueue.length > 0 || streamClosed)) {
      const w = waiters.shift();
      if (msgQueue.length > 0) w.resolve(msgQueue.shift());
      else w.reject(new Error("LDAP stream closed unexpectedly"));
    }
  };

  stream.setHandlers({
    onData: (chunk) => {
      recvBuf = concat(recvBuf, chunk);
      while (true) {
        const tlv = berDecodeOne(recvBuf, 0);
        if (!tlv) break;
        recvBuf = recvBuf.slice(tlv.nextOffset);
        msgQueue.push(decodeLdapMessage(tlv));
      }
      notify();
    },
    onClose: () => {
      streamClosed = true;
      notify();
    },
  });

  const nextMessage = () =>
    new Promise((resolve, reject) => {
      if (msgQueue.length > 0) {
        resolve(msgQueue.shift());
        return;
      }
      if (streamClosed) {
        reject(new Error("LDAP stream closed unexpectedly"));
        return;
      }
      const timer = setTimeout(() => {
        waiters = waiters.filter((w) => w.resolve !== wrappedResolve);
        reject(new Error("LDAP operation timed out"));
      }, timeoutMs);
      const wrappedResolve = (m) => {
        clearTimeout(timer);
        resolve(m);
      };
      const wrappedReject = (e) => {
        clearTimeout(timer);
        reject(e);
      };
      waiters.push({ resolve: wrappedResolve, reject: wrappedReject });
    });

  await stream.send(encodeBindRequest(1, bindDn, password));
  const bindRes = await nextMessage();
  if (bindRes.type !== "bindResponse" || bindRes.resultCode !== 0) {
    throw new Error(
      `LDAP bind failed (code ${bindRes.resultCode}): ${bindRes.diagnosticMessage || "invalid credentials"}`,
    );
  }

  await stream.send(
    encodeSearchRequest(2, { baseDn, scope, filter, attributes, sizeLimit }),
  );

  const entries = [];
  let done;
  while (true) {
    const msg = await nextMessage();
    if (msg.type === "searchResultEntry") {
      entries.push({ dn: msg.dn, attributes: msg.attributes });
    } else if (msg.type === "searchResultDone") {
      done = msg;
      break;
    }
  }

  await stream.send(encodeUnbindRequest(3)).catch(() => {});
  return {
    entries,
    resultCode: done.resultCode,
    diagnosticMessage: done.diagnosticMessage,
  };
}
