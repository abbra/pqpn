// Self-contained PQPN browser extension: routes browser traffic directly
// through a PQPN Gateway over HTTPS/2 CONNECT with bearer-token auth,
// optional HTTPS-only enforcement, and Firefox TLS leaf-cert verification.
import { activeProfile, get, loadContextSessions, loadIdentity, loadSession, saveContextSessions, saveIdentity, saveSession, seedDefault } from "./lib/store.js";
import { ENABLED_APPS } from "./lib/features.js";
// Static imports: Chrome service workers forbid dynamic import().
import * as pqpnProtoModule from "./lib/pqpn-proto.js";
import * as pqpnWsModule from "./lib/pqpn-ws.js";
import * as ldapModule from "./lib/ldap.js";
import * as mgmtModule from "./lib/mgmt.js";
import { routeDecision } from "./lib/route.js";

function loadPqpnProto() {
  if (typeof globalThis.generateIdentity === "function") {
    return Promise.resolve({
      SUITE_768: globalThis.SUITE_768,
      fromHex: globalThis.fromHex,
      generateIdentity: globalThis.generateIdentity,
      toHex: globalThis.toHex,
    });
  }
  return pqpnProtoModule;
}

function loadPqpnWs() {
  if (typeof globalThis.PqpnWsClient === "function") {
    return Promise.resolve({ PqpnWsClient: globalThis.PqpnWsClient });
  }
  return pqpnWsModule;
}

function loadLdap() {
  if (typeof globalThis.runLdapSearch === "function") {
    return Promise.resolve({ runLdapSearch: globalThis.runLdapSearch });
  }
  return ldapModule;
}

function loadMgmt() {
  if (typeof globalThis.runMgmtRpc === "function") {
    return Promise.resolve({ runMgmtRpc: globalThis.runMgmtRpc });
  }
  return mgmtModule;
}

const api = globalThis.browser ?? globalThis.chrome;
const isFirefox = typeof api.runtime?.getBrowserInfo === "function";
const DEFAULT_CONTEXT = "firefox-default";
const HTTPS_ONLY_RULE_ID = 1;
const IPA_REFERER_RULE_ID = 2;
const STATUS_PATH = "/pqpn/v1/proxy/status";
const CONNECTED_POLL_MS = 15000;
const DIRECT_PROXY = Object.freeze({ type: "direct" });

const connections = new Map();
let lastBadgeState = null;
let queue = Promise.resolve();
const authAttempts = new Map();

function normalizeContextId(cookieStoreId) {
  if (isFirefox && typeof cookieStoreId === "string" && cookieStoreId) {
    return cookieStoreId;
  }
  return DEFAULT_CONTEXT;
}

function getConn(ctxId = DEFAULT_CONTEXT) {
  const id = normalizeContextId(ctxId);
  let conn = connections.get(id);
  if (!conn) {
    conn = {
      ctxId: id,
      wanted: false,
      profile: null,
      state: "disconnected",
      message: null,
      gatewayPeerId: null,
      lastObservedCertSha256: null,
      cachedGatewayOriginPrefix: null,
      cachedFirefoxProxy: null,
      attempt: 0,
      pollTimer: null,
      generation: 0,
    };
    connections.set(id, conn);
  }
  return conn;
}

function anyWantedHttpsOnly() {
  for (const c of connections.values()) {
    if (c.wanted && c.profile?.httpsOnly !== false) return true;
  }
  return false;
}

function updateBadge(nextState) {
  if (nextState === lastBadgeState) return;
  lastBadgeState = nextState;
  const badgeApi = api.action ?? api.browserAction;
  if (!badgeApi?.setBadgeText) return;
  const spec = {
    connected: { text: "ON", color: "#16a34a" },
    connecting: { text: "…", color: "#d97706" },
    failed: { text: "!", color: "#dc2626" },
    disconnected: { text: "", color: null },
  }[nextState] ?? { text: "", color: null };
  try {
    void badgeApi.setBadgeText({ text: spec.text });
    if (spec.color && badgeApi.setBadgeBackgroundColor) {
      void badgeApi.setBadgeBackgroundColor({ color: spec.color });
    }
  } catch {
    // Ignore badge errors in restricted contexts.
  }
}

function ctxFromUrl(rawUrl) {
  if (typeof rawUrl !== "string") return null;
  if (!rawUrl.startsWith("moz-extension:") && !rawUrl.startsWith("chrome-extension:")) {
    return null;
  }
  try {
    const ctx = new URL(rawUrl).searchParams.get("ctx")?.trim();
    return ctx || null;
  } catch {
    return null;
  }
}

function contextFromTab(tab) {
  return normalizeContextId(ctxFromUrl(tab?.url) ?? tab?.cookieStoreId);
}

function contextFromSender(msg, sender) {
  return normalizeContextId(
    msg?.cookieStoreId ?? ctxFromUrl(sender?.url ?? sender?.tab?.url) ?? sender?.tab?.cookieStoreId,
  );
}

async function syncBadgeForActiveTab(fallbackCtxId = DEFAULT_CONTEXT, activeTabId = null) {
  if (isFirefox) {
    try {
      if (activeTabId !== null && api.tabs?.get) {
        const tab = await api.tabs.get(activeTabId);
        if (tab) {
          updateBadge(getConn(contextFromTab(tab)).state);
          return;
        }
      }
      if (api.tabs?.query) {
        const tabs = await api.tabs.query({ active: true, currentWindow: true });
        if (tabs?.[0]) {
          updateBadge(getConn(contextFromTab(tabs[0])).state);
          return;
        }
      }
    } catch {
      // Fall back to the triggering context below.
    }
  }
  updateBadge(getConn(fallbackCtxId).state);
}

// Serialize storage and proxy mutations, but never block disconnect on a probe.
function run(operation) {
  const result = queue.then(operation);
  queue = result.catch(() => {});
  return result;
}

function bareHost(host) {
  return String(host ?? "").trim().replace(/^\[|\]$/g, "");
}

function urlHost(host) {
  const bare = bareHost(host);
  return bare.includes(":") ? `[${bare}]` : bare;
}

function normalizeSha256(value) {
  if (!value) return null;
  const cleaned = String(value).replace(/[:\s]/g, "").toLowerCase();
  return cleaned || null;
}

function validateProfile(p) {
  const host = bareHost(p?.host);
  if (!host || /[\s/\\?#]/.test(host) || host.includes("://")) {
    throw new Error("Gateway host must be a valid hostname or IP address");
  }
  if (!Number.isInteger(p?.port) || p.port < 1 || p.port > 65535) {
    throw new Error("Gateway port must be between 1 and 65535");
  }
  if (typeof p?.token !== "string" || !p.token.trim()) {
    throw new Error("Gateway access token is required");
  }
  const cert = normalizeSha256(p.tlsCertSha256);
  if (cert && !/^[0-9a-f]{64}$/.test(cert)) {
    throw new Error("TLS cert SHA-256 must be 64 hex characters");
  }
}

function probeUrlFor(p) {
  return `https://${urlHost(p.host)}:${p.port}${STATUS_PATH}`;
}

function isGatewayUrl(rawUrl, p) {
  try {
    const u = new URL(rawUrl);
    const targetHost = bareHost(u.hostname).toLowerCase();
    const gwHost = bareHost(p.host).toLowerCase();
    const effectivePort = u.port ? Number(u.port) : (u.protocol === "https:" ? 443 : 80);
    return targetHost === gwHost && effectivePort === p.port;
  } catch {
    return false;
  }
}

async function syncHttpsOnlyRule(enabled) {
  if (!api.declarativeNetRequest?.updateDynamicRules) return;
  if (enabled) {
    await api.declarativeNetRequest.updateDynamicRules({
      removeRuleIds: [HTTPS_ONLY_RULE_ID],
      addRules: [
        {
          id: HTTPS_ONLY_RULE_ID,
          priority: 1,
          action: { type: "upgradeScheme" },
          condition: {
            urlFilter: "http://",
            resourceTypes: [
              "main_frame",
              "sub_frame",
              "xmlhttprequest",
              "script",
              "image",
              "stylesheet",
              "media",
              "font",
              "other",
            ],
          },
        },
      ],
    });
  } else {
    await api.declarativeNetRequest.updateDynamicRules({
      removeRuleIds: [HTTPS_ONLY_RULE_ID],
    });
  }
}

async function syncIpaRefererRule(serverUrl) {
  if (!api.declarativeNetRequest?.updateDynamicRules) return;
  const raw = String(serverUrl ?? "").trim();
  if (!raw) {
    await api.declarativeNetRequest.updateDynamicRules({
      removeRuleIds: [IPA_REFERER_RULE_ID],
    });
    return;
  }
  const u = new URL(raw);
  if (u.protocol !== "https:") {
    throw new Error("FreeIPA server URL must use https://");
  }
  const origin = u.origin;
  await api.declarativeNetRequest.updateDynamicRules({
    removeRuleIds: [IPA_REFERER_RULE_ID],
    addRules: [
      {
        id: IPA_REFERER_RULE_ID,
        priority: 2,
        action: {
          type: "modifyHeaders",
          requestHeaders: [
            { header: "Referer", operation: "set", value: `${origin}/ipa` },
          ],
        },
        condition: {
          urlFilter: `${origin}/ipa/`,
          resourceTypes: ["xmlhttprequest"],
        },
      },
    ],
  });
}

function syncFirefoxListeners() {
  const active = [...connections.values()].filter((c) => c.wanted && c.cachedFirefoxProxy && c.profile);
  if (active.length === 0) {
    api.proxy?.onRequest?.removeListener?.(handleFirefoxProxyRequest);
    api.webRequest?.onHeadersReceived?.removeListener?.(handleHeadersReceived);
    return;
  }
  if (api.proxy?.onRequest?.addListener) {
    api.proxy.onRequest.removeListener?.(handleFirefoxProxyRequest);
    api.proxy.onRequest.addListener(handleFirefoxProxyRequest, { urls: ["<all_urls>"] });
  }
  if (api.webRequest?.onHeadersReceived && api.webRequest?.getSecurityInfo) {
    const urls = [...new Set(active.map((c) => probeUrlFor(c.profile)))];
    api.webRequest.onHeadersReceived.removeListener?.(handleHeadersReceived);
    api.webRequest.onHeadersReceived.addListener(handleHeadersReceived, { urls });
  }
}

async function setProxy(conn, p) {
  if (isFirefox) {
    const host = bareHost(p.host);
    conn.cachedGatewayOriginPrefix = `https://${urlHost(p.host)}:${p.port}/`;
    conn.cachedFirefoxProxy = {
      type: "https",
      host,
      port: p.port,
      proxyAuthorizationHeader: `Basic ${btoa(`pqpn:${p.token}`)}`,
    };
    syncFirefoxListeners();
    return;
  }
  const host = bareHost(p.host);
  const bypassHost = urlHost(p.host);
  try {
    await api.proxy.settings.set({
      value: {
        mode: "fixed_servers",
        rules: {
          singleProxy: { scheme: "https", host, port: p.port },
          bypassList: [bypassHost],
        },
      },
      scope: "regular",
    });
  } catch {
    const pacScript = `function FindProxyForURL(url, host) { if (shExpMatch(host, ${JSON.stringify(host)})) return "DIRECT"; return "HTTPS ${bypassHost}:${p.port}"; }`;
    await api.proxy.settings.set({
      value: { mode: "pac_script", pacScript },
      scope: "regular",
    });
  }
  const settings = await api.proxy.settings.get({});
  if (settings.levelOfControl !== "controlled_by_this_extension") {
    throw new Error("Browser proxy is controlled by another setting or extension");
  }
}

async function clearProxy(conn) {
  conn.cachedGatewayOriginPrefix = null;
  conn.cachedFirefoxProxy = null;
  if (isFirefox) {
    syncFirefoxListeners();
    return;
  }
  if (api.proxy?.settings?.clear) {
    await api.proxy.settings.clear({ scope: "regular" });
  }
}

function handleAuthRequired(details, callback) {
  if (!details?.isProxy) {
    callback({});
    return;
  }
  const challengerHost = bareHost(details.challenger?.host).toLowerCase();
  const preferred = connections.get(normalizeContextId(details.cookieStoreId));
  const candidates = preferred ? [preferred, ...connections.values()] : [...connections.values()];
  const conn = candidates.find(
    (c) =>
      c.wanted &&
      c.profile &&
      bareHost(c.profile.host).toLowerCase() === challengerHost &&
      details.challenger?.port === c.profile.port,
  );
  if (!conn) {
    callback({});
    return;
  }
  const prior = authAttempts.get(details.requestId) ?? 0;
  if (prior >= 1) {
    authAttempts.delete(details.requestId);
    callback({ cancel: true });
    return;
  }
  if (authAttempts.size > 1024) authAttempts.clear();
  authAttempts.set(details.requestId, prior + 1);
  callback({ authCredentials: { username: "pqpn", password: conn.profile.token } });
}

function handleFirefoxProxyRequest(details) {
  for (const c of connections.values()) {
    if (c.wanted && c.cachedGatewayOriginPrefix && details.url.startsWith(c.cachedGatewayOriginPrefix)) {
      return DIRECT_PROXY;
    }
  }
  const conn = connections.get(normalizeContextId(details.cookieStoreId));
  if (!conn?.wanted || !conn.cachedFirefoxProxy) return DIRECT_PROXY;
  return conn.cachedFirefoxProxy;
}

async function handleHeadersReceived(details) {
  try {
    const info = details.securityInfo
      ?? (api.webRequest?.getSecurityInfo
        ? await api.webRequest.getSecurityInfo(details.requestId, { certificateChain: false })
        : null);
    const fp = normalizeSha256(info?.certificates?.[0]?.fingerprint?.sha256);
    if (!fp) return;
    const isBgFetch = details.tabId === -1;
    for (const conn of connections.values()) {
      if (!conn.wanted || !conn.profile) continue;
      if (!isBgFetch && details.cookieStoreId && conn.ctxId !== normalizeContextId(details.cookieStoreId)) {
        continue;
      }
      if (probeUrlFor(conn.profile) === details.url) {
        conn.lastObservedCertSha256 = fp;
      }
    }
  } catch {
    // Non-TLS or unavailable; poll handles absence safely.
  }
}

// Chromium exposes the server certificate through the webRequest `securityInfo` option, which is
// still behind --enable-features=WebRequestSecurityInfo; without it pinned profiles fail closed in poll().
if (!isFirefox && api.webRequest?.onHeadersReceived) {
  try {
    api.webRequest.onHeadersReceived.addListener(
      handleHeadersReceived,
      { urls: ["https://*/pqpn/v1/proxy/status"] },
      ["securityInfo"],
    );
  } catch {
    // Option not available in this Chromium build.
  }
}

if (!isFirefox && api.webRequest?.onAuthRequired) {
  api.webRequest.onAuthRequired.addListener(
    handleAuthRequired,
    { urls: ["<all_urls>"] },
    ["asyncBlocking"],
  );
  api.webRequest.onCompleted?.addListener(
    (details) => authAttempts.delete(details.requestId),
    { urls: ["<all_urls>"] },
  );
  api.webRequest.onErrorOccurred?.addListener(
    (details) => authAttempts.delete(details.requestId),
    { urls: ["<all_urls>"] },
  );
}

function stopPolling(conn) {
  conn.generation++;
  clearTimeout(conn.pollTimer);
  conn.pollTimer = null;
}

function schedulePoll(conn, ms) {
  clearTimeout(conn.pollTimer);
  const current = conn.generation;
  conn.pollTimer = setTimeout(() => {
    conn.pollTimer = null;
    void poll(conn, current);
  }, ms);
}

async function poll(conn, current) {
  const p = conn.profile;
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 5000);
  conn.lastObservedCertSha256 = null;
  try {
    const response = await fetch(probeUrlFor(p), {
      headers: { Authorization: `Bearer ${p.token}` },
      cache: "no-store",
      redirect: "error",
      signal: controller.signal,
    });
    if (response.status === 401 || response.status === 403) {
      throw new Error("Gateway rejected access token");
    }
    if (!response.ok) {
      throw new Error(`Gateway status probe failed (${response.status})`);
    }
    const data = await response.json();
    if (data?.status !== "ok") {
      throw new Error("Gateway returned an invalid status response");
    }
    const pinned = normalizeSha256(p.tlsCertSha256);
    if (pinned && !conn.lastObservedCertSha256) {
      // Chrome has no API to read the server certificate; never treat an unverifiable pin as met.
      throw new Error("TLS certificate pin cannot be verified in this browser; remove the pin, use Firefox, or start Chrome with --enable-features=WebRequestSecurityInfo");
    }
    if (conn.lastObservedCertSha256) {
      if (pinned && conn.lastObservedCertSha256 !== pinned) {
        throw new Error("TLS certificate mismatch (possible CDN/MITM termination)");
      }
      const advertised = normalizeSha256(data.tls_cert_sha256);
      if (advertised && conn.lastObservedCertSha256 !== advertised) {
        throw new Error("Gateway TLS termination mismatch (possible CDN/MITM)");
      }
    }
    if (!isFirefox && api.proxy?.settings?.get) {
      const settings = await api.proxy.settings.get({});
      if (settings.levelOfControl !== "controlled_by_this_extension") {
        throw new Error("Browser proxy is controlled by another setting or extension");
      }
    }
    if (current !== conn.generation || !conn.wanted) return;
    conn.gatewayPeerId = data.gateway_peer_id ?? null;
    conn.state = "connected";
    conn.message = null;
    conn.attempt = 0;
    await syncBadgeForActiveTab(conn.ctxId);
    schedulePoll(conn, CONNECTED_POLL_MS);
  } catch (err) {
    if (current !== conn.generation || !conn.wanted) return;
    conn.state = "failed";
    conn.message = err instanceof Error ? err.message : String(err);
    await syncBadgeForActiveTab(conn.ctxId);
    schedulePoll(conn, Math.min(2 ** conn.attempt++, 30) * 1000);
  } finally {
    clearTimeout(timeout);
  }
}

async function persistSessions() {
  const map = {};
  for (const [ctxId, c] of connections.entries()) {
    if (c.wanted && c.profile?.id) {
      map[ctxId] = { wanted: true, profileId: c.profile.id };
    }
  }
  if (typeof saveContextSessions === "function") {
    await saveContextSessions(map);
  }
  const def = connections.get(DEFAULT_CONTEXT);
  await saveSession(Boolean(def?.wanted), def?.wanted ? def.profile?.id ?? null : null);
}

async function start(conn, p) {
  stopPolling(conn);
  conn.profile = p;
  conn.wanted = true;
  conn.state = "connecting";
  conn.message = null;
  conn.gatewayPeerId = null;
  conn.attempt = 0;
  await syncBadgeForActiveTab(conn.ctxId);
  // Persist the intent first so a worker restart never mistakes an installed
  // proxy for a disconnected session.
  try {
    validateProfile(p);
    await persistSessions();
    await syncHttpsOnlyRule(anyWantedHttpsOnly());
    await setProxy(conn, p);
    schedulePoll(conn, 0);
  } catch (err) {
    conn.state = "failed";
    conn.message = err instanceof Error ? err.message : String(err);
    await syncBadgeForActiveTab(conn.ctxId);
    throw err;
  }
}

async function resolveProfileForContext(ctxId) {
  const conn = connections.get(normalizeContextId(ctxId));
  if (conn?.profile) return conn.profile;
  if (normalizeContextId(ctxId) === DEFAULT_CONTEXT) {
    return activeProfile();
  }
  return null;
}

async function ensureIdentity(targetProfile = null, ctxId = DEFAULT_CONTEXT) {
  const { SUITE_768, fromHex, generateIdentity, toHex } = await loadPqpnProto();
  const active = targetProfile ?? await resolveProfileForContext(ctxId);
  const custom = active?.clientIdentity;
  if (custom?.pkHex && custom?.skHex && custom?.peerId) {
    return {
      suite: custom.suite ?? SUITE_768,
      sigAlgId: custom.sigAlgId ?? 0x01,
      pk: fromHex(custom.pkHex),
      sk: fromHex(custom.skHex),
      peerId: custom.peerId,
    };
  }
  const saved = await loadIdentity();
  if (saved?.pkHex && saved?.skHex && saved?.peerId) {
    return {
      suite: saved.suite ?? SUITE_768,
      sigAlgId: saved.sigAlgId ?? 0x01,
      pk: fromHex(saved.pkHex),
      sk: fromHex(saved.skHex),
      peerId: saved.peerId,
    };
  }
  const generated = await generateIdentity(SUITE_768);
  await saveIdentity({
    suite: generated.suite,
    sigAlgId: generated.sigAlgId,
    pkHex: toHex(generated.pk),
    skHex: toHex(generated.sk),
    peerId: generated.peerId,
  });
  return generated;
}

async function probePortsViaWs(targetHost, ports, ctxId = DEFAULT_CONTEXT) {
  const p = await resolveProfileForContext(ctxId);
  if (!p) {
    throw new Error(
      normalizeContextId(ctxId) === DEFAULT_CONTEXT
        ? "Not connected; open the PQPN popup and connect to a gateway"
        : "Not connected in this container; open the PQPN popup in this tab to connect",
    );
  }
  const serverPeerId = String(p.serverPeerId ?? "").trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(serverPeerId)) {
    throw new Error("This profile has no Gateway PeerId, which port checks need. Add it in Settings under Advanced security.");
  }
  const identity = await ensureIdentity(p);
  const { PqpnWsClient } = await loadPqpnWs();
  const wsClient = new PqpnWsClient({
    host: bareHost(p.host),
    port: p.port,
    identity,
    serverPeerId,
  });
  try {
    await wsClient.connect();
    const results = [];
    for (const port of ports) {
      results.push(await wsClient.probeTcpPort(targetHost, port));
    }
    return { ok: true, gatewayPeerId: wsClient.gatewayPeerId, results };
  } finally {
    wsClient.close();
  }
}

async function ldapQueryViaWs(msg, ctxId = DEFAULT_CONTEXT) {
  const p = await resolveProfileForContext(ctxId);
  if (!p) {
    throw new Error(
      normalizeContextId(ctxId) === DEFAULT_CONTEXT
        ? "Not connected; open the PQPN popup and connect to a gateway"
        : "Not connected in this container; open the PQPN popup in this tab to connect",
    );
  }
  const serverPeerId = String(p.serverPeerId ?? "").trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(serverPeerId)) {
    throw new Error("This profile has no Gateway PeerId, which LDAP needs. Add it in Settings under Advanced security.");
  }
  const targetHost = bareHost(msg.host);
  const targetPort = Number(msg.port ?? 389);
  if (!targetHost || !Number.isInteger(targetPort) || targetPort < 1 || targetPort > 65535) {
    throw new Error("Enter a valid LDAP host and port");
  }
  const identity = await ensureIdentity(p);
  const [{ PqpnWsClient }, { runLdapSearch }] = await Promise.all([loadPqpnWs(), loadLdap()]);
  const wsClient = new PqpnWsClient({
    host: bareHost(p.host),
    port: p.port,
    identity,
    serverPeerId,
  });
  let stream = null;
  try {
    await wsClient.connect();
    stream = await wsClient.openTcpStream(targetHost, targetPort);
    const result = await runLdapSearch(stream, {
      bindDn: msg.bindDn ?? "",
      password: msg.password ?? "",
      baseDn: msg.baseDn ?? "",
      scope: msg.scope ?? "sub",
      filter: msg.filter ?? "(objectClass=*)",
      attributes: msg.attributes ?? ["*"],
      sizeLimit: Number(msg.sizeLimit ?? 100),
    });
    return { ok: true, gatewayPeerId: wsClient.gatewayPeerId, ...result };
  } finally {
    if (stream) await stream.close().catch(() => {});
    wsClient.close();
  }
}

async function mgmtRpcViaWs(msg, ctxId = DEFAULT_CONTEXT) {
  const p = await resolveProfileForContext(ctxId);
  if (!p) {
    throw new Error(
      normalizeContextId(ctxId) === DEFAULT_CONTEXT
        ? "Not connected; open the PQPN popup and connect to a gateway"
        : "Not connected in this container; open the PQPN popup in this tab to connect",
    );
  }
  const serverPeerId = String(p.serverPeerId ?? "").trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(serverPeerId)) {
    throw new Error("This profile has no Gateway PeerId, which gateway management needs. Add it in Settings under Advanced security.");
  }
  const gateway = { id: p.id, host: bareHost(p.host), port: p.port, peerId: serverPeerId };
  if (msg.expectedGateway && (
    msg.expectedGateway.id !== gateway.id || msg.expectedGateway.host !== gateway.host ||
    msg.expectedGateway.port !== gateway.port || msg.expectedGateway.peerId !== gateway.peerId
  )) {
    throw new Error("Gateway profile changed; refresh before creating an invite");
  }
  const method = String(msg.method ?? "").trim();
  if (!method) throw new Error("Missing management RPC method");
  const identity = await ensureIdentity(p);
  const [{ PqpnWsClient }, { runMgmtRpc }] = await Promise.all([loadPqpnWs(), loadMgmt()]);
  const wsClient = new PqpnWsClient({
    host: bareHost(p.host),
    port: p.port,
    identity,
    serverPeerId,
  });
  let stream = null;
  try {
    await wsClient.connect();
    stream = await wsClient.openTcpStream("@pqpn-mgmt", 0);
    const result = await runMgmtRpc(stream, method, msg.params ?? {});
    return { ok: true, gatewayPeerId: wsClient.gatewayPeerId, gateway, result };
  } finally {
    if (stream) await stream.close().catch(() => {});
    wsClient.close();
  }
}

async function testProfileConnection(p) {
  validateProfile(p);
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 5000);
  try {
    const response = await fetch(probeUrlFor(p), {
      headers: { Authorization: `Bearer ${p.token}` },
      cache: "no-store",
      redirect: "error",
      signal: controller.signal,
    });
    if (response.status === 401 || response.status === 403) {
      throw new Error("Gateway rejected access token");
    }
    if (!response.ok) {
      throw new Error(`Gateway status probe failed (${response.status})`);
    }
    const data = await response.json();
    if (data?.status !== "ok") {
      throw new Error("Gateway returned an invalid status response");
    }
    return {
      ok: true,
      gatewayPeerId: data.gateway_peer_id ?? null,
      tlsCertSha256: data.tls_cert_sha256 ?? null,
      proxyProtocol: Boolean(data.proxy_protocol),
    };
  } finally {
    clearTimeout(timeout);
  }
}

async function resume() {
  await seedDefault();
  const contextSessions = isFirefox && typeof loadContextSessions === "function"
    ? await loadContextSessions()
    : null;
  const hasContextSessions = contextSessions && Object.keys(contextSessions).length > 0;
  if (isFirefox && hasContextSessions) {
    for (const [ctxId, entry] of Object.entries(contextSessions)) {
      if (!entry?.wanted) continue;
      const conn = getConn(ctxId);
      const p = entry.profileId && await get(entry.profileId);
      if (!p) {
        conn.wanted = true;
        conn.state = "failed";
        conn.message = "Connected profile was removed; disconnect or select another profile";
        continue;
      }
      await start(conn, p);
    }
    await syncBadgeForActiveTab(DEFAULT_CONTEXT);
    return;
  }

  const session = await loadSession();
  const conn = getConn(DEFAULT_CONTEXT);
  if (!session) {
    if (!isFirefox && api.proxy?.settings?.get) {
      const settings = await api.proxy.settings.get({});
      if (settings.levelOfControl === "controlled_by_this_extension") {
        conn.wanted = true;
        conn.state = "failed";
        conn.message = "Existing proxy has no local session; disconnect or select a profile";
        updateBadge(conn.state);
      }
    }
    return;
  }
  if (!session.wanted) {
    await syncHttpsOnlyRule(false);
    await clearProxy(conn);
    return;
  }
  const p = session.profileId && await get(session.profileId);
  if (!p) {
    conn.wanted = true;
    conn.state = "failed";
    conn.message = "Connected profile was removed; disconnect or select another profile";
    updateBadge(conn.state);
    return;
  }
  await start(conn, p);
}

// Initialization also runs when Chrome wakes a terminated service worker.
const initialized = run(resume);
initialized.catch((err) => {
  const def = getConn(DEFAULT_CONTEXT);
  def.state = "failed";
  def.message = err instanceof Error ? err.message : String(err);
});

if (isFirefox && api.tabs?.onActivated?.addListener) {
  api.tabs.onActivated.addListener((info) => {
    void syncBadgeForActiveTab(DEFAULT_CONTEXT, info?.tabId ?? null);
  });
}

if (isFirefox && api.tabs?.onUpdated?.addListener) {
  api.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
    if (tab?.active && changeInfo?.url) {
      void syncBadgeForActiveTab(DEFAULT_CONTEXT, tabId);
    }
  });
}

if (isFirefox && api.windows?.onFocusChanged?.addListener) {
  api.windows.onFocusChanged.addListener(() => {
    void syncBadgeForActiveTab(DEFAULT_CONTEXT);
  });
}

function publicProfile(p) {
  if (!p) return null;
  const { token: _token, clientIdentity, ...rest } = p;
  if (clientIdentity?.peerId) {
    rest.clientIdentity = { peerId: clientIdentity.peerId };
  }
  return rest;
}

async function handleMessage(msg, sender = null) {
  const ctxId = contextFromSender(msg, sender);
  const conn = getConn(ctxId);
  switch (msg?.type) {
    case "connect": {
      const p = msg.profileId ? await get(msg.profileId) : await activeProfile();
      if (!p) throw new Error("No such gateway profile; add one in Options");
      await start(conn, p);
      return { ok: true, state: conn.state };
    }
    case "route": {
      // Chrome has one global proxy, so any wanted connection applies; Firefox is per container.
      const c = isFirefox ? conn : [...connections.values()].find((x) => x.wanted && x.profile);
      const applies = c?.wanted && c.profile && c.state === "connected";
      return {
        ok: true,
        ...routeDecision(
          String(msg.url ?? ""),
          applies ? { profile: c.profile, gatewayPrefix: c.cachedGatewayOriginPrefix } : null,
        ),
      };
    }
    case "disconnect": {
      stopPolling(conn);
      conn.wanted = false;
      conn.gatewayPeerId = null;
      conn.profile = null;
      try {
        await persistSessions();
        await syncHttpsOnlyRule(anyWantedHttpsOnly());
        await clearProxy(conn);
      } catch (err) {
        conn.state = "failed";
        conn.message = err instanceof Error ? err.message : String(err);
        await syncBadgeForActiveTab(ctxId);
        throw err;
      }
      authAttempts.clear();
      conn.state = "disconnected";
      conn.message = null;
      await syncBadgeForActiveTab(ctxId);
      return { ok: true, state: conn.state };
    }
    case "profilesChanged": {
      const targets = [];
      if (msg.profileId) {
        if (conn.wanted) targets.push([conn, msg.profileId]);
      } else {
        for (const c of connections.values()) {
          if (c.wanted && c.profile?.id) targets.push([c, c.profile.id]);
        }
      }
      for (const [c, pid] of targets) {
        const p = await get(pid);
        if (!p) {
          stopPolling(c);
          c.state = "failed";
          c.message = "Connected profile was removed; disconnect or select another profile";
          await syncBadgeForActiveTab(c.ctxId);
        } else if (
          msg.profileId ||
          !c.profile ||
          p.host !== c.profile.host ||
          p.port !== c.profile.port ||
          p.token !== c.profile.token ||
          p.tlsCertSha256 !== c.profile.tlsCertSha256 ||
          p.httpsOnly !== c.profile.httpsOnly
        ) {
          await start(c, p);
        } else {
          c.profile = p;
        }
      }
      return { ok: true, state: conn.state };
    }
    case "testProfile":
      return testProfileConnection(msg.profile);
    case "getIdentity": {
      if (
        !ENABLED_APPS.ipa &&
        !ENABLED_APPS.ldap &&
        !ENABLED_APPS.ssh &&
        !ENABLED_APPS.mgmt &&
        !ENABLED_APPS.screenshare
      ) {
        return { ok: false, error: "Native apps are not included in this build" };
      }
      const p = await resolveProfileForContext(ctxId);
      const id = await ensureIdentity(p, ctxId);
      return { ok: true, peerId: id.peerId };
    }
    case "mgmtRpc":
      if (!ENABLED_APPS.mgmt) {
        return { ok: false, error: "Gateway management app is not included in this build" };
      }
      return mgmtRpcViaWs(msg, ctxId);
    case "screenshareList":
      if (!ENABLED_APPS.screenshare) {
        return { ok: false, error: "Screenshare viewer is not included in this build" };
      }
      return mgmtRpcViaWs({ method: "screenshare.list", params: {} }, ctxId);
    case "probeIpaPorts":
      if (!ENABLED_APPS.ipa) {
        return { ok: false, error: "FreeIPA app is not included in this build" };
      }
      return probePortsViaWs(msg.host, msg.ports ?? [443, 636, 389, 88, 22], ctxId);
    case "ldapQuery":
      if (!ENABLED_APPS.ldap) {
        return { ok: false, error: "LDAP app is not included in this build" };
      }
      return ldapQueryViaWs(msg, ctxId);
    case "configureIpaOrigin":
      if (!ENABLED_APPS.ipa) {
        return { ok: false, error: "FreeIPA app is not included in this build" };
      }
      await syncIpaRefererRule(msg.serverUrl);
      return { ok: true };
    case "status":
      return {
        ok: true,
        state: conn.state,
        profile: publicProfile(conn.profile),
        gatewayPeerId: conn.gatewayPeerId,
        traffic: null,
        message: conn.message,
        activeConnections: [...connections.values()]
          .filter((c) => c.wanted)
          .map((c) => ({
            cookieStoreId: c.ctxId,
            state: c.state,
            profileName: c.profile?.name ?? null,
          })),
      };
    default:
      throw new Error(`unknown message type: ${msg?.type}`);
  }
}

api.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  run(() => handleMessage(msg, sender))
    .then(sendResponse)
    .catch((err) => sendResponse({ ok: false, error: err instanceof Error ? err.message : String(err) }));
  return true;
});

if (ENABLED_APPS.ssh) {
  api.runtime.onConnect?.addListener((port) => {
  if (port.name !== "pqpn-ssh") return;
  let wsClient = null;
  let tcpStream = null;

  const cleanup = () => {
    const s = tcpStream;
    const w = wsClient;
    tcpStream = null;
    wsClient = null;
    if (s) void s.close().catch(() => {});
    w?.close();
  };

  port.onDisconnect.addListener(cleanup);

  port.onMessage.addListener(async (msg) => {
    try {
      if (msg?.type === "open") {
        const sshCtxId = normalizeContextId(
          ctxFromUrl(port.sender?.url ?? port.sender?.tab?.url) ?? port.sender?.tab?.cookieStoreId,
        );
        const p = await resolveProfileForContext(sshCtxId);
        if (!p) {
          throw new Error(
            sshCtxId === DEFAULT_CONTEXT
              ? "Not connected; open the PQPN popup and connect to a gateway"
              : "Not connected in this container; open the PQPN popup in this tab to connect",
          );
        }
        const serverPeerId = String(p.serverPeerId ?? "").trim().toLowerCase();
        if (!/^[0-9a-f]{64}$/.test(serverPeerId)) {
          throw new Error("This profile has no Gateway PeerId, which SSH needs. Add it in Settings under Advanced security.");
        }
        const targetHost = bareHost(msg.host);
        const targetPort = Number(msg.port ?? 22);
        if (!targetHost || !Number.isInteger(targetPort) || targetPort < 1 || targetPort > 65535) {
          throw new Error("Enter a valid SSH host and port");
        }
        const identity = await ensureIdentity(p, sshCtxId);
        const { PqpnWsClient } = await loadPqpnWs();
        wsClient = new PqpnWsClient({
          host: bareHost(p.host),
          port: p.port,
          identity,
          serverPeerId,
        });
        await wsClient.connect();
        tcpStream = await wsClient.openTcpStream(targetHost, targetPort);
        tcpStream.setHandlers({
          onData: (chunk) => {
            try {
              port.postMessage({ type: "data", bytes: chunk });
            } catch {
              cleanup();
            }
          },
          onClose: () => {
            try {
              port.postMessage({ type: "close" });
            } catch {
              // Port already closed.
            }
            cleanup();
          },
        });
        port.postMessage({ type: "opened", gatewayPeerId: wsClient.gatewayPeerId });
      } else if (msg?.type === "data" && tcpStream) {
        await tcpStream.send(new Uint8Array(msg.bytes));
      } else if (msg?.type === "close") {
        cleanup();
      }
    } catch (err) {
      try {
        port.postMessage({ type: "error", error: err instanceof Error ? err.message : String(err) });
      } catch {
        // Ignore post errors.
      }
      cleanup();
    }
  });
  });
}

if (ENABLED_APPS.screenshare) {
  api.runtime.onConnect?.addListener((port) => {
  if (port.name !== "pqpn-screenshare") return;
  let wsClient = null;
  let tcpStream = null;

  const cleanup = () => {
    const s = tcpStream;
    const w = wsClient;
    tcpStream = null;
    wsClient = null;
    if (s) void s.close().catch(() => {});
    w?.close();
  };

  port.onDisconnect.addListener(cleanup);

  port.onMessage.addListener(async (msg) => {
    try {
      if (msg?.type === "open") {
        const ssCtxId = normalizeContextId(
          ctxFromUrl(port.sender?.url ?? port.sender?.tab?.url) ?? port.sender?.tab?.cookieStoreId,
        );
        const p = await resolveProfileForContext(ssCtxId);
        if (!p) {
          throw new Error(
            ssCtxId === DEFAULT_CONTEXT
              ? "Not connected; open the PQPN popup and connect to a gateway"
              : "Not connected in this container; open the PQPN popup in this tab to connect",
          );
        }
        const serverPeerId = String(p.serverPeerId ?? "").trim().toLowerCase();
        if (!/^[0-9a-f]{64}$/.test(serverPeerId)) {
          throw new Error(
            "This profile has no Gateway PeerId, which Screenshare needs. Add it in Settings under Advanced security.",
          );
        }
        const identity = await ensureIdentity(p, ssCtxId);
        const [{ toHex }, { PqpnWsClient }, { runMgmtRpc }] = await Promise.all([
          loadPqpnProto(),
          loadPqpnWs(),
          loadMgmt(),
        ]);
        wsClient = new PqpnWsClient({
          host: bareHost(p.host),
          port: p.port,
          identity,
          serverPeerId,
        });
        await wsClient.connect();

        // Call screenshare.start / screenshare.attach on the SAME outer pqpn/v1
        // session so the single-use connect_target token stays bound to this session.
        const mgmtStream = await wsClient.openTcpStream("@pqpn-mgmt", 0);
        let startInfo;
        try {
          if (msg.sessionId) {
            startInfo = await runMgmtRpc(mgmtStream, "screenshare.attach", {
              session_id: String(msg.sessionId),
              takeover: String(Boolean(msg.takeover)),
              shadow: String(Boolean(msg.shadow)),
              view_only: String(Boolean(msg.viewOnly || msg.shadow)),
            });
          } else {
            const targetHost = String(msg.host ?? "").trim();
            if (!targetHost) throw new Error("Select or enter a screenshare host");
            const params = {
              host: targetHost,
              profile: String(msg.profile || "desktop"),
              geometry: String(msg.geometry || "1280x720"),
              view_only: String(Boolean(msg.viewOnly)),
              audio: String(msg.audio !== false),
            };
            startInfo = await runMgmtRpc(mgmtStream, "screenshare.start", params);
          }
        } finally {
          await mgmtStream.close().catch(() => {});
        }

        const connectTarget = String(startInfo?.connect_target ?? "").trim();
        if (!connectTarget) {
          throw new Error("Gateway did not return a screenshare connect target");
        }
        const opened = await wsClient.openTcpStreamChecked(connectTarget, 0);
        tcpStream = opened.stream;
        tcpStream.setHandlers({
          onData: (chunk) => {
            try {
              port.postMessage({ type: "data", bytes: Array.from(chunk) });
            } catch {
              cleanup();
            }
          },
          onClose: () => {
            try {
              port.postMessage({ type: "close" });
            } catch {
              // Port already closed.
            }
            cleanup();
          },
        });
        port.postMessage({
          type: "opened",
          gatewayPeerId: wsClient.gatewayPeerId,
          startInfo,
          buffered: opened.buffered.map((chunk) => Array.from(chunk)),
          identity: {
            suite: identity.suite,
            sigAlgId: identity.sigAlgId,
            pkHex: toHex(identity.pk),
            skHex: toHex(identity.sk),
            peerId: identity.peerId,
          },
        });
      } else if (msg?.type === "data" && tcpStream) {
        const bytes = msg.bytes instanceof Uint8Array ? msg.bytes : new Uint8Array(msg.bytes ?? []);
        await tcpStream.send(bytes);
      } else if (msg?.type === "close") {
        cleanup();
      }
    } catch (err) {
      try {
        port.postMessage({ type: "error", error: err instanceof Error ? err.message : String(err) });
      } catch {
        // Ignore post errors.
      }
      cleanup();
    }
  });
  });
}
