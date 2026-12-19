// Self-contained PQPN browser extension: routes browser traffic directly
// through a PQPN Gateway over HTTPS/2 CONNECT with bearer-token auth,
// optional HTTPS-only enforcement, and Firefox TLS leaf-cert verification.
import { activeProfile, get, loadIdentity, loadSession, saveIdentity, saveSession, seedDefault } from "./lib/store.js";
import { ENABLED_APPS } from "./lib/features.js";

let pqpnProtoPromise = null;
function loadPqpnProto() {
  if (typeof globalThis.generateIdentity === "function") {
    return Promise.resolve({
      SUITE_768: globalThis.SUITE_768,
      fromHex: globalThis.fromHex,
      generateIdentity: globalThis.generateIdentity,
      toHex: globalThis.toHex,
    });
  }
  return (pqpnProtoPromise ??= import("./lib/pqpn-proto.js"));
}

let pqpnWsPromise = null;
function loadPqpnWs() {
  if (typeof globalThis.PqpnWsClient === "function") {
    return Promise.resolve({ PqpnWsClient: globalThis.PqpnWsClient });
  }
  return (pqpnWsPromise ??= import("./lib/pqpn-ws.js"));
}

let ldapPromise = null;
function loadLdap() {
  if (typeof globalThis.runLdapSearch === "function") {
    return Promise.resolve({ runLdapSearch: globalThis.runLdapSearch });
  }
  return (ldapPromise ??= import("./lib/ldap.js"));
}

const api = globalThis.browser ?? globalThis.chrome;
const isFirefox = typeof api.runtime?.getBrowserInfo === "function";
const HTTPS_ONLY_RULE_ID = 1;
const IPA_REFERER_RULE_ID = 2;
const STATUS_PATH = "/pqpn/v1/proxy/status";
const CONNECTED_POLL_MS = 15000;
const DIRECT_PROXY = Object.freeze({ type: "direct" });

let wanted = false;
let profile = null;
let state = "disconnected";
let message = null;
let gatewayPeerId = null;
let lastObservedCertSha256 = null;
let lastBadgeState = null;
let cachedGatewayOriginPrefix = null;
let cachedFirefoxProxy = null;
let attempt = 0;
let pollTimer = null;
let generation = 0;
let queue = Promise.resolve();
const authAttempts = new Map();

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

async function setProxy(p) {
  if (isFirefox) {
    const host = bareHost(p.host);
    cachedGatewayOriginPrefix = `https://${urlHost(p.host)}:${p.port}/`;
    cachedFirefoxProxy = {
      type: "https",
      host,
      port: p.port,
      proxyAuthorizationHeader: `Basic ${btoa(`pqpn:${p.token}`)}`,
    };
    if (api.proxy?.onRequest?.addListener) {
      api.proxy.onRequest.removeListener?.(handleFirefoxProxyRequest);
      api.proxy.onRequest.addListener(handleFirefoxProxyRequest, { urls: ["<all_urls>"] });
    }
    if (api.webRequest?.onHeadersReceived && api.webRequest?.getSecurityInfo) {
      api.webRequest.onHeadersReceived.removeListener?.(handleHeadersReceived);
      api.webRequest.onHeadersReceived.addListener(handleHeadersReceived, {
        urls: [probeUrlFor(p)],
      });
    }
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

async function clearProxy() {
  cachedGatewayOriginPrefix = null;
  cachedFirefoxProxy = null;
  if (isFirefox) {
    api.proxy?.onRequest?.removeListener?.(handleFirefoxProxyRequest);
    api.webRequest?.onHeadersReceived?.removeListener?.(handleHeadersReceived);
    return;
  }
  if (api.proxy?.settings?.clear) {
    await api.proxy.settings.clear({ scope: "regular" });
  }
}

function handleAuthRequired(details, callback) {
  if (!details?.isProxy || !wanted || !profile) {
    callback({});
    return;
  }
  const challengerHost = bareHost(details.challenger?.host).toLowerCase();
  const profileHost = bareHost(profile.host).toLowerCase();
  if (challengerHost !== profileHost || details.challenger?.port !== profile.port) {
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
  callback({ authCredentials: { username: "pqpn", password: profile.token } });
}

function handleFirefoxProxyRequest(details) {
  if (!wanted || !cachedFirefoxProxy) return DIRECT_PROXY;
  if (details.url.startsWith(cachedGatewayOriginPrefix)) return DIRECT_PROXY;
  return cachedFirefoxProxy;
}

async function handleHeadersReceived(details) {
  if (!wanted || !profile || !api.webRequest?.getSecurityInfo) return;
  try {
    const info = await api.webRequest.getSecurityInfo(details.requestId, { certificateChain: false });
    const fp = normalizeSha256(info?.certificates?.[0]?.fingerprint?.sha256);
    if (fp) lastObservedCertSha256 = fp;
  } catch {
    // Non-TLS or unavailable; poll handles absence safely.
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

function stopPolling() {
  generation++;
  clearTimeout(pollTimer);
  pollTimer = null;
}

function schedulePoll(ms) {
  clearTimeout(pollTimer);
  const current = generation;
  pollTimer = setTimeout(() => {
    pollTimer = null;
    void poll(current);
  }, ms);
}

async function poll(current) {
  const p = profile;
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 5000);
  lastObservedCertSha256 = null;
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
    if (lastObservedCertSha256) {
      const pinned = normalizeSha256(p.tlsCertSha256);
      if (pinned && lastObservedCertSha256 !== pinned) {
        throw new Error("TLS certificate mismatch (possible CDN/MITM termination)");
      }
      const advertised = normalizeSha256(data.tls_cert_sha256);
      if (advertised && lastObservedCertSha256 !== advertised) {
        throw new Error("Gateway TLS termination mismatch (possible CDN/MITM)");
      }
    }
    if (!isFirefox && api.proxy?.settings?.get) {
      const settings = await api.proxy.settings.get({});
      if (settings.levelOfControl !== "controlled_by_this_extension") {
        throw new Error("Browser proxy is controlled by another setting or extension");
      }
    }
    if (current !== generation || !wanted) return;
    gatewayPeerId = data.gateway_peer_id ?? null;
    state = "connected";
    message = null;
    attempt = 0;
    updateBadge(state);
    schedulePoll(CONNECTED_POLL_MS);
  } catch (err) {
    if (current !== generation || !wanted) return;
    state = "failed";
    message = err instanceof Error ? err.message : String(err);
    updateBadge(state);
    schedulePoll(Math.min(2 ** attempt++, 30) * 1000);
  } finally {
    clearTimeout(timeout);
  }
}

async function start(p) {
  stopPolling();
  profile = p;
  wanted = true;
  state = "connecting";
  message = null;
  gatewayPeerId = null;
  attempt = 0;
  updateBadge(state);
  // Persist the intent first so a worker restart never mistakes an installed
  // proxy for a disconnected session.
  try {
    validateProfile(p);
    await saveSession(true, p.id);
    await syncHttpsOnlyRule(p.httpsOnly !== false);
    await setProxy(p);
    schedulePoll(0);
  } catch (err) {
    state = "failed";
    message = err instanceof Error ? err.message : String(err);
    updateBadge(state);
    throw err;
  }
}

async function ensureIdentity() {
  const { SUITE_768, fromHex, generateIdentity, toHex } = await loadPqpnProto();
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

async function probePortsViaWs(targetHost, ports) {
  const p = profile ?? await activeProfile();
  if (!p) throw new Error("No active gateway profile");
  const serverPeerId = String(p.serverPeerId ?? "").trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(serverPeerId)) {
    throw new Error("Configure Gateway PeerId (64 hex chars) in Options to use PQPN WebSocket diagnostics");
  }
  const identity = await ensureIdentity();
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

async function ldapQueryViaWs(msg) {
  const p = profile ?? await activeProfile();
  if (!p) throw new Error("No active gateway profile");
  const serverPeerId = String(p.serverPeerId ?? "").trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(serverPeerId)) {
    throw new Error("Configure Gateway PeerId (64 hex chars) in Options to use LDAP over /pqpn/v1/ws");
  }
  const targetHost = bareHost(msg.host);
  const targetPort = Number(msg.port ?? 389);
  if (!targetHost || !Number.isInteger(targetPort) || targetPort < 1 || targetPort > 65535) {
    throw new Error("Enter a valid LDAP host and port");
  }
  const identity = await ensureIdentity();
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
  const session = await loadSession();
  if (!session) {
    if (!isFirefox && api.proxy?.settings?.get) {
      const settings = await api.proxy.settings.get({});
      if (settings.levelOfControl === "controlled_by_this_extension") {
        wanted = true;
        state = "failed";
        message = "Existing proxy has no local session; disconnect or select a profile";
        updateBadge(state);
      }
    }
    return;
  }
  if (!session.wanted) {
    await syncHttpsOnlyRule(false);
    await clearProxy();
    return;
  }
  const p = session.profileId && await get(session.profileId);
  if (!p) {
    wanted = true;
    state = "failed";
    message = "Connected profile was removed; disconnect or select another profile";
    updateBadge(state);
    return;
  }
  await start(p);
}

// Initialization also runs when Chrome wakes a terminated service worker.
const initialized = run(resume);
initialized.catch((err) => {
  state = "failed";
  message = err instanceof Error ? err.message : String(err);
});

function publicProfile(p) {
  if (!p) return null;
  const { token: _token, ...rest } = p;
  return rest;
}

async function handleMessage(msg) {
  switch (msg?.type) {
    case "connect": {
      const p = msg.profileId ? await get(msg.profileId) : await activeProfile();
      if (!p) throw new Error("No such gateway profile; add one in Options");
      await start(p);
      return { ok: true, state };
    }
    case "disconnect": {
      stopPolling();
      try {
        await saveSession(false, null);
        await syncHttpsOnlyRule(false);
        await clearProxy();
      } catch (err) {
        state = "failed";
        message = err instanceof Error ? err.message : String(err);
        updateBadge(state);
        throw err;
      }
      wanted = false;
      gatewayPeerId = null;
      authAttempts.clear();
      state = "disconnected";
      message = null;
      updateBadge(state);
      return { ok: true, state };
    }
    case "profilesChanged": {
      if (!wanted) return { ok: true, state };
      const p = msg.profileId ? await get(msg.profileId) : profile && await get(profile.id);
      if (!p) {
        stopPolling();
        state = "failed";
        message = "Connected profile was removed; disconnect or select another profile";
        updateBadge(state);
      } else if (
        msg.profileId ||
        !profile ||
        p.host !== profile.host ||
        p.port !== profile.port ||
        p.token !== profile.token ||
        p.tlsCertSha256 !== profile.tlsCertSha256 ||
        p.httpsOnly !== profile.httpsOnly
      ) {
        await start(p);
      } else {
        profile = p;
      }
      return { ok: true, state };
    }
    case "testProfile":
      return testProfileConnection(msg.profile);
    case "getIdentity": {
      if (!ENABLED_APPS.ipa && !ENABLED_APPS.ldap && !ENABLED_APPS.ssh) {
        return { ok: false, error: "Native apps are not included in this build" };
      }
      const id = await ensureIdentity();
      return { ok: true, peerId: id.peerId };
    }
    case "probeIpaPorts":
      if (!ENABLED_APPS.ipa) {
        return { ok: false, error: "FreeIPA app is not included in this build" };
      }
      return probePortsViaWs(msg.host, msg.ports ?? [443, 636, 389, 88, 22]);
    case "ldapQuery":
      if (!ENABLED_APPS.ldap) {
        return { ok: false, error: "LDAP app is not included in this build" };
      }
      return ldapQueryViaWs(msg);
    case "configureIpaOrigin":
      if (!ENABLED_APPS.ipa) {
        return { ok: false, error: "FreeIPA app is not included in this build" };
      }
      await syncIpaRefererRule(msg.serverUrl);
      return { ok: true };
    case "status":
      return { ok: true, state, profile: publicProfile(profile), gatewayPeerId, traffic: null, message };
    default:
      throw new Error(`unknown message type: ${msg?.type}`);
  }
}

api.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  run(() => handleMessage(msg))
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
        const p = profile ?? await activeProfile();
        if (!p) throw new Error("No active gateway profile");
        const serverPeerId = String(p.serverPeerId ?? "").trim().toLowerCase();
        if (!/^[0-9a-f]{64}$/.test(serverPeerId)) {
          throw new Error("Configure Gateway PeerId (64 hex chars) in Options to use SSH over /pqpn/v1/ws");
        }
        const targetHost = bareHost(msg.host);
        const targetPort = Number(msg.port ?? 22);
        if (!targetHost || !Number.isInteger(targetPort) || targetPort < 1 || targetPort > 65535) {
          throw new Error("Enter a valid SSH host and port");
        }
        const identity = await ensureIdentity();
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
