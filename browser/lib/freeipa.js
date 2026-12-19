// FreeIPA JSON-RPC client for the extension-native FreeIPA management console.
// Zero dependencies; uses browser fetch() with credentials: "include".

const IPA_API_VERSION = "2.251";

export function normalizeIpaUrl(raw) {
  const trimmed = String(raw ?? "").trim();
  if (!trimmed) throw new Error("FreeIPA server URL is required");
  let url;
  try {
    url = new URL(trimmed);
  } catch {
    throw new Error("FreeIPA server URL must be a valid https:// URL");
  }
  if (url.protocol !== "https:") {
    throw new Error("FreeIPA server URL must use https://");
  }
  return url.origin;
}

export class FreeIpaError extends Error {
  constructor(message, { code = null, name = null, status = null } = {}) {
    super(message);
    this.code = code;
    this.name = name || "FreeIpaError";
    this.status = status;
  }
}

export class FreeIpaClient {
  constructor(serverUrl, { fetchImpl = null } = {}) {
    this.origin = normalizeIpaUrl(serverUrl);
    this.fetch = fetchImpl
      ? (url, init) => fetchImpl(url, init)
      : (url, init) => globalThis.fetch(url, init);
    this.nextId = 1;
  }

  async login(username, password) {
    const user = String(username ?? "").trim();
    const pass = String(password ?? "");
    if (!user || !pass) {
      throw new FreeIpaError("Username and password are required");
    }
    const body = new URLSearchParams({ user, password: pass }).toString();
    const res = await this.fetch(`${this.origin}/ipa/session/login_password`, {
      method: "POST",
      credentials: "include",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Accept: "text/plain",
      },
      body,
    });
    if (res.status === 401 || res.status === 403) {
      throw new FreeIpaError("Invalid FreeIPA username or password", {
        status: res.status,
        name: "Unauthorized",
      });
    }
    if (!res.ok) {
      throw new FreeIpaError(`FreeIPA login failed (HTTP ${res.status})`, {
        status: res.status,
      });
    }
  }

  async call(method, args = [], options = {}) {
    const payload = {
      id: this.nextId++,
      method,
      params: [args, { version: IPA_API_VERSION, ...options }],
    };
    const res = await this.fetch(`${this.origin}/ipa/session/json`, {
      method: "POST",
      credentials: "include",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body: JSON.stringify(payload),
    });
    if (res.status === 401) {
      throw new FreeIpaError("FreeIPA session expired; sign in again", {
        status: 401,
        name: "SessionExpired",
      });
    }
    if (!res.ok) {
      throw new FreeIpaError(`FreeIPA RPC failed (HTTP ${res.status})`, {
        status: res.status,
      });
    }
    const data = await res.json();
    if (data?.error) {
      throw new FreeIpaError(data.error.message || "FreeIPA RPC error", {
        code: data.error.code ?? null,
        name: data.error.name ?? null,
      });
    }
    return data?.result ?? null;
  }

  async logout() {
    try {
      await this.call("session_logout");
    } catch {
      // Ignore logout errors if session already expired.
    }
  }

  ping() {
    return this.call("ping");
  }

  serverFind() {
    return this.call("server_find", [""], { all: true });
  }

  topologySegmentFind() {
    return this.call("topologysegment_find", ["domain"], { all: true });
  }

  caFind() {
    return this.call("ca_find", [""], { all: true });
  }

  userFind(criteria = "") {
    return this.call("user_find", [criteria], { sizelimit: 100 });
  }

  userShow(uid) {
    return this.call("user_show", [uid], { all: true });
  }

  userAdd({ uid, givenname, sn, mail = "" }) {
    const opts = { givenname, sn };
    if (mail) opts.mail = mail;
    return this.call("user_add", [uid], opts);
  }

  userEnable(uid) {
    return this.call("user_enable", [uid]);
  }

  userDisable(uid) {
    return this.call("user_disable", [uid]);
  }

  hostFind(criteria = "") {
    return this.call("host_find", [criteria], { sizelimit: 100 });
  }

  hostAdd(fqdn, { description = "", random = false } = {}) {
    const opts = { force: true };
    if (description) opts.description = description;
    if (random) opts.random = true;
    return this.call("host_add", [fqdn], opts);
  }

  hostDel(fqdn) {
    return this.call("host_del", [fqdn]);
  }

  groupFind(criteria = "") {
    return this.call("group_find", [criteria], { sizelimit: 100 });
  }

  hbacRuleFind(criteria = "") {
    return this.call("hbacrule_find", [criteria], { sizelimit: 100 });
  }

  dnsZoneFind(criteria = "") {
    return this.call("dnszone_find", [criteria], { sizelimit: 100 });
  }
}
