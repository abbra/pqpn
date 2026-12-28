// Gateway profile storage for the PQPN browser extension.
// Profiles are stored in storage.local only so bearer tokens never leave the device.

const api = globalThis.browser ?? globalThis.chrome;

const KEY = "pqpn-profiles";
const SESSION_KEY = "pqpn-session";
const SESSIONS_KEY = "pqpn-sessions";
const IDENTITY_KEY = "pqpn-identity";
const SSH_KEY = "pqpn-ssh-key";
const SCREENSHARE_KNOWN_HOSTS_KEY = "pqpn-screenshare-known-hosts";
const SCREENSHARE_SEALS_KEY = "pqpn-screenshare-seals";

function storageArea() {
  if (!api.storage?.local) {
    throw new Error("no extension local storage area available");
  }
  return api.storage.local;
}

async function readAll() {
  const data = await storageArea().get(KEY);
  return data[KEY] ?? [];
}

async function writeAll(profiles) {
  await storageArea().set({ [KEY]: profiles });
}

/** All saved profiles. */
export async function list() {
  return readAll();
}

/** One profile by id, or undefined. */
export async function get(id) {
  return (await readAll()).find((p) => p.id === id);
}

/** Insert or update a profile. Only one profile may be active. */
export async function save(profile) {
  const profiles = await readAll();
  const idx = profiles.findIndex((p) => p.id === profile.id);
  if (idx >= 0) profiles[idx] = { ...profiles[idx], ...profile };
  else profiles.push(profile);
  if (profile.active) {
    for (const p of profiles) {
      if (p.id !== profile.id) p.active = false;
    }
  }
  await writeAll(profiles);
  return profile;
}

/** Remove a profile. */
export async function remove(id) {
  const profiles = (await readAll()).filter((p) => p.id !== id);
  await writeAll(profiles);
}

/** Mark one profile active and clear the flag on all others. */
export async function setActive(id) {
  const profiles = await readAll();
  let found = false;
  for (const p of profiles) {
    p.active = p.id === id;
    if (p.id === id) found = true;
  }
  if (!found) throw new Error(`no such profile: ${id}`);
  await writeAll(profiles);
}

/** The active profile, or undefined when none is marked active. */
export async function activeProfile() {
  return (await readAll()).find((p) => p.active);
}

/**
 * Seed a pre-configured local demo profile if `demo-profile.json` is staged
 * inside the extension bundle (e.g. via `run-firefox.sh --seed-profile`).
 * Silent no-op in normal builds where `demo-profile.json` does not exist.
 */
export async function seedDefault() {
  if (typeof api.runtime?.getURL !== "function" || typeof globalThis.fetch !== "function") {
    return;
  }
  let seed;
  try {
    const res = await globalThis.fetch(api.runtime.getURL("demo-profile.json"));
    if (!res.ok) return;
    seed = await res.json();
  } catch {
    return;
  }
  const entries = (Array.isArray(seed) ? seed : [seed]).filter(
    (entry) => entry && typeof entry === "object" && entry.host && entry.port && entry.token,
  );
  if (entries.length === 0) return;

  const existing = await readAll();
  const seededIds = new Set(entries.map((entry, idx) => String(entry.id || (idx === 0 ? "local-demo" : `local-demo-${idx + 1}`))));
  const hasOtherActive = existing.some((p) => p.active && !seededIds.has(p.id));
  let activated = hasOtherActive;

  for (let idx = 0; idx < entries.length; idx += 1) {
    const entry = entries[idx];
    const id = String(entry.id || (idx === 0 ? "local-demo" : `local-demo-${idx + 1}`));
    const shouldActivate = !activated && entry.active !== false;
    if (shouldActivate) activated = true;
    const saved = {
      id,
      name: String(entry.name || "Local Demo Gateway"),
      host: String(entry.host),
      port: Number(entry.port),
      token: String(entry.token),
      tlsCertSha256: String(entry.tlsCertSha256 || ""),
      httpsOnly: entry.httpsOnly !== false,
      ipaServer: String(entry.ipaServer || ""),
      serverPeerId: String(entry.serverPeerId || ""),
      active: shouldActivate,
    };
    if (entry.clientIdentity && typeof entry.clientIdentity === "object") {
      saved.clientIdentity = entry.clientIdentity;
    }
    await save(saved);
  }
}

// --- session state (survives service-worker restarts) ---

/** Remember whether a connection is wanted and which profile it uses. */
export async function saveSession(wanted, profileId) {
  await storageArea().set({ [SESSION_KEY]: { wanted, profileId } });
}

/** Read the saved session, or null. */
export async function loadSession() {
  const data = await storageArea().get(SESSION_KEY);
  return data[SESSION_KEY] ?? null;
}

/** Persist per-container session map `{ [cookieStoreId]: { wanted, profileId } }`. */
export async function saveContextSessions(sessions) {
  await storageArea().set({ [SESSIONS_KEY]: sessions });
}

/** Read per-container session map, or `{}`. */
export async function loadContextSessions() {
  const data = await storageArea().get(SESSIONS_KEY);
  return data[SESSIONS_KEY] ?? {};
}

// --- ML-DSA client identity (stored locally) ---

/** Load the stored ML-DSA identity, or null. */
export async function loadIdentity() {
  const data = await storageArea().get(IDENTITY_KEY);
  return data[IDENTITY_KEY] ?? null;
}

/** Persist the ML-DSA identity locally. */
export async function saveIdentity(identity) {
  await storageArea().set({ [IDENTITY_KEY]: identity });
}

// --- Browser-managed SSH Ed25519 key (stored locally) ---

/** Load the stored SSH Ed25519 keypair, or null. */
export async function loadSshKey() {
  const data = await storageArea().get(SSH_KEY);
  return data[SSH_KEY] ?? null;
}

/** Persist the SSH Ed25519 keypair locally. */
export async function saveSshKey(sshKey) {
  await storageArea().set({ [SSH_KEY]: sshKey });
}

/** Remove the stored SSH Ed25519 keypair. */
export async function clearSshKey() {
  await storageArea().set({ [SSH_KEY]: null });
}

// --- Screenshare TOFU known hosts & trusted kuipa fleet seals (local only) ---

/** Load map of `{ [hostKey]: { hostPeerId, pinnedAt } }`. */
export async function loadScreenshareKnownHosts() {
  const data = await storageArea().get(SCREENSHARE_KNOWN_HOSTS_KEY);
  const raw = data[SCREENSHARE_KNOWN_HOSTS_KEY];
  return raw && typeof raw === "object" && !Array.isArray(raw) ? raw : {};
}

/** Pin one screenshare host peer ID under `hostKey`. */
export async function saveScreenshareKnownHost(hostKey, hostPeerId) {
  const hosts = await loadScreenshareKnownHosts();
  hosts[hostKey] = {
    hostPeerId: String(hostPeerId).toLowerCase(),
    pinnedAt: new Date().toISOString(),
  };
  await storageArea().set({ [SCREENSHARE_KNOWN_HOSTS_KEY]: hosts });
  return hosts;
}

/** Remove all pinned screenshare host keys. */
export async function clearScreenshareKnownHosts() {
  await storageArea().set({ [SCREENSHARE_KNOWN_HOSTS_KEY]: {} });
}

/** Load list of trusted kuipa fleet seal specs (strings or structured seal entries). */
export async function loadScreenshareSeals() {
  const data = await storageArea().get(SCREENSHARE_SEALS_KEY);
  return Array.isArray(data[SCREENSHARE_SEALS_KEY]) ? data[SCREENSHARE_SEALS_KEY] : [];
}

/** Persist trusted kuipa fleet seal specs locally. */
export async function saveScreenshareSeals(seals) {
  const clean = Array.isArray(seals)
    ? seals
        .map((s) => (typeof s === "string" ? s.trim() : s))
        .filter((s) => (typeof s === "string" ? Boolean(s) : Boolean(s && typeof s === "object")))
    : [];
  await storageArea().set({ [SCREENSHARE_SEALS_KEY]: clean });
  return clean;
}
