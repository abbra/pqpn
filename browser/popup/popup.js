// Popup UI: connected / connecting / disconnected / failed surface with direct Options link.

import { list } from "../lib/store.js";
import { applyAppVisibility, hasAnyNativeApp } from "../lib/features.js";

const api = globalThis.browser ?? globalThis.chrome;
const ui = document.getElementById("ui");
const toolsSection = document.getElementById("tools-section");
const openOptionsBtn = document.getElementById("open-options");
const openIpaBtn = document.getElementById("open-ipa");
const openLdapBtn = document.getElementById("open-ldap");
const openSshBtn = document.getElementById("open-ssh");

applyAppVisibility(document);
if (toolsSection) {
  toolsSection.hidden = !hasAnyNativeApp();
}

let profiles = [];
let busy = false;
let localError = null;
let lastView = "";

function esc(s) {
  return String(s).replace(
    /[&<>"']/g,
    (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c],
  );
}

function send(msg) {
  return api.runtime.sendMessage(msg);
}

function openOptions() {
  if (api.runtime?.openOptionsPage) {
    void api.runtime.openOptionsPage();
  }
}

if (openOptionsBtn) {
  openOptionsBtn.onclick = openOptions;
}

if (openIpaBtn) {
  openIpaBtn.onclick = () => {
    const url = api.runtime?.getURL?.("ipa/ipa.html");
    if (url && api.tabs?.create) {
      void api.tabs.create({ url });
    }
  };
}

if (openLdapBtn) {
  openLdapBtn.onclick = () => {
    const url = api.runtime?.getURL?.("ldap/ldap.html");
    if (url && api.tabs?.create) {
      void api.tabs.create({ url });
    }
  };
}

if (openSshBtn) {
  openSshBtn.onclick = () => {
    const url = api.runtime?.getURL?.("ssh/ssh.html");
    if (url && api.tabs?.create) {
      void api.tabs.create({ url });
    }
  };
}

function render({ state, profile, gatewayPeerId, message }) {
  const view = JSON.stringify([state, profile, gatewayPeerId, message, profiles]);
  if (view === lastView) return;
  lastView = view;
  if (state === "connected" && profile) {
    const peerLabel = gatewayPeerId ? `Gateway ${esc(gatewayPeerId.slice(0, 12))}…` : "PQPN Gateway";
    const peerTitle = gatewayPeerId ? ` title="${esc(gatewayPeerId)}"` : "";
    const modeLabel = profile.httpsOnly !== false ? "HTTPS-only" : "HTTP+HTTPS";
    ui.innerHTML = `
      <div class="card stack">
        <div class="meta-row">
          <p class="profile-title">${esc(profile.name)}</p>
          <span class="pill pill-ok">Connected</span>
        </div>
        <div class="mono muted">${esc(profile.host)}:${esc(profile.port)}</div>
        <div class="meta-row">
          <span class="muted"${peerTitle}>${peerLabel}</span>
          <span class="pill pill-muted">${modeLabel}</span>
        </div>
        <button id="disconnect" class="btn btn-danger btn-full" type="button">Disconnect</button>
      </div>`;
    ui.querySelector("#disconnect").onclick = disconnect;
    return;
  }
  if (state === "connecting") {
    ui.innerHTML = `
      <div class="card stack">
        <div class="meta-row">
          <p class="profile-title">${esc(profile?.name ?? "Gateway")}</p>
          <span class="pill pill-warn"><span class="spinner"></span>Connecting…</span>
        </div>
        <button id="disconnect" class="btn btn-full" type="button">Disconnect</button>
      </div>`;
    ui.querySelector("#disconnect").onclick = disconnect;
    return;
  }
  if (state === "failed") {
    ui.innerHTML = `
      <div class="card stack">
        <div class="meta-row">
          <p class="profile-title">${esc(profile?.name ?? "Gateway")}</p>
          <span class="pill pill-err">Error</span>
        </div>
        <div class="alert alert-err">${esc(message ?? "Connection failed")}</div>
        <div class="row">
          <button id="retry" class="btn btn-primary" style="flex:1" type="button">Retry</button>
          <button id="disconnect" class="btn" style="flex:1" type="button">Disconnect</button>
        </div>
      </div>`;
    ui.querySelector("#retry").onclick = () => connect(profile?.id ?? profiles.find((p) => p.active)?.id);
    ui.querySelector("#disconnect").onclick = disconnect;
    return;
  }
  const selected = ui.querySelector("#profile")?.value;
  if (!profiles.length) {
    ui.innerHTML = `
      <div class="card stack">
        <p class="muted" style="margin:0">No gateway profiles yet. Add your gateway host and access token to get started.</p>
        <button id="add-profile" class="btn btn-primary btn-full" type="button">Add Gateway Profile</button>
      </div>`;
    ui.querySelector("#add-profile").onclick = openOptions;
    return;
  }
  const options = profiles
    .map(
      (p) =>
        `<option value="${esc(p.id)}"${(selected ? p.id === selected : p.active) ? " selected" : ""}>${esc(p.name)} (${esc(p.host)}:${esc(p.port)})</option>`,
    )
    .join("");
  ui.innerHTML = `
    <div class="card stack">
      <div class="meta-row">
        <span class="field-label">Gateway profile</span>
        <span class="pill pill-muted">Disconnected</span>
      </div>
      <select id="profile">${options}</select>
      <button id="connect" class="btn btn-primary btn-full" type="button">Connect</button>
    </div>`;
  ui.querySelector("#connect").onclick = () =>
    connect(ui.querySelector("#profile").value);
}

async function connect(profileId) {
  const profile = profiles.find((p) => p.id === profileId);
  if (!profile || busy) return;
  busy = true;
  localError = null;
  try {
    const result = await send({ type: "connect", profileId });
    if (!result.ok) throw new Error(result.error);
  } catch (err) {
    localError = { state: "failed", profile, message: err instanceof Error ? err.message : String(err) };
  } finally {
    busy = false;
    await refresh();
  }
}

async function disconnect() {
  if (busy) return;
  busy = true;
  localError = null;
  try {
    const result = await send({ type: "disconnect" });
    if (!result?.ok) throw new Error(result?.error ?? "Disconnect failed");
  } catch (err) {
    localError = { state: "failed", message: err instanceof Error ? err.message : String(err) };
  } finally {
    busy = false;
    await refresh();
  }
}

async function refresh() {
  if (busy) return;
  try {
    profiles = await list();
    const res = await send({ type: "status" });
    if (!res?.ok) throw new Error(res?.error ?? "Status unavailable");
    if (!busy) render(localError ?? res);
  } catch (err) {
    if (!busy) render({ state: "failed", message: err instanceof Error ? err.message : String(err) });
  }
}

async function init() {
  await refresh();
  setInterval(refresh, 1000);
}

init().catch((err) => {
  ui.innerHTML = `<div class="alert alert-err">${esc(err instanceof Error ? err.message : String(err))}</div>`;
});
