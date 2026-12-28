// Popup UI: connected / connecting / disconnected / failed surface with direct Options link.

import { list } from "../lib/store.js";
import { failureAdvice } from "../lib/notice.js";
import { applyAppVisibility, hasAnyNativeApp } from "../lib/features.js";

const api = globalThis.browser ?? globalThis.chrome;
const ui = document.getElementById("ui");
const toolsSection = document.getElementById("tools-section");
const openOptionsBtn = document.getElementById("open-options");
const openIpaBtn = document.getElementById("open-ipa");
const openLdapBtn = document.getElementById("open-ldap");
const openSshBtn = document.getElementById("open-ssh");
const openScreenshareBtn = document.getElementById("open-screenshare");
const openMgmtBtn = document.getElementById("open-mgmt");

applyAppVisibility(document);
if (toolsSection) {
  toolsSection.hidden = !hasAnyNativeApp();
}

let profiles = [];
let busy = false;
let localError = null;
let lastView = "";
let activeCookieStoreId = null;
let containerInfo = null;
let tabRoute = null;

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

function openAppTab(path) {
  let url = api.runtime?.getURL?.(path);
  if (!url || !api.tabs?.create) return;
  if (activeCookieStoreId && activeCookieStoreId !== "firefox-default") {
    const sep = url.includes("?") ? "&" : "?";
    url = `${url}${sep}ctx=${encodeURIComponent(activeCookieStoreId)}`;
  }
  void api.tabs.create({ url });
}

if (openIpaBtn) {
  openIpaBtn.onclick = () => openAppTab("ipa/ipa.html");
}

if (openLdapBtn) {
  openLdapBtn.onclick = () => openAppTab("ldap/ldap.html");
}

if (openSshBtn) {
  openSshBtn.onclick = () => openAppTab("ssh/ssh.html");
}

if (openScreenshareBtn) {
  openScreenshareBtn.onclick = () => openAppTab("screenshare/screenshare.html");
}

if (openMgmtBtn) {
  openMgmtBtn.onclick = () => openAppTab("mgmt/mgmt.html");
}

function render({ state, profile, gatewayPeerId, message, activeConnections }) {
  const view = JSON.stringify([state, profile, gatewayPeerId, message, profiles, containerInfo, activeConnections, tabRoute]);
  if (view === lastView) return;
  lastView = view;
  const currentCtx = activeCookieStoreId || "firefox-default";
  const otherCount = Array.isArray(activeConnections)
    ? activeConnections.filter((c) => c.cookieStoreId && c.cookieStoreId !== currentCtx).length
    : 0;
  const otherNote = otherCount > 0
    ? `<div class="muted" style="font-size:11px">Other active containers: ${otherCount}</div>`
    : "";
  const routeNote = tabRoute
    ? `<div class="meta-row"><span class="muted">This tab</span><span class="pill ${tabRoute.via === "gateway" ? "pill-ok" : "pill-muted"}">${tabRoute.via === "gateway" ? "Via gateway" : "Direct"}</span></div><div class="muted" style="font-size:11px">${esc(tabRoute.host)}: ${esc(tabRoute.reason)} (predicted)</div>`
    : "";
  const containerBanner = containerInfo
    ? `<div class="meta-row"><span class="muted">Container</span><span class="pill pill-muted">${esc(containerInfo.name)}</span></div>`
    : "";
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
        ${containerBanner}
        <div class="mono muted">${esc(profile.host)}:${esc(profile.port)}</div>
        <div class="meta-row">
          <span class="muted"${peerTitle}>${peerLabel}</span>
          <span class="pill pill-muted">${modeLabel}</span>
        </div>
        ${routeNote}
        <button id="disconnect" class="btn btn-danger btn-full" type="button">Disconnect</button>
        ${otherNote}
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
        ${containerBanner}
        <button id="disconnect" class="btn btn-full" type="button">Disconnect</button>
      </div>`;
    ui.querySelector("#disconnect").onclick = disconnect;
    return;
  }
  if (state === "failed") {
    const advice = failureAdvice(message);
    ui.innerHTML = `
      <div class="card stack">
        <div class="meta-row">
          <p class="profile-title">${esc(profile?.name ?? "Gateway")}</p>
          <span class="pill pill-err">Not connected</span>
        </div>
        ${containerBanner}
        <div class="alert alert-err">${esc(advice?.advice ?? message ?? "Connection failed")}</div>
        ${advice ? `<div class="muted" style="font-size:11px">Details: ${esc(message)}</div>` : ""}
        ${advice?.action === "profile" ? `<button id="edit-profile" class="btn btn-full" type="button">Open profile settings</button>` : ""}
        <div class="row">
          <button id="retry" class="btn btn-primary" style="flex:1" type="button">Retry</button>
          <button id="disconnect" class="btn" style="flex:1" type="button">Cancel</button>
        </div>
      </div>`;
    const edit = ui.querySelector("#edit-profile");
    if (edit) edit.onclick = openOptions;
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
      ${containerBanner}
      <select id="profile">${options}</select>
      <button id="connect" class="btn btn-primary btn-full" type="button">Connect</button>
      ${otherNote}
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
    const result = await send({ type: "connect", profileId, cookieStoreId: activeCookieStoreId });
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
    const result = await send({ type: "disconnect", cookieStoreId: activeCookieStoreId });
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
    const res = await send({ type: "status", cookieStoreId: activeCookieStoreId });
    if (!res?.ok) throw new Error(res?.error ?? "Status unavailable");
    await refreshTabRoute(res.state);
    if (!busy) render(localError ?? res);
  } catch (err) {
    if (!busy) render({ state: "failed", message: err instanceof Error ? err.message : String(err) });
  }
}

async function refreshTabRoute(state) {
  tabRoute = null;
  if (state !== "connected") return;
  try {
    const tabs = await api.tabs?.query?.({ active: true, currentWindow: true });
    const url = tabs?.[0]?.url;
    if (!url) return;
    const r = await send({ type: "route", url, cookieStoreId: activeCookieStoreId });
    if (!r?.ok) return;
    let host = "";
    try {
      host = new URL(url).host;
    } catch {
      // Not a parseable address; the reason alone is shown.
    }
    tabRoute = { via: r.via, reason: r.reason, host: host || "this page" };
  } catch {
    // The popup still works without the routing line.
  }
}

async function resolveActiveContainer() {
  try {
    const tabs = await api.tabs?.query?.({ active: true, currentWindow: true });
    activeCookieStoreId = ctxFromUrl(tabs?.[0]?.url) ?? tabs?.[0]?.cookieStoreId ?? null;
    if (
      activeCookieStoreId &&
      activeCookieStoreId !== "firefox-default" &&
      api.contextualIdentities?.get
    ) {
      const ci = await api.contextualIdentities.get(activeCookieStoreId);
      if (ci?.name) {
        containerInfo = { name: ci.name, colorCode: ci.colorCode ?? null };
      }
    }
  } catch {
    // Non-Firefox or contextualIdentities unavailable; fall back to default context.
  }
}

async function init() {
  await resolveActiveContainer();
  await refresh();
  setInterval(refresh, 1000);
}

init().catch((err) => {
  ui.innerHTML = `<div class="alert alert-err">${esc(err instanceof Error ? err.message : String(err))}</div>`;
});
