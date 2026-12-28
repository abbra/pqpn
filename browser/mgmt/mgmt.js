// Extension-native Gateway Management & Observability console over @pqpn-mgmt.

import {
  approveQuestion,
  formatUptime,
  historyRows,
  peerRows,
  revokeNotice,
  screenshareHostRows,
  screenshareSessionRows,
  suspendNotice,
  tokenMintParams,
  tokenRows,
} from "../lib/mgmt.js";
import { deviceInviteUri } from "../lib/invite.js";
import { ENABLED_APPS, applyAppVisibility } from "../lib/features.js";
import { toSvg } from "../lib/qrcode.js";

applyAppVisibility();

const api = globalThis.browser ?? globalThis.chrome;
const rolePill = document.getElementById("role-pill");
const refreshBtn = document.getElementById("refresh-btn");
const gwLabel = document.getElementById("gw-label");
const myPeerChip = document.getElementById("my-peer-chip");
const errEl = document.getElementById("mgmt-error");
const tabPanel = document.getElementById("tab-panel");
const openOptionsBtn = document.getElementById("open-options");
const tabBtns = [...document.querySelectorAll(".tab-btn")];

if (openOptionsBtn) {
  openOptionsBtn.onclick = () => api.runtime?.openOptionsPage?.();
}

let activeTab = "overview";
let currentRole = null;
let myPeerId = "";
let mintedToken = null;
let mintedInvite = null;
let loadedGateway = null;
const cache = {
  info: null,
  router: null,
  sessions: null,
  peers: null,
  tokens: null,
  invites: null,
  enrollments: [],
  history: {},
  screenshare: null,
};

function esc(s) {
  return String(s ?? "").replace(
    /[&<>"']/g,
    (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c],
  );
}

function setError(msg) {
  errEl.hidden = !msg;
  errEl.textContent = msg || "";
}

function setRolePill(role) {
  if (role === "admin") {
    rolePill.className = "pill pill-ok";
    rolePill.innerHTML = '<span class="pill-dot"></span>Admin';
  } else if (role === "member") {
    rolePill.className = "pill pill-warn";
    rolePill.innerHTML = '<span class="pill-dot"></span>Member (invites only)';
  } else if (role === "observer") {
    rolePill.className = "pill pill-warn";
    rolePill.innerHTML = '<span class="pill-dot"></span>Observer (read-only)';
  } else {
    rolePill.className = "pill pill-muted";
    rolePill.innerHTML = '<span class="pill-dot"></span>Disconnected';
  }
}

async function rpc(method, params = {}, expectedGateway = null) {
  const res = await api.runtime.sendMessage({ type: "mgmtRpc", method, params, expectedGateway });
  if (!res?.ok) throw new Error(res?.error || `RPC '${method}' failed`);
  return method === "gateway.info" ? res : res.result;
}

myPeerChip.onclick = () => {
  if (!myPeerId) return;
  void navigator.clipboard?.writeText(myPeerId);
  const prev = myPeerChip.textContent;
  myPeerChip.textContent = "Copied!";
  setTimeout(() => {
    myPeerChip.textContent = prev;
  }, 1200);
};

async function loadAll() {
  setError("");
  refreshBtn.disabled = true;
  try {
    const idRes = await api.runtime.sendMessage({ type: "getIdentity" });
    if (idRes?.ok && idRes.peerId) {
      myPeerId = idRes.peerId;
      myPeerChip.textContent = `${myPeerId.slice(0, 16)}…${myPeerId.slice(-8)}`;
    }
    const info = await rpc("gateway.info");
    // A member may only create invites; every other method is refused.
    const member = info.result.role === "member";
    const [router, sessions, peers, tokens, invites, screenshare] = member
      ? [null, null, null, null, { enabled: true, count: 0, invites: [] }, { enabled: false, hosts: [], sessions: [] }]
      : await Promise.all([
          rpc("router.status"),
          rpc("sessions.list"),
          rpc("peers.list"),
          rpc("browser_tokens.list"),
          rpc("invites.list"),
          rpc("screenshare.list").catch(() => ({ enabled: false, hosts: [], sessions: [] })),
        ]);
    const joining = !member && invites.enabled;
    const [enrollments, history] = joining
      ? await Promise.all([rpc("enrollments.list"), rpc("invites.history", { limit: "50" })])
      : [{}, {}];
    const gateway = info.gateway;
    if (!gateway || gateway.peerId !== info.gatewayPeerId?.toLowerCase() ||
        gateway.peerId !== info.result.peer_id?.toLowerCase()) {
      throw new Error("Gateway identity is unavailable; refresh before managing invites.");
    }
    if (!loadedGateway || JSON.stringify(loadedGateway) !== JSON.stringify(gateway) || !["admin", "member"].includes(info.result.role)) {
      mintedInvite = null;
    }
    gwLabel.textContent = `${gateway.host}:${gateway.port}`;
    cache.info = info.result;
    cache.router = router;
    cache.sessions = sessions;
    cache.peers = peers;
    cache.tokens = tokens;
    cache.invites = invites;
    cache.enrollments = enrollments.enrollments || [];
    cache.history = history;
    cache.screenshare = screenshare || { enabled: false, hosts: [], sessions: [] };
    loadedGateway = gateway;
    currentRole = info.result.role;
    if (member) activeTab = "invites";
    for (const btn of tabBtns) {
      btn.hidden = member && btn.dataset.tab !== "invites";
      if (btn.dataset.tab === "invites") {
        const waiting = cache.enrollments.length;
        btn.textContent = `Connect another device${waiting ? ` (${waiting} waiting)` : ""}`;
      }
      btn.classList.toggle("active", btn.dataset.tab === activeTab);
    }
    setRolePill(currentRole);
    renderTab();
  } catch (err) {
    currentRole = null;
    loadedGateway = null;
    mintedInvite = null;
    setRolePill(null);
    setError(err instanceof Error ? err.message : String(err));
    renderTab();
  } finally {
    refreshBtn.disabled = false;
  }
}

function renderOverview() {
  const i = cache.info;
  const r = cache.router;
  if (!i || !r) {
    tabPanel.innerHTML = '<div class="card muted">Connect to a gateway profile with <code>observer_peers</code> or <code>admin_peers</code> configured, then click Refresh.</div>';
    return;
  }
  const flagPill = (label, on) =>
    `<span class="pill ${on ? "pill-ok" : "pill-muted"}">${esc(label)}: ${on ? "on" : "off"}</span>`;

  tabPanel.innerHTML = `
    <div class="stat-grid">
      <div class="stat-card"><span class="stat-label">Active Sessions</span><span class="stat-value">${esc(i.active_sessions)}</span></div>
      <div class="stat-card"><span class="stat-label">Active Leases</span><span class="stat-value">${esc(r.active_leases)}</span></div>
      <div class="stat-card"><span class="stat-label">Uptime</span><span class="stat-value" style="font-size:16px">${esc(formatUptime(i.uptime_secs))}</span></div>
      <div class="stat-card"><span class="stat-label">MTU</span><span class="stat-value">${esc(i.mtu)}</span></div>
    </div>
    <div class="card stack">
      <div class="row" style="justify-content:space-between;flex-wrap:wrap">
        <strong>Gateway Configuration</strong>
        <div class="row" style="flex-wrap:wrap">
          ${flagPill("Browser Proxy", i.browser_proxy_enabled)}
          ${flagPill("PROXY Protocol", i.proxy_protocol)}
          ${flagPill("kuipa Relay", i.kuipa_relay_enabled)}
          ${flagPill("Join", i.join_enabled)}
          ${flagPill("Screenshare", Boolean(cache.screenshare?.enabled))}
        </div>
      </div>
      <table class="data-table">
        <tbody>
          <tr><th style="width:190px">Gateway PeerId</th><td class="mono">${esc(i.peer_id)}</td></tr>
          <tr><th>Version</th><td class="mono">${esc(i.version)}</td></tr>
          <tr><th>IPv4 Subnet</th><td class="mono">${esc(i.subnet)}</td></tr>
          <tr><th>IPv6 Prefix</th><td class="mono">${esc(i.ipv6_subnet || "disabled")}</td></tr>
          <tr><th>Pushed Routes</th><td class="mono">${esc((i.pushed_routes || []).join(", ") || "none")}</td></tr>
          <tr><th>DNS Servers</th><td class="mono">${esc((i.dns_servers || []).join(", ") || "none")}</td></tr>
          <tr><th>Dead Peer Timeout</th><td class="mono">${esc(i.dead_peer_timeout_secs)}s</td></tr>
        </tbody>
      </table>
    </div>`;
}

const SUSPEND_QUESTION =
  "Suspend this device? It is disconnected now and refused until you resume it, however it is authorized.";

const REVOKE_QUESTION =
  "Revoke this device? It is disconnected now and refused for good, however it is authorized. Invites it created stop working. This cannot be undone here: to come back, the device needs a new profile and a new invite. To block it for a while, suspend it instead.";

const suspendButton = (peerId, suspended) =>
  `<button class="btn suspend-btn" data-peer="${esc(peerId)}" data-suspended="${suspended}" type="button">${suspended ? "Resume" : "Suspend"}</button>`;

/** Run one administrator action, reload, then show `notice(result)` if it returns text. */
async function act(method, params, notice = () => "") {
  setError("");
  try {
    const result = await rpc(method, params, loadedGateway);
    await loadAll();
    const text = notice(result);
    if (text) setError(text);
  } catch (err) {
    setError(err instanceof Error ? err.message : String(err));
  }
}

function wireSuspendButtons() {
  for (const btn of tabPanel.querySelectorAll(".suspend-btn")) {
    btn.onclick = () => {
      const suspended = btn.dataset.suspended === "true";
      if (!suspended && !confirm(SUSPEND_QUESTION)) return;
      void act(suspended ? "peers.resume" : "peers.suspend", { peer_id: btn.dataset.peer }, suspendNotice);
    };
  }
}

function renderSessions() {
  const list = cache.sessions;
  if (!list) {
    tabPanel.innerHTML = '<div class="card muted">No session data loaded.</div>';
    return;
  }
  const isAdmin = currentRole === "admin";
  if (!list.length) {
    tabPanel.innerHTML = '<div class="card muted">No active VPN sessions.</div>';
    return;
  }
  const rows = list
    .map(
      (s) => `
      <tr>
        <td class="mono">${esc(s.session_id.slice(0, 12))}…</td>
        <td class="mono" title="${esc(s.peer_id)}">${s.label ? `<strong>${esc(s.label)}</strong> ` : ""}${esc(s.peer_id.slice(0, 16))}…</td>
        <td class="mono">${esc(s.assigned_ipv4)}${s.assigned_ipv6 ? `<br/><span class="muted">${esc(s.assigned_ipv6)}</span>` : ""}</td>
        <td class="mono">${esc(s.epoch)}</td>
        <td class="mono">${esc(formatUptime(s.connected_secs))}</td>
        ${isAdmin ? `<td>${suspendButton(s.peer_id, false)} <button class="btn btn-danger kick-btn" data-sid="${esc(s.session_id)}" type="button">Kick</button></td>` : ""}
      </tr>`,
    )
    .join("");
  tabPanel.innerHTML = `
    <div class="card stack">
      <div class="row" style="justify-content:space-between">
        <strong>Active Sessions (${list.length})</strong>
      </div>
      <table class="data-table">
        <thead>
          <tr><th>Session</th><th>PeerId</th><th>Virtual IP</th><th>Epoch</th><th>Age</th>${isAdmin ? "<th>Action</th>" : ""}</tr>
        </thead>
        <tbody>${rows}</tbody>
      </table>
    </div>`;
  wireSuspendButtons();
  for (const btn of tabPanel.querySelectorAll(".kick-btn")) {
    btn.onclick = async () => {
      if (!confirm("Kick this session? The device is disconnected now, but can reconnect while its peer is authorized.")) return;
      setError("");
      try {
        await rpc("sessions.kick", { session_id: btn.dataset.sid });
        await loadAll();
      } catch (err) {
        setError(err instanceof Error ? err.message : String(err));
      }
    };
  }
}

function renderPeers() {
  const p = cache.peers;
  if (!p) {
    tabPanel.innerHTML = '<div class="card muted">No peer data loaded.</div>';
    return;
  }
  const isAdmin = currentRole === "admin";
  const isDynamic = p.mode === "dynamic";
  const rows = peerRows(p)
    .map(
      (r) => `
        <tr>
          <td>${r.label ? `<strong>${esc(r.label)}</strong><br/>` : ""}<span class="mono">${esc(r.peerId)}</span></td>
          <td>${esc(r.detail)}</td>
          ${isAdmin ? `<td>${r.revoked ? "" : `${suspendButton(r.peerId, r.suspended)} <button class="btn btn-danger revoke-peer-btn" data-peer="${esc(r.peerId)}" type="button">Revoke</button>`}</td>` : ""}
        </tr>`,
    )
    .join("");

  tabPanel.innerHTML = `
    <div class="card stack">
      <div class="row" style="justify-content:space-between">
        <strong>Authorized Peers (${(p.peers || []).length})</strong>
        <span class="pill pill-muted">Mode: ${esc(p.mode)}</span>
      </div>
      ${
        isAdmin && isDynamic
          ? `<form id="add-peer-form" class="inline-form">
               <label class="field" style="flex:1;min-width:280px">
                 <span class="field-label">Add PeerId (64 hex chars)</span>
                 <input name="peerId" class="mono" required pattern="[0-9a-fA-F]{64}" placeholder="64-hex ML-DSA PeerId" />
               </label>
               <button class="btn btn-primary" type="submit">Add Peer</button>
             </form>`
          : ""
      }
      ${
        rows
          ? `<table class="data-table">
               <thead><tr><th>PeerId</th><th>Details</th>${isAdmin ? "<th>Action</th>" : ""}</tr></thead>
               <tbody>${rows}</tbody>
             </table>`
          : `<div class="muted">${p.mode === "allow_any" ? "allow_any mode enabled (all valid ML-DSA peers admitted)." : "No peers in allowlist."}</div>`
      }
    </div>`;

  const addForm = document.getElementById("add-peer-form");
  if (addForm) {
    addForm.onsubmit = async (ev) => {
      ev.preventDefault();
      setError("");
      try {
        await rpc("peers.add", { peer_id: addForm.elements.peerId.value.trim().toLowerCase() });
        await loadAll();
      } catch (err) {
        setError(err instanceof Error ? err.message : String(err));
      }
    };
  }
  wireSuspendButtons();
  for (const btn of tabPanel.querySelectorAll(".revoke-peer-btn")) {
    btn.onclick = () => {
      if (confirm(REVOKE_QUESTION)) void act("peers.revoke", { peer_id: btn.dataset.peer }, revokeNotice);
    };
  }
}

function renderTokens() {
  const t = cache.tokens;
  if (!t) {
    tabPanel.innerHTML = '<div class="card muted">No token data loaded.</div>';
    return;
  }
  const isAdmin = currentRole === "admin";
  const rows = tokenRows(t)
    .map(
      (r) => `
      <tr>
        <td>${esc(r.label || "-")}</td>
        <td>${esc(r.expiry)}</td>
        <td>${esc(r.lastUsed)}</td>
        <td class="mono" title="${esc(r.digest)}">${esc(r.short)}</td>
        ${isAdmin ? `<td><button class="btn btn-danger revoke-tok-btn" data-digest="${esc(r.digest)}" type="button">Revoke</button></td>` : ""}
      </tr>`,
    )
    .join("");

  tabPanel.innerHTML = `
    <div class="card stack">
      <div class="row" style="justify-content:space-between">
        <strong>Browser Proxy Token Digests (${t.count})</strong>
        ${isAdmin && t.enabled ? '<button id="mint-tok-btn" class="btn btn-primary" type="button">Mint Token</button>' : ""}
      </div>
      ${
        isAdmin && t.enabled
          ? `<div class="row">
               <label class="field"><span class="field-label">Label</span><input id="tok-label" maxlength="64" placeholder="e.g. CI runner" /></label>
               <label class="field"><span class="field-label">Expires after (minutes, 0 = never)</span><input id="tok-ttl" type="number" min="0" max="525600" value="0" /></label>
             </div>`
          : ""
      }
      ${
        mintedToken
          ? `<div class="alert alert-ok stack">
               <strong>New browser proxy token (shown once):</strong>
               <div class="row">
                 <code class="mono" style="word-break:break-all">${esc(mintedToken)}</code>
                 <button id="copy-minted-btn" class="btn" type="button">Copy</button>
               </div>
             </div>`
          : ""
      }
      ${
        !t.enabled
          ? '<div class="muted">Browser proxy is not enabled on this gateway.</div>'
          : rows
            ? `<table class="data-table">
                 <thead><tr><th>Label</th><th>Expires</th><th>Last used</th><th>SHA-256 Digest</th>${isAdmin ? "<th>Action</th>" : ""}</tr></thead>
                 <tbody>${rows}</tbody>
               </table>`
            : '<div class="muted">No browser proxy tokens configured.</div>'
      }
    </div>`;

  const mintBtn = document.getElementById("mint-tok-btn");
  if (mintBtn) {
    mintBtn.onclick = async () => {
      setError("");
      try {
        const ttl = Number(document.getElementById("tok-ttl").value);
        if (!Number.isInteger(ttl) || ttl < 0 || ttl > 525600) {
          throw new Error("Token lifetime must be 0 (never) to 525600 minutes.");
        }
        const res = await rpc(
          "browser_tokens.create",
          tokenMintParams(document.getElementById("tok-label").value, ttl),
        );
        mintedToken = res.token;
        await loadAll();
      } catch (err) {
        setError(err instanceof Error ? err.message : String(err));
      }
    };
  }
  const copyMinted = document.getElementById("copy-minted-btn");
  if (copyMinted && mintedToken) {
    copyMinted.onclick = () => {
      void navigator.clipboard?.writeText(mintedToken);
      copyMinted.textContent = "Copied!";
    };
  }
  for (const btn of tabPanel.querySelectorAll(".revoke-tok-btn")) {
    btn.onclick = async () => {
      if (!confirm("Revoke this browser token? Browsers using it lose access and need a new token.")) return;
      setError("");
      try {
        await rpc("browser_tokens.revoke", { digest: btn.dataset.digest });
        await loadAll();
      } catch (err) {
        setError(err instanceof Error ? err.message : String(err));
      }
    };
  }
}

function renderInvites() {
  const state = cache.invites;
  if (!state) {
    tabPanel.innerHTML = '<div class="card muted">No invite data loaded.</div>';
    return;
  }
  const admin = currentRole === "admin";
  const member = currentRole === "member";
  const rows = (state.invites || []).map((invite) => `
    <tr><td>${esc(invite.label)}</td>
      <td>${esc(formatUptime(invite.expires_in_secs))}</td>
      <td class="mono">${esc(invite.hash)}</td>
      <td class="mono">${esc(invite.created_by ? `${invite.created_by.slice(0, 12)}…` : "this gateway")}</td>
      ${admin ? `<td><button class="btn btn-danger revoke-invite-btn" data-hash="${esc(invite.hash)}" type="button">Revoke</button></td>` : ""}
    </tr>`).join("");
  const waiting = cache.enrollments
    .map(
      (e, i) => `
      <tr><td>${esc(e.label)}</td>
        <td class="mono">${esc(e.peer_id)}</td>
        <td>${esc(formatUptime(Date.now() / 1000 - e.requested_unix))} ago</td>
        ${admin ? `<td><button class="btn btn-primary enroll-btn" data-index="${i}" data-method="enrollments.approve" type="button">Approve</button>
          <button class="btn btn-danger enroll-btn" data-index="${i}" data-method="enrollments.deny" type="button">Deny</button></td>` : ""}
      </tr>`,
    )
    .join("");
  const events = historyRows(cache.history)
    .map(
      (e) => `
      <tr><td>${esc(new Date(e.unix * 1000).toLocaleString())}</td>
        <td>${esc(e.event)}</td><td>${esc(e.label)}</td><td class="mono">${esc(e.detail)}</td></tr>`,
    )
    .join("");
  tabPanel.innerHTML = `
    ${waiting ? `<div class="card stack">
      <strong>Waiting for approval (${cache.enrollments.length})</strong>
      <table class="data-table"><thead><tr><th>Label</th><th>PeerId</th><th>Asked</th>${admin ? "<th>Action</th>" : ""}</tr></thead><tbody>${waiting}</tbody></table>
    </div>` : ""}
    <div class="card stack">
      <strong>Connect another device (${esc(state.count)} pending)</strong>
      ${!admin && !member ? '<div class="muted">Only gateway administrators and invite members can create device invites.</div>' : ""}
      ${member ? '<div class="muted">Members can create invites valid for at most 24 hours; only administrators can list or revoke them.</div>' : ""}
      ${!state.enabled ? '<div class="muted">Invites are disabled on this gateway.</div>' : ""}
      ${(admin || member) && state.enabled ? `
        <form id="invite-form" class="inline-form">
          <label class="field"><span class="field-label">Device label</span><input name="label" value="device" required /></label>
          <label class="field"><span class="field-label">TTL (minutes)</span><input name="ttl" type="number" min="1" max="1440" value="60" required /></label>
          <label class="field"><span class="field-label">CA SHA-256 (optional)</span><input name="ca" class="mono" pattern="[0-9a-fA-F]{64}" placeholder="64 hex characters" /></label>
          <button class="btn btn-primary" type="submit">Create one-time invite</button>
        </form>
        <div class="muted">For a private CA, enter the SHA-256 digest of the gateway CA certificate; the browser TLS certificate pin may not be the CA digest.</div>` : ""}
      ${mintedInvite ? `<div class="alert alert-ok stack">
        <strong>One-time invite (copy or scan before leaving this page)</strong>
        <div>Share privately; anyone holding this invite can join until it is used or expires.</div>
        <div id="invite-qr" style="width: min(400px, 100%)"></div>
        <code class="mono" style="word-break:break-all">${esc(mintedInvite)}</code>
        <button id="copy-invite-btn" class="btn" type="button">Copy Invite URI</button>
      </div>` : ""}
      ${rows ? `<table class="data-table"><thead><tr><th>Label</th><th>Expires in</th><th>SHA-256</th><th>Created by</th>${admin ? "<th>Action</th>" : ""}</tr></thead><tbody>${rows}</tbody></table>` : '<div class="muted">No pending device invites.</div>'}
    </div>
    ${events ? `<div class="card stack">
      <strong>History</strong>
      <table class="data-table"><thead><tr><th>When</th><th>Event</th><th>Label</th><th>Details</th></tr></thead><tbody>${events}</tbody></table>
    </div>` : ""}`;

  for (const btn of tabPanel.querySelectorAll(".enroll-btn")) {
    btn.onclick = () => {
      const item = cache.enrollments[Number(btn.dataset.index)];
      const approve = btn.dataset.method === "enrollments.approve";
      const question = approve
        ? approveQuestion(item)
        : "Deny this device? It cannot connect. To join later it needs a new invite.";
      if (confirm(question)) void act(btn.dataset.method, { peer_id: item.peer_id });
    };
  }

  if (mintedInvite) {
    try {
      const qr = document.getElementById("invite-qr");
      qr.innerHTML = toSvg(mintedInvite);
      qr.firstElementChild.style.width = "100%";
      qr.firstElementChild.style.height = "auto";
    } catch (err) {
      document.getElementById("invite-qr").textContent = `Could not render QR code: ${err.message}`;
    }
    document.getElementById("copy-invite-btn").onclick = () => {
      void navigator.clipboard?.writeText(mintedInvite);
    };
  }
  const form = document.getElementById("invite-form");
  if (form) form.onsubmit = async (event) => {
    event.preventDefault();
    setError("");
    const submit = form.querySelector('button[type="submit"]');
    submit.disabled = true;
    try {
      if (!loadedGateway || (currentRole !== "admin" && currentRole !== "member")) {
        throw new Error("Refresh the active gateway profile before creating an invite.");
      }
      const gateway = loadedGateway;
      const ca = form.elements.ca.value.trim();
      const ttl = Number(form.elements.ttl.value);
      if (!Number.isInteger(ttl) || ttl < 1 || ttl > 1440) {
        throw new Error("Invite lifetime must be between 1 and 1440 minutes.");
      }
      deviceInviteUri(gateway, "validation", ca);
      const result = await rpc("invites.create", {
        label: form.elements.label.value.trim() || "device",
        ttl_secs: String(ttl * 60),
      }, gateway);
      if (loadedGateway !== gateway || (currentRole !== "admin" && currentRole !== "member") || activeTab !== "invites") {
        throw new Error("Gateway or view changed; create another invite after refreshing.");
      }
      mintedInvite = deviceInviteUri(gateway, result.token, ca);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      submit.disabled = false;
    }
  };
  for (const btn of tabPanel.querySelectorAll(".revoke-invite-btn")) {
    btn.onclick = async () => {
      if (!confirm("Revoke this invite? It can no longer be used to join. Devices that already joined are not affected.")) return;
      setError("");
      try {
        await rpc("invites.revoke", { hash: btn.dataset.hash }, loadedGateway);
        mintedInvite = null;
        await loadAll();
      } catch (err) {
        setError(err instanceof Error ? err.message : String(err));
      }
    };
  }
}

function renderScreenshare() {
  const state = cache.screenshare;
  if (!state) {
    tabPanel.innerHTML = '<div class="card muted">No screenshare data loaded.</div>';
    return;
  }
  const isAdmin = currentRole === "admin";
  const hosts = screenshareHostRows(state);
  const sessions = screenshareSessionRows(state);
  const showConnect = Boolean(ENABLED_APPS.screenshare);
  const hostRowsHtml = hosts
    .map(
      (h) => `
      <tr>
        <td>${h.name ? `<strong>${esc(h.name)}</strong><br/>` : ""}<span class="mono" title="${esc(h.peerId)}">${esc(h.shortPeerId)}</span></td>
        <td class="mono">${esc(h.usage)}</td>
        <td class="mono">${esc(h.osArch)}</td>
        <td class="mono">${esc(h.profiles.join(", ") || "—")}</td>
        <td class="mono">${esc(h.backends.join(", ") || "—")}</td>
        <td class="mono">${esc(h.uptime)}</td>
        ${showConnect ? `<td><button class="btn btn-primary connect-ss-btn" data-host="${esc(h.name || h.peerId)}" data-profile="${esc(h.profiles[0] || "desktop")}" type="button">Connect</button></td>` : ""}
      </tr>`,
    )
    .join("");
  const sessionRowsHtml = sessions
    .map(
      (s) => `
      <tr>
        <td class="mono" title="${esc(s.sessionId)}">${esc(s.shortSessionId)}</td>
        <td><strong>${esc(s.hostName)}</strong> / <span class="mono">${esc(s.profile)}</span></td>
        <td class="mono">${esc(s.viewerName)}</td>
        <td><span class="pill ${s.state === "active" ? "pill-ok" : "pill-muted"}">${esc(s.state)}</span></td>
        <td>${esc(s.detail)}</td>
        <td class="mono">${esc(s.age)}</td>
        ${isAdmin ? `<td><button class="btn btn-danger kick-ss-btn" data-sid="${esc(s.sessionId)}" type="button">Kick</button></td>` : ""}
      </tr>`,
    )
    .join("");

  tabPanel.innerHTML = `
    <div class="card stack">
      <div class="row" style="justify-content:space-between;flex-wrap:wrap">
        <strong>Registered Screenshare Hosts (${hosts.length})</strong>
        <span class="pill ${state.enabled ? "pill-ok" : "pill-muted"}">${state.enabled ? "Enabled" : "Disabled"}</span>
      </div>
      ${
        !state.enabled
          ? '<div class="muted">Screenshare is disabled on this gateway (configure <code>[screenshare]</code> in <code>server.toml</code>).</div>'
          : hostRowsHtml
            ? `<table class="data-table">
                 <thead><tr><th>Host</th><th>Sessions</th><th>Platform</th><th>Profiles</th><th>Backends</th><th>Up</th>${showConnect ? "<th>Action</th>" : ""}</tr></thead>
                 <tbody>${hostRowsHtml}</tbody>
               </table>
               <div class="muted">Click <strong>Connect</strong> to open the in-tab WebCodecs viewer, or run <code>pqpn screenshare connect &lt;host&gt; --session-profile &lt;profile&gt;</code>.</div>`
            : '<div class="muted">No screenshare hosts currently registered.</div>'
      }
    </div>
    <div class="card stack">
      <strong>Active &amp; Detached Screenshare Sessions (${sessions.length})</strong>
      ${
        sessionRowsHtml
          ? `<table class="data-table">
               <thead><tr><th>Session</th><th>Host / Profile</th><th>Viewer</th><th>State</th><th>Details</th><th>Age</th>${isAdmin ? "<th>Action</th>" : ""}</tr></thead>
               <tbody>${sessionRowsHtml}</tbody>
             </table>`
          : '<div class="muted">No active or detached screenshare sessions.</div>'
      }
    </div>`;

  for (const btn of tabPanel.querySelectorAll(".connect-ss-btn")) {
    btn.onclick = () => {
      const qs = new URLSearchParams({
        host: btn.dataset.host || "",
        profile: btn.dataset.profile || "desktop",
      });
      const ctx = new URLSearchParams(globalThis.location?.search ?? "").get("ctx")?.trim();
      if (ctx) qs.set("ctx", ctx);
      const url = `../screenshare/screenshare.html?${qs.toString()}`;
      if (api.tabs?.create && api.runtime?.getURL) {
        void api.tabs.create({ url: api.runtime.getURL(`screenshare/screenshare.html?${qs.toString()}`) });
      } else {
        globalThis.location.href = url;
      }
    };
  }

  for (const btn of tabPanel.querySelectorAll(".kick-ss-btn")) {
    btn.onclick = () => {
      if (!confirm("Kick this screenshare session? The remote graphics stream is cut immediately and the host is told to stop the session.")) return;
      void act("screenshare.kick", { session_id: btn.dataset.sid });
    };
  }
}

function renderTab() {
  if (activeTab === "overview") renderOverview();
  else if (activeTab === "sessions") renderSessions();
  else if (activeTab === "peers") renderPeers();
  else if (activeTab === "tokens") renderTokens();
  else if (activeTab === "invites") renderInvites();
  else if (activeTab === "screenshare") renderScreenshare();
}

for (const btn of tabBtns) {
  btn.onclick = () => {
    if (btn.dataset.tab !== activeTab) mintedInvite = null;
    activeTab = btn.dataset.tab;
    for (const b of tabBtns) b.classList.toggle("active", b === btn);
    renderTab();
  };
}

refreshBtn.onclick = () => void loadAll();
void loadAll();
