// Extension-native Gateway Management & Observability console over @pqpn-mgmt.

import { formatUptime } from "../lib/mgmt.js";
import { activeProfile } from "../lib/store.js";
import { applyAppVisibility } from "../lib/features.js";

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
const cache = { info: null, router: null, sessions: null, peers: null, tokens: null };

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
  } else if (role === "observer") {
    rolePill.className = "pill pill-warn";
    rolePill.innerHTML = '<span class="pill-dot"></span>Observer (read-only)';
  } else {
    rolePill.className = "pill pill-muted";
    rolePill.innerHTML = '<span class="pill-dot"></span>Disconnected';
  }
}

async function rpc(method, params = {}) {
  const res = await api.runtime.sendMessage({ type: "mgmtRpc", method, params });
  if (!res?.ok) throw new Error(res?.error || `RPC '${method}' failed`);
  return res.result;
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
    const prof = await activeProfile();
    gwLabel.textContent = prof ? `${prof.host}:${prof.port}` : "No active profile";
    const idRes = await api.runtime.sendMessage({ type: "getIdentity" });
    if (idRes?.ok && idRes.peerId) {
      myPeerId = idRes.peerId;
      myPeerChip.textContent = `${myPeerId.slice(0, 16)}…${myPeerId.slice(-8)}`;
    }
    const [info, router, sessions, peers, tokens] = await Promise.all([
      rpc("gateway.info"),
      rpc("router.status"),
      rpc("sessions.list"),
      rpc("peers.list"),
      rpc("browser_tokens.list"),
    ]);
    cache.info = info;
    cache.router = router;
    cache.sessions = sessions;
    cache.peers = peers;
    cache.tokens = tokens;
    currentRole = info.role;
    setRolePill(currentRole);
    renderTab();
  } catch (err) {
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
        ${isAdmin ? `<td><button class="btn btn-danger kick-btn" data-sid="${esc(s.session_id)}" type="button">Kick</button></td>` : ""}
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
  for (const btn of tabPanel.querySelectorAll(".kick-btn")) {
    btn.onclick = async () => {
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
  const rows = (p.peers || [])
    .map((pid) => {
      const routes = (p.peer_routes && p.peer_routes[pid]) || [];
      return `
        <tr>
          <td class="mono">${esc(pid)}</td>
          <td class="mono">${esc(routes.join(", ") || "—")}</td>
          ${isAdmin && isDynamic ? `<td><button class="btn btn-danger revoke-peer-btn" data-peer="${esc(pid)}" type="button">Revoke</button></td>` : ""}
        </tr>`;
    })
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
               <thead><tr><th>PeerId</th><th>Routed Subnets</th>${isAdmin && isDynamic ? "<th>Action</th>" : ""}</tr></thead>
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
  for (const btn of tabPanel.querySelectorAll(".revoke-peer-btn")) {
    btn.onclick = async () => {
      setError("");
      try {
        await rpc("peers.remove", { peer_id: btn.dataset.peer });
        await loadAll();
      } catch (err) {
        setError(err instanceof Error ? err.message : String(err));
      }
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
  const rows = (t.digests || [])
    .map(
      (d) => `
      <tr>
        <td class="mono">${esc(d)}</td>
        ${isAdmin ? `<td><button class="btn btn-danger revoke-tok-btn" data-digest="${esc(d)}" type="button">Revoke</button></td>` : ""}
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
                 <thead><tr><th>SHA-256 Digest</th>${isAdmin ? "<th>Action</th>" : ""}</tr></thead>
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
        const res = await rpc("browser_tokens.create");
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

function renderTab() {
  if (activeTab === "overview") renderOverview();
  else if (activeTab === "sessions") renderSessions();
  else if (activeTab === "peers") renderPeers();
  else if (activeTab === "tokens") renderTokens();
}

for (const btn of tabBtns) {
  btn.onclick = () => {
    activeTab = btn.dataset.tab;
    for (const b of tabBtns) b.classList.toggle("active", b === btn);
    renderTab();
  };
}

refreshBtn.onclick = () => void loadAll();
void loadAll();
