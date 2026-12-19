// Extension-native FreeIPA Management Console driven by FreeIpaClient.

import { FreeIpaClient, normalizeIpaUrl } from "../lib/freeipa.js";
import { activeProfile } from "../lib/store.js";
import { applyAppVisibility } from "../lib/features.js";

applyAppVisibility();

const api = globalThis.browser ?? globalThis.chrome;
const vpnPill = document.getElementById("vpn-pill");
const vpnConnectBtn = document.getElementById("vpn-connect");
const openOptionsBtn = document.getElementById("open-options");
const sessionBar = document.getElementById("session-bar");
const sessionLabel = document.getElementById("session-label");
const refreshBtn = document.getElementById("refresh-btn");
const loginForm = document.getElementById("login-form");
const loginBtn = document.getElementById("login-btn");
const logoutBtn = document.getElementById("logout-btn");
const authAlert = document.getElementById("auth-alert");
const workspace = document.getElementById("workspace");
const tabError = document.getElementById("tab-error");
const tabPanel = document.getElementById("tab-panel");
const tabBtns = [...document.querySelectorAll(".tab-btn")];

if (openOptionsBtn) {
  openOptionsBtn.onclick = () => api.runtime?.openOptionsPage?.();
}

let client = null;
let activeTab = "overview";
let busyAuth = false;

const PORT_LABELS = {
  443: "443 HTTPS",
  636: "636 LDAPS",
  389: "389 LDAP",
  88: "88 KDC",
  22: "22 SSH",
};

const RPC_PRESETS = [
  { label: "ping", method: "ping", args: "[]", opts: "{}" },
  { label: "cert_find", method: "cert_find", args: '[""]', opts: '{"sizelimit": 20}' },
  { label: "krbtpolicy_show", method: "krbtpolicy_show", args: "[]", opts: "{}" },
  { label: "config_show", method: "config_show", args: "[]", opts: "{}" },
  { label: "trust_find", method: "trust_find", args: '[""]', opts: "{}" },
];

function esc(s) {
  return String(s ?? "").replace(
    /[&<>"']/g,
    (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c],
  );
}

function val(v) {
  return Array.isArray(v) ? (v[0] ?? "") : (v ?? "");
}

function setAuthAlert(kind, msg) {
  if (!msg) {
    authAlert.hidden = true;
    authAlert.className = "";
    authAlert.textContent = "";
    return;
  }
  authAlert.hidden = false;
  authAlert.className = `alert ${kind === "ok" ? "alert-ok" : "alert-err"}`;
  authAlert.textContent = msg;
}

function setTabError(msg) {
  tabError.hidden = !msg;
  tabError.textContent = msg || "";
}

async function refreshVpnStatus() {
  try {
    const res = await api.runtime.sendMessage({ type: "status" });
    if (res?.state === "connected" && res.profile) {
      vpnPill.className = "pill pill-ok";
      vpnPill.innerHTML = `<span class="pill-dot"></span>PQPN: ${esc(res.profile.name)}`;
      vpnConnectBtn.hidden = true;
    } else if (res?.state === "connecting") {
      vpnPill.className = "pill pill-warn";
      vpnPill.innerHTML = `<span class="pill-dot"></span>PQPN: Connecting…`;
      vpnConnectBtn.hidden = true;
    } else {
      vpnPill.className = "pill pill-muted";
      vpnPill.innerHTML = `<span class="pill-dot"></span>PQPN: Disconnected`;
      vpnConnectBtn.hidden = false;
    }
  } catch {
    vpnPill.className = "pill pill-err";
    vpnPill.innerHTML = `<span class="pill-dot"></span>PQPN: Unavailable`;
    vpnConnectBtn.hidden = true;
  }
}

vpnConnectBtn.onclick = async () => {
  vpnConnectBtn.disabled = true;
  try {
    const res = await api.runtime.sendMessage({ type: "connect" });
    if (!res?.ok) throw new Error(res?.error ?? "Connect failed");
    await refreshVpnStatus();
  } catch (err) {
    setAuthAlert("err", err instanceof Error ? err.message : String(err));
  } finally {
    vpnConnectBtn.disabled = false;
  }
};

async function initPrefill() {
  await refreshVpnStatus();
  const prof = await activeProfile();
  if (prof?.ipaServer && !loginForm.elements.serverUrl.value) {
    loginForm.elements.serverUrl.value = prof.ipaServer;
  }
}

loginForm.onsubmit = async (event) => {
  event.preventDefault();
  if (busyAuth) return;
  busyAuth = true;
  setAuthAlert(null, "");
  setTabError("");
  loginBtn.disabled = true;
  loginBtn.textContent = "Signing in…";
  try {
    const origin = normalizeIpaUrl(loginForm.elements.serverUrl.value);
    const username = loginForm.elements.username.value.trim();
    const cfgRes = await api.runtime.sendMessage({ type: "configureIpaOrigin", serverUrl: origin });
    if (!cfgRes?.ok) throw new Error(cfgRes?.error ?? "Failed to configure FreeIPA Referer rule");
    const nextClient = new FreeIpaClient(origin);
    await nextClient.login(username, loginForm.elements.password.value);
    loginForm.elements.password.value = "";
    client = nextClient;
    sessionLabel.textContent = `${username} @ ${origin}`;
    sessionBar.hidden = false;
    loginForm.hidden = true;
    workspace.hidden = false;
    await renderTab();
  } catch (err) {
    setAuthAlert("err", err instanceof Error ? err.message : String(err));
  } finally {
    busyAuth = false;
    loginBtn.disabled = false;
    loginBtn.textContent = "Sign in";
  }
};

refreshBtn.onclick = () => void renderTab();

logoutBtn.onclick = async () => {
  if (client) await client.logout();
  client = null;
  sessionBar.hidden = true;
  loginForm.hidden = false;
  workspace.hidden = true;
  tabPanel.innerHTML = "";
  setAuthAlert(null, "");
  await api.runtime.sendMessage({ type: "configureIpaOrigin", serverUrl: "" }).catch(() => {});
};

for (const btn of tabBtns) {
  btn.onclick = () => {
    activeTab = btn.dataset.tab;
    for (const b of tabBtns) b.setAttribute("aria-selected", String(b === btn));
    void renderTab();
  };
}

async function renderOverview() {
  const [pingRes, serversRes, segsRes, casRes] = await Promise.all([
    client.ping(),
    client.serverFind(),
    client.topologySegmentFind().catch(() => ({ result: [] })),
    client.caFind().catch(() => ({ result: [] })),
  ]);
  const servers = serversRes?.result ?? [];
  const segs = segsRes?.result ?? [];
  const cas = casRes?.result ?? [];
  tabPanel.innerHTML = `
    <div class="stat-grid">
      <div class="stat-card"><span class="stat-label">IPA Servers</span><span class="stat-value">${servers.length}</span></div>
      <div class="stat-card"><span class="stat-label">Topology Segments</span><span class="stat-value">${segs.length}</span></div>
      <div class="stat-card"><span class="stat-label">Certificate Authorities</span><span class="stat-value">${cas.length}</span></div>
      <div class="stat-card"><span class="stat-label">API Status</span><span class="stat-value" style="font-size:15px">${esc(pingRes?.summary ?? "Connected")}</span></div>
    </div>
    <div class="card stack">
      <div class="toolbar">
        <div>
          <strong>PQPN Tunnel Port Check</strong>
          <span class="muted" style="margin-left:6px;font-size:12px">via <code class="mono">/pqpn/v1/ws</code></span>
        </div>
        <button id="probe-ports" class="btn" type="button">Probe FreeIPA Ports</button>
      </div>
      <div id="probe-results" class="muted">Tests TCP reachability for HTTPS, LDAPS, LDAP, KDC, and SSH through the CDN-proof pqpn/v1 tunnel.</div>
    </div>
    <div class="card">
      <strong>IPA Servers</strong>
      <table class="data-table" style="margin-top:8px">
        <thead><tr><th>FQDN</th><th>Domain level</th><th>Roles</th></tr></thead>
        <tbody>
          ${servers.map((s) => `<tr><td class="mono">${esc(val(s.cn))}</td><td>${esc(val(s.ipamindomainlevel))}–${esc(val(s.ipamaxdomainlevel))}</td><td>${esc((s.enabled_role_servrole ?? []).join(", "))}</td></tr>`).join("") || '<tr><td colspan="3" class="empty-state">No servers</td></tr>'}
        </tbody>
      </table>
    </div>
    <div class="grid-2">
      <div class="card">
        <strong>Topology segments</strong>
        <table class="data-table" style="margin-top:8px">
          <thead><tr><th>Segment</th><th>Left ↔ Right</th></tr></thead>
          <tbody>
            ${segs.map((g) => `<tr><td class="mono">${esc(val(g.cn))}</td><td class="mono">${esc(val(g.iparepltoposegmentleftnode))} ↔ ${esc(val(g.iparepltoposegmentrightnode))}</td></tr>`).join("") || '<tr><td colspan="2" class="empty-state">None</td></tr>'}
          </tbody>
        </table>
      </div>
      <div class="card">
        <strong>Certificate Authorities</strong>
        <table class="data-table" style="margin-top:8px">
          <thead><tr><th>Name</th><th>Subject</th></tr></thead>
          <tbody>
            ${cas.map((c) => `<tr><td>${esc(val(c.cn))}</td><td class="mono">${esc(val(c.ipacasubjectdn))}</td></tr>`).join("") || '<tr><td colspan="2" class="empty-state">None</td></tr>'}
          </tbody>
        </table>
      </div>
    </div>`;

  const probeBtn = tabPanel.querySelector("#probe-ports");
  const probeOut = tabPanel.querySelector("#probe-results");
  if (probeBtn && probeOut) {
    probeBtn.onclick = async () => {
      probeBtn.disabled = true;
      probeOut.textContent = "Running ML-KEM/ML-DSA handshake over /pqpn/v1/ws…";
      try {
        const host = new URL(client.origin).hostname;
        const res = await api.runtime.sendMessage({
          type: "probeIpaPorts",
          host,
          ports: [443, 636, 389, 88, 22],
        });
        if (!res?.ok) throw new Error(res?.error ?? "Probe failed");
        probeOut.innerHTML = `<div class="chip-bar">${res.results
          .map(
            (r) =>
              `<span class="pill ${r.open ? "pill-ok" : "pill-err"}"><span class="pill-dot"></span>${PORT_LABELS[r.port] ?? r.port}: ${r.open ? `${r.latencyMs}ms` : "closed"}</span>`,
          )
          .join("")}</div>`;
      } catch (err) {
        probeOut.innerHTML = `<div class="alert alert-err">${esc(err instanceof Error ? err.message : String(err))}</div>`;
      } finally {
        probeBtn.disabled = false;
      }
    };
  }
}

async function renderUsers(query = "") {
  const res = await client.userFind(query);
  const users = res?.result ?? [];
  tabPanel.innerHTML = `
    <div class="card stack">
      <form id="user-search" class="row">
        <input name="q" value="${esc(query)}" placeholder="Search users by uid or name…" />
        <button class="btn" type="submit">Search</button>
      </form>
      <details class="panel-box">
        <summary>Add user</summary>
        <form id="user-add-form" class="stack">
          <div class="grid-2">
            <label class="field"><span class="field-label">Username (uid)</span><input name="uid" required /></label>
            <label class="field"><span class="field-label">Email</span><input name="mail" /></label>
            <label class="field"><span class="field-label">First name</span><input name="givenname" required /></label>
            <label class="field"><span class="field-label">Last name</span><input name="sn" required /></label>
          </div>
          <button class="btn btn-primary" type="submit" style="justify-self:start">Create user</button>
        </form>
      </details>
      <table class="data-table">
        <thead><tr><th>UID</th><th>Name</th><th>Status</th><th class="col-actions">Action</th></tr></thead>
        <tbody>
          ${users.map((u) => {
            const uid = val(u.uid);
            const disabled = Boolean(u.nsaccountlock);
            return `<tr>
              <td class="mono">${esc(uid)}</td>
              <td>${esc(val(u.cn))}</td>
              <td><span class="pill ${disabled ? "pill-err" : "pill-ok"}"><span class="pill-dot"></span>${disabled ? "Disabled" : "Active"}</span></td>
              <td class="col-actions"><button class="btn" data-toggle-user="${esc(uid)}" data-disabled="${disabled ? "1" : "0"}" type="button">${disabled ? "Enable" : "Disable"}</button></td>
            </tr>`;
          }).join("") || '<tr><td colspan="4" class="empty-state">No matching users</td></tr>'}
        </tbody>
      </table>
    </div>`;

  tabPanel.querySelector("#user-search").onsubmit = (e) => {
    e.preventDefault();
    void renderUsers(e.target.elements.q.value.trim()).catch((err) => setTabError(err.message));
  };
  tabPanel.querySelector("#user-add-form").onsubmit = async (e) => {
    e.preventDefault();
    setTabError("");
    const f = e.target.elements;
    try {
      await client.userAdd({
        uid: f.uid.value.trim(),
        givenname: f.givenname.value.trim(),
        sn: f.sn.value.trim(),
        mail: f.mail.value.trim(),
      });
      await renderUsers(query);
    } catch (err) {
      setTabError(err instanceof Error ? err.message : String(err));
    }
  };
  for (const btn of tabPanel.querySelectorAll("[data-toggle-user]")) {
    btn.onclick = async () => {
      setTabError("");
      try {
        if (btn.dataset.disabled === "1") await client.userEnable(btn.dataset.toggleUser);
        else await client.userDisable(btn.dataset.toggleUser);
        await renderUsers(query);
      } catch (err) {
        setTabError(err instanceof Error ? err.message : String(err));
      }
    };
  }
}

async function renderHosts(query = "", otpBanner = "") {
  const res = await client.hostFind(query);
  const hosts = res?.result ?? [];
  tabPanel.innerHTML = `
    <div class="card stack">
      ${otpBanner ? `<div class="alert alert-ok">${otpBanner}</div>` : ""}
      <form id="host-search" class="row">
        <input name="q" value="${esc(query)}" placeholder="Search hosts by FQDN…" />
        <button class="btn" type="submit">Search</button>
      </form>
      <details class="panel-box">
        <summary>Add host</summary>
        <form id="host-add-form" class="stack">
          <div class="grid-2">
            <label class="field"><span class="field-label">FQDN</span><input name="fqdn" required placeholder="client1.ipa.test" /></label>
            <label class="field"><span class="field-label">Description</span><input name="description" /></label>
          </div>
          <label class="row"><input name="random" type="checkbox" checked style="width:auto" /><span>Generate one-time enrollment password</span></label>
          <button class="btn btn-primary" type="submit" style="justify-self:start">Add host</button>
        </form>
      </details>
      <table class="data-table">
        <thead><tr><th>FQDN</th><th>Keytab</th><th class="col-actions">Action</th></tr></thead>
        <tbody>
          ${hosts.map((h) => {
            const fqdn = val(h.fqdn);
            return `<tr>
              <td class="mono">${esc(fqdn)}</td>
              <td><span class="pill ${h.has_keytab ? "pill-ok" : "pill-muted"}"><span class="pill-dot"></span>${h.has_keytab ? "Enrolled" : "Pending"}</span></td>
              <td class="col-actions"><button class="btn btn-danger" data-del-host="${esc(fqdn)}" type="button">Delete</button></td>
            </tr>`;
          }).join("") || '<tr><td colspan="3" class="empty-state">No matching hosts</td></tr>'}
        </tbody>
      </table>
    </div>`;

  tabPanel.querySelector("#host-search").onsubmit = (e) => {
    e.preventDefault();
    void renderHosts(e.target.elements.q.value.trim()).catch((err) => setTabError(err.message));
  };
  tabPanel.querySelector("#host-add-form").onsubmit = async (e) => {
    e.preventDefault();
    setTabError("");
    const f = e.target.elements;
    try {
      const created = await client.hostAdd(f.fqdn.value.trim(), {
        description: f.description.value.trim(),
        random: f.random.checked,
      });
      const otp = val(created?.result?.randompassword);
      const banner = otp ? `Host added. One-time password: <code class="mono">${esc(otp)}</code>` : "Host added.";
      await renderHosts(query, banner);
    } catch (err) {
      setTabError(err instanceof Error ? err.message : String(err));
    }
  };
  for (const btn of tabPanel.querySelectorAll("[data-del-host]")) {
    btn.onclick = async () => {
      setTabError("");
      try {
        await client.hostDel(btn.dataset.delHost);
        await renderHosts(query);
      } catch (err) {
        setTabError(err instanceof Error ? err.message : String(err));
      }
    };
  }
}

async function renderAccess() {
  const [groupsRes, hbacRes, dnsRes] = await Promise.all([
    client.groupFind(),
    client.hbacRuleFind(),
    client.dnsZoneFind().catch(() => ({ result: [] })),
  ]);
  const groups = groupsRes?.result ?? [];
  const rules = hbacRes?.result ?? [];
  const zones = dnsRes?.result ?? [];
  tabPanel.innerHTML = `
    <div class="grid-2">
      <div class="card">
        <strong>Groups (${groups.length})</strong>
        <table class="data-table" style="margin-top:8px">
          <thead><tr><th>Name</th><th>Description</th></tr></thead>
          <tbody>
            ${groups.map((g) => `<tr><td class="mono">${esc(val(g.cn))}</td><td>${esc(val(g.description))}</td></tr>`).join("") || '<tr><td colspan="2" class="empty-state">None</td></tr>'}
          </tbody>
        </table>
      </div>
      <div class="card">
        <strong>HBAC Rules (${rules.length})</strong>
        <table class="data-table" style="margin-top:8px">
          <thead><tr><th>Rule</th><th>Enabled</th></tr></thead>
          <tbody>
            ${rules.map((r) => `<tr><td class="mono">${esc(val(r.cn))}</td><td><span class="pill ${val(r.ipaenabledflag) ? "pill-ok" : "pill-muted"}">${val(r.ipaenabledflag) ? "Enabled" : "Disabled"}</span></td></tr>`).join("") || '<tr><td colspan="2" class="empty-state">None</td></tr>'}
          </tbody>
        </table>
      </div>
    </div>
    <div class="card">
      <strong>DNS Zones (${zones.length})</strong>
      <table class="data-table" style="margin-top:8px">
        <thead><tr><th>Zone</th><th>Authoritative NS</th></tr></thead>
        <tbody>
          ${zones.map((z) => `<tr><td class="mono">${esc(val(z.idnsname))}</td><td class="mono">${esc(val(z.idnssoamname))}</td></tr>`).join("") || '<tr><td colspan="2" class="empty-state">No DNS zones or DNS not configured</td></tr>'}
        </tbody>
      </table>
    </div>`;
}

function renderRpc() {
  tabPanel.innerHTML = `
    <div class="card stack">
      <div class="chip-bar">
        <span class="field-label" style="margin-right:4px">Examples:</span>
        ${RPC_PRESETS.map((p, i) => `<button class="chip" type="button" data-rpc-preset="${i}">${esc(p.label)}</button>`).join("")}
      </div>
      <form id="rpc-form" class="stack">
        <label class="field">
          <span class="field-label">Method</span>
          <input name="method" value="cert_find" required placeholder="user_find" />
        </label>
        <div class="grid-2">
          <label class="field">
            <span class="field-label">Args (JSON array)</span>
            <textarea name="args">[""]</textarea>
          </label>
          <label class="field">
            <span class="field-label">Options (JSON object)</span>
            <textarea name="options">{"sizelimit": 20}</textarea>
          </label>
        </div>
        <button class="btn btn-primary" type="submit" style="justify-self:start">Run RPC</button>
      </form>
      <pre id="rpc-out" class="rpc-out mono">Output will appear here.</pre>
    </div>`;
  const rpcForm = tabPanel.querySelector("#rpc-form");
  for (const chip of tabPanel.querySelectorAll("[data-rpc-preset]")) {
    chip.onclick = () => {
      const p = RPC_PRESETS[Number(chip.dataset.rpcPreset)];
      rpcForm.elements.method.value = p.method;
      rpcForm.elements.args.value = p.args;
      rpcForm.elements.options.value = p.opts;
    };
  }
  rpcForm.onsubmit = async (e) => {
    e.preventDefault();
    setTabError("");
    const f = e.target.elements;
    const out = tabPanel.querySelector("#rpc-out");
    try {
      const args = JSON.parse(f.args.value || "[]");
      const opts = JSON.parse(f.options.value || "{}");
      const res = await client.call(f.method.value.trim(), args, opts);
      out.textContent = JSON.stringify(res, null, 2);
    } catch (err) {
      setTabError(err instanceof Error ? err.message : String(err));
    }
  };
}

async function renderTab() {
  if (!client) return;
  setTabError("");
  try {
    if (activeTab === "overview") await renderOverview();
    else if (activeTab === "users") await renderUsers();
    else if (activeTab === "hosts") await renderHosts();
    else if (activeTab === "access") await renderAccess();
    else renderRpc();
  } catch (err) {
    setTabError(err instanceof Error ? err.message : String(err));
  }
}

initPrefill().catch(() => {});
setInterval(() => {
  if (!document.hidden) void refreshVpnStatus();
}, 5000);
document.addEventListener("visibilitychange", () => {
  if (!document.hidden) void refreshVpnStatus();
});
