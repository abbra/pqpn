// Options page: manage saved PQPN gateway profiles in local extension storage.

import { get, list, remove, save, setActive } from "../lib/store.js";
import { failureAdvice } from "../lib/notice.js";
import { redeemBrowserInvite } from "../lib/invite.js";

const api = globalThis.browser ?? globalThis.chrome;
const form = document.getElementById("profile-form");
const listEl = document.getElementById("profile-list");
const errorEl = document.getElementById("error");
const feedbackEl = document.getElementById("feedback");
const formTitleEl = document.getElementById("form-title");
const submitBtn = document.getElementById("submit-btn");
const testBtn = document.getElementById("test-btn");
const cancelBtn = document.getElementById("cancel-btn");
const toggleTokenBtn = document.getElementById("toggle-token");
const advancedEl = document.getElementById("advanced-section");
const clientPeerIdEl = document.getElementById("client-peer-id");

let profiles = [];

const inviteForm = document.getElementById("invite-form");
if (inviteForm) {
  inviteForm.onsubmit = async (event) => {
    event.preventDefault();
    const result = document.getElementById("invite-result");
    const button = inviteForm.querySelector('button[type="submit"]');
    button.disabled = true;
    result.textContent = "Redeeming invite…";
    try {
      const profile = await redeemBrowserInvite(inviteForm.elements.invite.value);
      await save({ ...profile, id: crypto.randomUUID(), name: profile.host, httpsOnly: true, active: false });
      inviteForm.reset();
      await render();
      result.textContent = "Gateway profile added. Select it to connect.";
    } catch (err) {
      result.textContent = err instanceof Error ? err.message : String(err);
    } finally {
      button.disabled = false;
    }
  };
}

function normalizeSha256(value) {
  return String(value ?? "").replace(/[:\s]/g, "").toLowerCase();
}

export function parseGatewayAddress(raw) {
  const input = String(raw ?? "").trim();
  if (!input) return { host: "", port: null };
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(input)) {
    try {
      const u = new URL(input);
      return {
        host: u.hostname.replace(/^\[|\]$/g, ""),
        port: u.port ? Number(u.port) : null,
      };
    } catch {
      return { host: input, port: null };
    }
  }
  const bracketed = input.match(/^\[([^\]]+)\]:(\d+)$/);
  if (bracketed) {
    return { host: bracketed[1], port: Number(bracketed[2]) };
  }
  const colonIdx = input.indexOf(":");
  if (colonIdx > 0 && colonIdx === input.lastIndexOf(":")) {
    const maybePort = Number(input.slice(colonIdx + 1));
    if (Number.isInteger(maybePort) && maybePort >= 1 && maybePort <= 65535) {
      return { host: input.slice(0, colonIdx), port: maybePort };
    }
  }
  return { host: input.replace(/^\[|\]$/g, ""), port: null };
}

function setError(msg) {
  errorEl.textContent = msg;
  if ("hidden" in errorEl) errorEl.hidden = !msg;
}

function setFeedback(kind, html) {
  if (!feedbackEl) return;
  if (!html) {
    feedbackEl.hidden = true;
    feedbackEl.className = "";
    feedbackEl.innerHTML = "";
    return;
  }
  feedbackEl.hidden = false;
  feedbackEl.className = `alert ${kind === "ok" ? "alert-ok" : "alert-err"}`;
  feedbackEl.innerHTML = html;
}

function setEditing(editing) {
  if (formTitleEl) formTitleEl.textContent = editing ? "Edit profile" : "Add gateway profile";
  if (submitBtn) submitBtn.textContent = editing ? "Update profile" : "Save profile";
  if (cancelBtn) cancelBtn.hidden = !editing;
}

function resetForm() {
  form.reset();
  if (form.elements.id) form.elements.id.value = "";
  if (form.elements.port) form.elements.port.value = "8444";
  if (form.elements.httpsOnly) form.elements.httpsOnly.checked = true;
  if (form.elements.token) form.elements.token.type = "password";
  if (toggleTokenBtn) toggleTokenBtn.textContent = "Show";
  if (advancedEl) advancedEl.open = false;
  setEditing(false);
}

function applyParsedHost() {
  const hostInput = form.elements.host;
  const portInput = form.elements.port;
  if (!hostInput) return;
  const parsed = parseGatewayAddress(hostInput.value);
  if (parsed.host) hostInput.value = parsed.host;
  if (parsed.port && portInput) portInput.value = String(parsed.port);
}

function readFormProfile() {
  applyParsedHost();
  const el = form.elements;
  const name = el.name.value.trim();
  const host = el.host.value.trim().replace(/^\[|\]$/g, "");
  const port = Number(el.port.value);
  const token = el.token.value.trim();
  const tlsCertSha256 = normalizeSha256(el.tlsCertSha256.value);
  const httpsOnly = Boolean(el.httpsOnly.checked);
  const ipaServer = String(el.ipaServer?.value ?? "").trim();
  const serverPeerId = normalizeSha256(el.serverPeerId?.value);
  return { name, host, port, token, tlsCertSha256, httpsOnly, ipaServer, serverPeerId };
}

function validateFormProfile(p, requireName = true) {
  if (requireName && !p.name) {
    return "Enter a profile name.";
  }
  if (!p.host || /[\s/\\?#]/.test(p.host) || p.host.includes("://")) {
    return "Enter a valid gateway hostname or IP address.";
  }
  if (!Number.isInteger(p.port) || p.port < 1 || p.port > 65535) {
    return "Enter a gateway port between 1 and 65535.";
  }
  if (!p.token) {
    return "Enter the gateway access token from `pqpn browser-token`.";
  }
  if (p.tlsCertSha256 && !/^[0-9a-f]{64}$/.test(p.tlsCertSha256)) {
    return "TLS cert SHA-256 must be 64 hex characters.";
  }
  if (p.serverPeerId && !/^[0-9a-f]{64}$/.test(p.serverPeerId)) {
    return "Gateway PeerId must be 64 hex characters.";
  }
  if (p.ipaServer) {
    try {
      const u = new URL(p.ipaServer);
      if (u.protocol !== "https:") return "FreeIPA server URL must use https://.";
    } catch {
      return "FreeIPA server URL must be a valid https:// URL.";
    }
  }
  return null;
}

async function change(action, profileId) {
  setError("");
  try {
    await action();
    const result = await api.runtime.sendMessage({ type: "profilesChanged", profileId });
    if (!result?.ok) throw new Error(result?.error ?? "Failed to update connection");
  } catch (err) {
    setError(err instanceof Error ? err.message : String(err));
  }
  try {
    await render();
  } catch (err) {
    setError(err instanceof Error ? err.message : String(err));
  }
}

function esc(s) {
  return String(s).replace(
    /[&<>"']/g,
    (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c],
  );
}

async function render() {
  profiles = await list();
  if (profiles.length === 0) {
    listEl.innerHTML = '<li class="card muted">No profiles yet — add one above.</li>';
    return;
  }
  listEl.innerHTML = profiles
    .map(
      (p) => `
    <li class="card profile-item">
      <label>
        <input type="radio" name="active" value="${esc(p.id)}"${p.active ? " checked" : ""} />
        <span class="profile-meta">
          <strong>${esc(p.name)}</strong>
          <span class="mono muted">${esc(p.host)}:${esc(p.port)}</span>
          <span class="profile-badges">
            <span class="pill pill-muted">${p.httpsOnly !== false ? "HTTPS-only" : "HTTP+HTTPS"}</span>
            ${p.tlsCertSha256 ? '<span class="pill pill-ok">Cert pinned</span>' : ""}
          </span>
        </span>
      </label>
      <button class="btn" type="button" data-edit="${esc(p.id)}">Edit</button>
      <button class="btn btn-danger" type="button" data-delete="${esc(p.id)}">Delete</button>
    </li>`,
    )
    .join("");

  for (const radio of listEl.querySelectorAll('input[name="active"]')) {
    radio.onchange = () => change(async () => {
      await setActive(radio.value);
    }, radio.value);
  }
  for (const btn of listEl.querySelectorAll("[data-edit]")) {
    btn.onclick = async () => {
      try {
        const p = await get(btn.dataset.edit);
        if (!p) return;
        form.elements.id.value = p.id;
        form.elements.name.value = p.name;
        form.elements.host.value = p.host;
        form.elements.port.value = p.port;
        form.elements.token.value = p.token ?? "";
        form.elements.tlsCertSha256.value = p.tlsCertSha256 ?? "";
        form.elements.httpsOnly.checked = p.httpsOnly !== false;
        if (form.elements.ipaServer) form.elements.ipaServer.value = p.ipaServer ?? "";
        if (form.elements.serverPeerId) form.elements.serverPeerId.value = p.serverPeerId ?? "";
        if (advancedEl) {
          advancedEl.open =
            Boolean(p.tlsCertSha256 || p.ipaServer || p.serverPeerId) || p.httpsOnly === false;
        }
        setEditing(true);
        setFeedback(null, "");
      } catch (err) {
        setError(err instanceof Error ? err.message : String(err));
      }
    };
  }
  for (const btn of listEl.querySelectorAll("[data-delete]")) {
    btn.onclick = () => {
      if (!confirm("Delete this profile and its access token? This cannot be undone.")) return;
      return change(async () => {
        await remove(btn.dataset.delete);
        if (form.elements.id.value === btn.dataset.delete) resetForm();
      });
    };
  }
}

if (toggleTokenBtn && form.elements.token) {
  toggleTokenBtn.onclick = () => {
    const show = form.elements.token.type === "password";
    form.elements.token.type = show ? "text" : "password";
    toggleTokenBtn.textContent = show ? "Hide" : "Show";
  };
}

if (cancelBtn) {
  cancelBtn.onclick = () => {
    resetForm();
    setError("");
    setFeedback(null, "");
  };
}

if (form.elements.host && typeof form.elements.host.addEventListener === "function") {
  form.elements.host.addEventListener("blur", applyParsedHost);
}

if (testBtn) {
  testBtn.onclick = async () => {
    setError("");
    setFeedback(null, "");
    const p = readFormProfile();
    const validationError = validateFormProfile(p, false);
    if (validationError) {
      setError(validationError);
      return;
    }
    testBtn.disabled = true;
    testBtn.textContent = "Testing…";
    try {
      const res = await api.runtime.sendMessage({ type: "testProfile", profile: p });
      if (!res?.ok) throw new Error(res?.error ?? "Connection test failed");
      const peerText = res.gatewayPeerId ? `Gateway ${esc(res.gatewayPeerId.slice(0, 12))}…` : "Gateway";
      const pinBtn = res.tlsCertSha256 && !p.tlsCertSha256
        ? ` <button id="pin-cert" class="btn" type="button" style="margin-left:8px;padding:2px 8px">Pin cert</button>`
        : "";
      setFeedback("ok", `Connected to <strong>${peerText}</strong>.${pinBtn}`);
      const pinEl = feedbackEl?.querySelector("#pin-cert");
      if (pinEl) {
        pinEl.onclick = () => {
          form.elements.tlsCertSha256.value = res.tlsCertSha256;
          if (advancedEl) advancedEl.open = true;
          pinEl.remove();
        };
      }
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      const advice = failureAdvice(message);
      setFeedback("err", esc(advice ? `${advice.advice} Details: ${message}` : message));
    } finally {
      testBtn.disabled = false;
      testBtn.textContent = "Test connection";
    }
  };
}

form.onsubmit = (event) => {
  event.preventDefault();
  setFeedback(null, "");
  const p = readFormProfile();
  const validationError = validateFormProfile(p, true);
  if (validationError) {
    setError(validationError);
    return;
  }
  const el = form.elements;
  return change(async () => {
    const existing = el.id.value ? await get(el.id.value) : null;
    await save({
      id: el.id.value || crypto.randomUUID(),
      ...p,
      active: existing ? existing.active : profiles.length === 0,
    });
    resetForm();
  });
};

render().catch((err) => {
  listEl.innerHTML = `<li class="card muted">${esc(err instanceof Error ? err.message : String(err))}</li>`;
});

if (clientPeerIdEl && api.runtime?.sendMessage) {
  api.runtime
    .sendMessage({ type: "getIdentity" })
    .then((res) => {
      clientPeerIdEl.textContent = res?.ok ? res.peerId : (res?.error ?? "Unavailable");
    })
    .catch(() => {
      clientPeerIdEl.textContent = "Unavailable";
    });
}
