// FreeIPA LDAPv3 Directory Browser UI.

import { entryToLdif } from "../lib/ldap.js";
import { activeProfile } from "../lib/store.js";
import { applyAppVisibility } from "../lib/features.js";

applyAppVisibility();

const api = globalThis.browser ?? globalThis.chrome;
const form = document.getElementById("ldap-form");
const searchBtn = document.getElementById("search-btn");
const errEl = document.getElementById("ldap-error");
const toolbarEl = document.getElementById("results-toolbar");
const metaEl = document.getElementById("results-meta");
const filterInput = document.getElementById("filter-results");
const expandAllBtn = document.getElementById("expand-all");
const collapseAllBtn = document.getElementById("collapse-all");
const copyAllBtn = document.getElementById("copy-all-ldif");
const resultsEl = document.getElementById("results");
const vpnPill = document.getElementById("vpn-pill");
const openOptionsBtn = document.getElementById("open-options");
const presetChips = [...document.querySelectorAll("[data-preset]")];

if (openOptionsBtn) {
  openOptionsBtn.onclick = () => api.runtime?.openOptionsPage?.();
}

let detectedBaseDn = "";
let lastEntries = [];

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

async function init() {
  const prof = await activeProfile();
  if (prof) {
    if (prof.serverPeerId) {
      vpnPill.className = "pill pill-ok";
      vpnPill.innerHTML = `<span class="pill-dot"></span>PQPN WS: ${esc(prof.name)}`;
    } else {
      vpnPill.className = "pill pill-warn";
      vpnPill.innerHTML = `<span class="pill-dot"></span>Set Gateway PeerId in Settings`;
    }
    if (prof.ipaServer && !form.elements.host.value) {
      try {
        form.elements.host.value = new URL(prof.ipaServer).hostname;
      } catch {
        // Ignore invalid URL.
      }
    }
  }
}

function renderEntries(entries) {
  const q = filterInput.value.trim().toLowerCase();
  const visible = q
    ? entries.filter(
        (e) =>
          e.dn.toLowerCase().includes(q) ||
          Object.entries(e.attributes).some(
            ([k, vals]) =>
              k.toLowerCase().includes(q) || vals.some((v) => v.toLowerCase().includes(q)),
          ),
      )
    : entries;

  if (visible.length === 0) {
    resultsEl.innerHTML = '<div class="card empty-state">No matching entries.</div>';
    return;
  }

  resultsEl.innerHTML = visible
    .map(
      (entry, idx) => `
    <details class="entry"${idx === 0 ? " open" : ""}>
      <summary>
        <span class="mono"><strong>${esc(entry.dn || "(RootDSE)")}</strong></span>
        <button class="btn" type="button" data-copy-ldif="${idx}" style="padding:3px 9px;font-size:12px">Copy LDIF</button>
      </summary>
      <table class="data-table">
        <tbody>
          ${Object.entries(entry.attributes)
            .map(
              ([k, vals]) =>
                `<tr><th class="mono">${esc(k)}</th><td class="mono">${vals.map(esc).join("<br />")}</td></tr>`,
            )
            .join("")}
        </tbody>
      </table>
    </details>`,
    )
    .join("");

  for (const btn of resultsEl.querySelectorAll("[data-copy-ldif]")) {
    btn.onclick = (e) => {
      e.preventDefault();
      const entry = visible[Number(btn.dataset.copyLdif)];
      void navigator.clipboard?.writeText(entryToLdif(entry));
      btn.textContent = "Copied";
      setTimeout(() => {
        btn.textContent = "Copy LDIF";
      }, 1200);
    };
  }
}

async function runQuery() {
  setError("");
  searchBtn.disabled = true;
  searchBtn.textContent = "Querying…";
  try {
    const f = form.elements;
    const attributes = f.attributes.value
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const res = await api.runtime.sendMessage({
      type: "ldapQuery",
      host: f.host.value.trim(),
      port: Number(f.port.value),
      bindDn: f.bindDn.value.trim(),
      password: f.password.value,
      baseDn: f.baseDn.value.trim(),
      scope: f.scope.value,
      filter: f.filter.value.trim(),
      attributes: attributes.length ? attributes : ["*"],
      sizeLimit: Number(f.sizeLimit.value),
    });
    if (!res?.ok) throw new Error(res?.error ?? "LDAP query failed");

    lastEntries = res.entries ?? [];
    if (!f.baseDn.value.trim() && lastEntries[0]?.attributes?.defaultNamingContext?.[0]) {
      detectedBaseDn = lastEntries[0].attributes.defaultNamingContext[0];
    }

    toolbarEl.hidden = false;
    metaEl.textContent = `${lastEntries.length} entries (code ${res.resultCode}${res.diagnosticMessage ? `: ${res.diagnosticMessage}` : ""})`;
    renderEntries(lastEntries);
  } catch (err) {
    setError(err instanceof Error ? err.message : String(err));
  } finally {
    searchBtn.disabled = false;
    searchBtn.textContent = "Search";
  }
}

for (const btn of presetChips) {
  btn.onclick = () => {
    for (const c of presetChips) c.classList.toggle("active", c === btn);
    const base = detectedBaseDn || form.elements.baseDn.value.trim() || "dc=example,dc=test";
    const preset = btn.dataset.preset;
    const f = form.elements;
    if (preset === "rootdse") {
      f.baseDn.value = "";
      f.scope.value = "base";
      f.filter.value = "(objectClass=*)";
      f.attributes.value = "*, +";
    } else if (preset === "users") {
      f.baseDn.value = `cn=users,cn=accounts,${base}`;
      f.scope.value = "one";
      f.filter.value = "(objectClass=person)";
      f.attributes.value = "uid, cn, mail, nsAccountLock";
    } else if (preset === "groups") {
      f.baseDn.value = `cn=groups,cn=accounts,${base}`;
      f.scope.value = "one";
      f.filter.value = "(objectClass=groupOfNames)";
      f.attributes.value = "cn, description, member";
    } else if (preset === "hosts") {
      f.baseDn.value = `cn=computers,cn=accounts,${base}`;
      f.scope.value = "one";
      f.filter.value = "(objectClass=ipaHost)";
      f.attributes.value = "fqdn, enrolledBy, description";
    } else if (preset === "repl") {
      f.baseDn.value = "cn=mapping tree,cn=config";
      f.scope.value = "sub";
      f.filter.value = "(objectClass=nsds5ReplicationAgreement)";
      f.attributes.value = "cn, nsDS5ReplicaHost, nsds5replicaLastUpdateStatus";
    } else if (preset === "hbac") {
      f.baseDn.value = `cn=hbac,${base}`;
      f.scope.value = "one";
      f.filter.value = "(objectClass=ipaHBACRule)";
      f.attributes.value = "cn, ipaEnabledFlag, accessRuleType";
    }
    if (f.host.value.trim()) void runQuery();
  };
}

filterInput.oninput = () => renderEntries(lastEntries);
expandAllBtn.onclick = () => {
  for (const el of resultsEl.querySelectorAll("details.entry")) el.open = true;
};
collapseAllBtn.onclick = () => {
  for (const el of resultsEl.querySelectorAll("details.entry")) el.open = false;
};
copyAllBtn.onclick = () => {
  const all = lastEntries.map(entryToLdif).join("\n\n");
  void navigator.clipboard?.writeText(all);
  copyAllBtn.textContent = "Copied";
  setTimeout(() => {
    copyAllBtn.textContent = "Copy all LDIF";
  }, 1200);
};

form.onsubmit = (event) => {
  event.preventDefault();
  void runQuery();
};

init().catch(() => {});
