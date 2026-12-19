// In-browser SSH terminal driven by xterm.js and WebCrypto SshClient over pqpn-ssh port.

import { FitAddon, Terminal } from "../lib/xterm.bundle.js";
import {
  SshClient,
  generateSshEd25519Key,
  importStoredSshEd25519Key,
  parseOpenSshPrivateKey,
} from "../lib/ssh-client.js";
import { activeProfile, clearSshKey, loadSshKey, saveSshKey } from "../lib/store.js";
import { applyAppVisibility } from "../lib/features.js";

applyAppVisibility();

const api = globalThis.browser ?? globalThis.chrome;
const form = document.getElementById("ssh-form");
const sessionBar = document.getElementById("session-bar");
const sessionTarget = document.getElementById("session-target");
const hostKeyChip = document.getElementById("host-key-chip");
const clearBtn = document.getElementById("clear-btn");
const connectBtn = document.getElementById("connect-btn");
const disconnectBtn = document.getElementById("disconnect-btn");
const sshPill = document.getElementById("ssh-pill");
const termKexEl = document.getElementById("term-kex");
const termSizeEl = document.getElementById("term-size");
const errEl = document.getElementById("ssh-error");
const openOptionsBtn = document.getElementById("open-options");
const authPasswordWrap = document.getElementById("auth-password-wrap");
const authBrowserKeyWrap = document.getElementById("auth-browser-key-wrap");
const authPemKeyWrap = document.getElementById("auth-pem-key-wrap");
const browserKeyFpEl = document.getElementById("browser-key-fp");
const genKeyBtn = document.getElementById("gen-key-btn");
const copyPubkeyBtn = document.getElementById("copy-pubkey-btn");
const resetKeyBtn = document.getElementById("reset-key-btn");
const keyFileInput = document.getElementById("key-file");

if (openOptionsBtn) {
  openOptionsBtn.onclick = () => api.runtime?.openOptionsPage?.();
}

const term = new Terminal({
  cursorBlink: true,
  fontSize: 13,
  fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace',
  theme: {
    background: "#0b1120",
    foreground: "#e2e8f0",
    cursor: "#60a5fa",
    selectionBackground: "rgba(96, 165, 250, 0.3)",
    black: "#1e293b",
    red: "#f87171",
    green: "#4ade80",
    yellow: "#facc15",
    blue: "#60a5fa",
    magenta: "#c084fc",
    cyan: "#22d3ee",
    white: "#f1f5f9",
  },
});
const fitAddon = new FitAddon();
term.loadAddon(fitAddon);
term.open(document.getElementById("terminal"));

function syncSizeLabel() {
  fitAddon.fit();
  termSizeEl.textContent = `xterm-256color · ${term.cols}×${term.rows}`;
}
syncSizeLabel();

const DEC = new TextDecoder();
const DEFAULT_KEX_LABEL = "SSH2 · mlkem768x25519-sha256 / curve25519-sha256 · aes256-gcm@openssh.com";
let port = null;
let ssh = null;
let currentFingerprint = "";
let storedBrowserKey = null;

function renderBrowserKeyState() {
  if (storedBrowserKey) {
    browserKeyFpEl.textContent = storedBrowserKey.fingerprint;
    genKeyBtn.textContent = "Regenerate";
    copyPubkeyBtn.hidden = false;
    resetKeyBtn.hidden = false;
  } else {
    browserKeyFpEl.textContent = "No key generated yet";
    genKeyBtn.textContent = "Generate Ed25519 Key";
    copyPubkeyBtn.hidden = true;
    resetKeyBtn.hidden = true;
  }
}

function syncAuthMode() {
  const mode = form.elements.authMode.value;
  authPasswordWrap.hidden = mode !== "password";
  authBrowserKeyWrap.hidden = mode !== "browser-key";
  authPemKeyWrap.hidden = mode !== "pem-key";
  form.elements.password.required = mode === "password";
}

form.elements.authMode.addEventListener("change", syncAuthMode);
syncAuthMode();

genKeyBtn.onclick = async () => {
  setError("");
  const generated = await generateSshEd25519Key("pqpn-browser");
  storedBrowserKey = {
    pkcs8B64: generated.pkcs8B64,
    pubB64: generated.pubB64,
    authorizedKey: generated.authorizedKey,
    fingerprint: generated.fingerprint,
  };
  await saveSshKey(storedBrowserKey);
  renderBrowserKeyState();
};

copyPubkeyBtn.onclick = () => {
  if (!storedBrowserKey?.authorizedKey) return;
  void navigator.clipboard?.writeText(storedBrowserKey.authorizedKey);
  const prev = copyPubkeyBtn.textContent;
  copyPubkeyBtn.textContent = "Copied!";
  setTimeout(() => {
    copyPubkeyBtn.textContent = prev;
  }, 1200);
};

resetKeyBtn.onclick = async () => {
  await clearSshKey();
  storedBrowserKey = null;
  renderBrowserKeyState();
};

keyFileInput.addEventListener("change", async () => {
  const file = keyFileInput.files?.[0];
  if (!file) return;
  form.elements.privateKeyPem.value = await file.text();
  keyFileInput.value = "";
});

loadSshKey()
  .then((k) => {
    storedBrowserKey = k;
    renderBrowserKeyState();
  })
  .catch(() => {});

function setError(msg) {
  errEl.hidden = !msg;
  errEl.textContent = msg || "";
}

function setStatus(kind, text) {
  sshPill.className = `pill ${kind}`;
  sshPill.innerHTML = `<span class="pill-dot"></span>${text}`;
}

function openPortStream(host, targetPort) {
  return new Promise((resolve, reject) => {
    const p = api.runtime.connect({ name: "pqpn-ssh" });
    port = p;
    let handlers = { onData: null, onClose: null };
    let settled = false;

    p.onMessage.addListener((msg) => {
      if (msg.type === "opened" && !settled) {
        settled = true;
        resolve({
          setHandlers(h) {
            handlers = h;
          },
          send(bytes) {
            p.postMessage({ type: "data", bytes });
            return Promise.resolve();
          },
          close() {
            try {
              p.postMessage({ type: "close" });
              p.disconnect();
            } catch {
              // Ignore close errors.
            }
            return Promise.resolve();
          },
        });
      } else if (msg.type === "data") {
        handlers.onData?.(msg.bytes instanceof Uint8Array ? msg.bytes : new Uint8Array(msg.bytes));
      } else if (msg.type === "close") {
        handlers.onClose?.();
      } else if (msg.type === "error") {
        const err = new Error(msg.error || "SSH tunnel error");
        if (!settled) {
          settled = true;
          reject(err);
        } else {
          setError(err.message);
          handlers.onClose?.();
        }
      }
    });

    p.onDisconnect.addListener(() => {
      if (!settled) {
        settled = true;
        reject(new Error("Background SSH port disconnected"));
      } else {
        handlers.onClose?.();
      }
    });

    p.postMessage({ type: "open", host, port: targetPort });
  });
}

async function disconnect() {
  if (ssh) {
    await ssh.close();
    ssh = null;
  }
  if (port) {
    try {
      port.disconnect();
    } catch {
      // Ignore disconnect errors.
    }
    port = null;
  }
  form.hidden = false;
  sessionBar.hidden = true;
  connectBtn.disabled = false;
  connectBtn.textContent = "Connect";
  termKexEl.textContent = DEFAULT_KEX_LABEL;
  setStatus("pill-muted", "Disconnected");
}

disconnectBtn.onclick = () => void disconnect();
clearBtn.onclick = () => term.clear();
hostKeyChip.onclick = () => {
  if (!currentFingerprint) return;
  void navigator.clipboard?.writeText(currentFingerprint);
  const prev = hostKeyChip.textContent;
  hostKeyChip.textContent = "Copied!";
  setTimeout(() => {
    hostKeyChip.textContent = prev;
  }, 1200);
};

term.onData((data) => {
  if (ssh) void ssh.write(data);
});

window.addEventListener("resize", () => {
  syncSizeLabel();
  if (ssh) void ssh.resize(term.cols, term.rows);
});

form.onsubmit = async (event) => {
  event.preventDefault();
  setError("");
  await disconnect();
  syncSizeLabel();

  const f = form.elements;
  const host = f.host.value.trim();
  const targetPort = Number(f.port.value);
  const username = f.username.value.trim();
  const authMode = f.authMode.value;
  const password = f.password.value;
  const pinnedFingerprint = f.pinnedFingerprint.value.trim();

  let privateKey = null;
  try {
    if (authMode === "browser-key") {
      if (!storedBrowserKey) {
        throw new Error("Generate a Browser Ed25519 Key first");
      }
      privateKey = await importStoredSshEd25519Key(storedBrowserKey);
    } else if (authMode === "pem-key") {
      privateKey = await parseOpenSshPrivateKey(f.privateKeyPem.value);
    }
  } catch (err) {
    setError(err instanceof Error ? err.message : String(err));
    return;
  }

  connectBtn.disabled = true;
  connectBtn.textContent = "Connecting…";
  setStatus("pill-warn", "Connecting…");
  hostKeyChip.hidden = true;
  term.clear();
  term.writeln(`\x1b[90mConnecting to ${username}@${host}:${targetPort} over PQPN /pqpn/v1/ws…\x1b[0m`);

  try {
    const stream = await openPortStream(host, targetPort);
    const client = new SshClient();
    ssh = client;
    const { fingerprint, kexAlgorithm, authMethod } = await client.connect({
      stream,
      username,
      password: authMode === "password" ? password : "",
      privateKey,
      cols: term.cols,
      rows: term.rows,
      pinnedFingerprint,
      onHostKey: (fp) => {
        currentFingerprint = fp;
        hostKeyChip.hidden = false;
        hostKeyChip.textContent = fp;
      },
      onData: (chunk) => {
        term.write(DEC.decode(chunk, { stream: true }));
      },
      onClose: () => {
        term.writeln("\r\n\x1b[90m[SSH session closed]\x1b[0m");
        void disconnect();
      },
    });
    f.password.value = "";
    f.privateKeyPem.value = "";
    sessionTarget.textContent = `${username}@${host}:${targetPort}`;
    form.hidden = true;
    sessionBar.hidden = false;
    syncSizeLabel();
    void client.resize(term.cols, term.rows);
    termKexEl.textContent = `SSH2 · ${kexAlgorithm} · aes256-gcm@openssh.com · ${authMethod}`;
    setStatus("pill-ok", `Connected (${fingerprint.slice(0, 18)}…)`);
    term.focus();
  } catch (err) {
    setError(err instanceof Error ? err.message : String(err));
    await disconnect();
  }
};

activeProfile()
  .then((prof) => {
    if (prof?.ipaServer && !form.elements.host.value) {
      try {
        form.elements.host.value = new URL(prof.ipaServer).hostname;
      } catch {
        // Ignore invalid URL.
      }
    }
  })
  .catch(() => {});
