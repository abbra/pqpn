// Pure-JS NDJSON RPC client for the pqpn-mgmt/v1 gateway management protocol
// running over a pqpn/v1 TcpOpen stream targeting "@pqpn-mgmt".

const ENC = new TextEncoder();
const DEC = new TextDecoder();

export async function runMgmtRpc(stream, method, params = {}, timeoutMs = 5000) {
  const payload = JSON.stringify({ id: 1, method, params }) + "\n";

  return new Promise((resolve, reject) => {
    let settled = false;
    let buf = "";
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      reject(new Error(`Management RPC '${method}' timed out`));
    }, timeoutMs);

    const finish = (err, res) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (err) reject(err);
      else resolve(res);
    };

    stream.setHandlers({
      onData: (chunk) => {
        buf += DEC.decode(chunk, { stream: true });
        const nl = buf.indexOf("\n");
        if (nl < 0) return;
        const line = buf.slice(0, nl).trim();
        try {
          const parsed = JSON.parse(line);
          if (!parsed?.ok) {
            finish(new Error(parsed?.error || `Management RPC '${method}' failed`));
          } else {
            finish(null, parsed.result);
          }
        } catch (err) {
          finish(new Error(`Invalid management RPC response: ${err.message}`));
        }
      },
      onClose: () => {
        finish(new Error("Gateway refused or closed @pqpn-mgmt stream (check observer_peers / admin_peers)"));
      },
    });

    stream.send(ENC.encode(payload)).catch((err) => finish(err));
  });
}

const shortDigest = (d) => `sha256:${d.length > 23 ? `${d.slice(0, 14)}…${d.slice(-8)}` : d}`;

/** Rows `{digest, label, expiry, lastUsed}` for `browser_tokens.list` (older gateways send only digests). */
export function tokenRows(state, nowSecs = Date.now() / 1000) {
  const metas = new Map((state.tokens || []).map((t) => [t.digest, t]));
  return (state.digests || []).map((digest) => {
    const m = metas.get(digest) || {};
    return {
      digest,
      label: m.label || "",
      expiry: m.expired
        ? "expired"
        : m.expires_at
          ? `in ${formatUptime(m.expires_at - nowSecs)}`
          : "never",
      lastUsed: m.last_used ? `${formatUptime(nowSecs - m.last_used)} ago` : "never",
      short: shortDigest(digest),
    };
  });
}

export const shortId = (id) => (id && id.length > 19 ? `${id.slice(0, 12)}…${id.slice(-6)}` : id || "");

/**
 * Rows `{peerId, label, detail, listed, suspended, revoked}` for `peers.list`. A suspended device outside
 * the allowlist (it uses a certificate, or was removed) is listed too, so that it can be resumed.
 * Revoked devices come last.
 */
export function peerRows(state, nowSecs = Date.now() / 1000) {
  const revoked = state.revoked_peers || [];
  const active = (p) => !revoked.some((r) => r.peer_id === p);
  const listed = (state.peers || []).filter(active);
  const suspended = (state.suspended_peers || []).filter(active);
  const others = suspended.filter((p) => !listed.includes(p)).sort();
  const rows = [...listed, ...others].map((peerId) => {
    const notes = [];
    if (suspended.includes(peerId)) notes.push("suspended");
    if (state.unverifiable_peers?.includes(peerId)) notes.push("unverifiable");
    const routes = state.peer_routes?.[peerId];
    if (routes?.length) notes.push(`routes: ${routes.join(", ")}`);
    const deadline = state.peer_expiry?.[peerId];
    if (deadline != null) {
      notes.push(deadline > nowSecs ? `access ends in ${formatUptime(deadline - nowSecs)}` : "access expired");
    }
    if (!listed.includes(peerId)) notes.push("not in the allowlist");
    return {
      peerId,
      label: state.peer_labels?.[peerId] || "",
      detail: notes.join(" · ") || "authorized",
      listed: listed.includes(peerId),
      suspended: suspended.includes(peerId),
      revoked: false,
    };
  });
  return rows.concat(revoked.map((r) => ({
    peerId: r.peer_id,
    label: r.label || "",
    detail: r.revoked_unix ? `revoked ${formatUptime(nowSecs - r.revoked_unix)} ago` : "revoked",
    listed: false,
    suspended: false,
    revoked: true,
  })));
}

/** What to tell the user after `peers.revoke`; empty when there is nothing left to do. */
export function revokeNotice(res) {
  return res.admission?.other_sources
    ? "Device revoked. Its user may still enroll another device through kuipa or a certificate."
    : "";
}

/** What to tell the user after `peers.suspend`; empty when the suspension outlives a restart. */
export function suspendNotice(res) {
  return "suspended" in res && !res.persistent
    ? "Suspended until the gateway restarts (suspended_file is not set there)."
    : "";
}

/** The question asked before a device from `enrollments.list` is let in. */
export function approveQuestion(item) {
  const text = `Approve “${item.label}”? It can then connect. Check that this is the ID the device shows:\n\n${item.peer_id}`;
  return item.replaces ? `${text}\n\nThe device it replaces, ${shortId(item.replaces)}, loses access.` : text;
}

const HISTORY_EVENTS = {
  minted: "Invite created",
  redeemed: "Device joined",
  pending: "Device asked to join",
  approved: "Device approved",
  denied: "Device denied",
  revoked: "Invite revoked",
  replaced: "Device replaced",
  "device-revoked": "Device revoked",
};

/** Rows `{unix, event, label, detail}` for `invites.history`, newest first. */
export function historyRows(state) {
  return (state.events || []).toReversed().map((e) => ({
    unix: e.unix,
    event: Object.hasOwn(HISTORY_EVENTS, e.event) ? HISTORY_EVENTS[e.event] : e.event,
    label: e.label === "-" ? "" : e.label || "",
    detail: [["device", e.peer_id], ["replaces", e.replaces], ["by", e.actor]]
      .filter(([, id]) => id)
      .map(([name, id]) => `${name} ${shortId(id)}`)
      .join(" · "),
  }));
}

/** `browser_tokens.create` params; a zero or empty lifetime means the token never expires. */
export function tokenMintParams(label, ttlMinutes) {
  const params = {};
  if (label && label.trim()) params.label = label.trim();
  if (ttlMinutes > 0) params.ttl_secs = String(ttlMinutes * 60);
  return params;
}

export function formatUptime(secs) {
  const n = Math.max(0, Math.floor(Number(secs) || 0));
  const d = Math.floor(n / 86400);
  const h = Math.floor((n % 86400) / 3600);
  const m = Math.floor((n % 3600) / 60);
  const s = n % 60;
  if (d > 0) return `${d}d ${h}h ${m}m`;
  if (h > 0) return `${h}h ${m}m ${s}s`;
  if (m > 0) return `${m}m ${s}s`;
  return `${s}s`;
}

/** Rows for registered hosts from `screenshare.list`. */
export function screenshareHostRows(state, nowSecs = Date.now() / 1000) {
  return (state?.hosts || []).map((h) => {
    const peerId = String(h.peer_id || "");
    const name = String(h.name || "");
    const profiles = (h.profiles || []).map((p) => String(p.name || "")).filter(Boolean);
    const backends = (h.backends || []).map(String).filter(Boolean);
    const active = Number(h.active_sessions || 0);
    const limit = Number(h.max_sessions || 0);
    const connected = Number(h.connected_unix || 0);
    return {
      peerId,
      shortPeerId: shortId(peerId),
      name,
      selector: name || peerId,
      osArch: h.arch ? `${h.os || "unknown"}/${h.arch}` : String(h.os || "unknown"),
      usage: limit ? `${active}/${limit}` : String(active),
      profiles,
      backends,
      uptime: connected > 0 && nowSecs >= connected ? formatUptime(nowSecs - connected) : "-",
    };
  });
}

/** Rows for active/detached sessions from `screenshare.list`. */
export function screenshareSessionRows(state, nowSecs = Date.now() / 1000) {
  return (state?.sessions || []).map((s) => {
    const sessionId = String(s.session_id || "");
    const hostPeerId = String(s.host_peer_id || "");
    const viewerPeerId = String(s.viewer_peer_id || "");
    const caps = s.capabilities || {};
    const notes = [String(s.backend || "rdp")];
    if (s.persistent) notes.push("persistent");
    if (caps.view_only) notes.push("view-only");
    if (caps.clipboard && caps.clipboard !== "disabled") notes.push(`clipboard:${caps.clipboard}`);
    if (caps.audio) notes.push("audio");
    const created = Number(s.created_unix || 0);
    return {
      sessionId,
      shortSessionId: shortId(sessionId),
      hostName: String(s.host_name || "") || shortId(hostPeerId),
      viewerName: String(s.viewer_name || "") || shortId(viewerPeerId),
      profile: String(s.profile || "desktop"),
      state: String(s.state || "active"),
      detail: notes.join(" · "),
      age: created > 0 && nowSecs >= created ? formatUptime(nowSecs - created) : "-",
    };
  });
}
