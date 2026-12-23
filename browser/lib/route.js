// Predicts how the extension routes one URL. This restates the rules in
// background.js (Firefox: per-container `proxy.onRequest`; Chrome: one global
// proxy), so it is a prediction from the extension's own settings, not an
// observation of a request.

const WEB_SCHEMES = new Set(["http:", "https:", "ws:", "wss:"]);

function isLocalHost(host) {
  const h = host.replace(/^\[|\]$/g, "").toLowerCase();
  return (
    h === "localhost" ||
    h.endsWith(".localhost") ||
    h === "::1" ||
    /^127\.\d+\.\d+\.\d+$/.test(h)
  );
}

/**
 * @param {string} rawUrl the tab's URL
 * @param {{profile: {name: string, httpsOnly?: boolean}, gatewayPrefix: string|null}|null} conn
 *   the connection that applies to the tab's container, or null when none is active
 * @returns {{via: "gateway"|"direct", profile?: string, reason: string}}
 */
export function routeDecision(rawUrl, conn) {
  let u;
  try {
    u = new URL(rawUrl);
  } catch {
    return { via: "direct", reason: "no page address to route" };
  }
  if (!WEB_SCHEMES.has(u.protocol)) {
    return { via: "direct", reason: "a browser or extension page; it is not sent over the network" };
  }
  if (!conn?.profile) {
    return { via: "direct", reason: "no gateway is connected for this tab" };
  }
  const profile = conn.profile.name;
  if (conn.gatewayPrefix && rawUrl.startsWith(conn.gatewayPrefix)) {
    return { via: "direct", reason: "this is the gateway itself, which is always reached directly" };
  }
  if (isLocalHost(u.hostname)) {
    return {
      via: "direct",
      reason: "browsers connect to this computer's own addresses directly, so the gateway cannot reach them",
    };
  }
  const upgrade =
    conn.profile.httpsOnly !== false && u.protocol === "http:"
      ? "; plain http is upgraded to https first"
      : "";
  return {
    via: "gateway",
    profile,
    reason: `through ${profile}; the gateway resolves the name and connects${upgrade}`,
  };
}
