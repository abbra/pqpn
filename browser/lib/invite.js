// Device invites contain a one-time token, never the existing profile credentials.
export function deviceInviteUri(gateway, token, ca = "") {
  const { host, port, peerId } = gateway;
  if (!/^[a-zA-Z0-9._:-]+$/.test(host) ||
      !Number.isInteger(port) || port < 1 || port > 65535 ||
      !/^[0-9a-f]{64}$/i.test(peerId) ||
      typeof token !== "string" || !/^[a-zA-Z0-9]{1,128}$/.test(token) ||
      (ca && !/^[0-9a-f]{64}$/i.test(ca))) {
    throw new Error("The gateway address, PeerId, token, or CA digest cannot be used in an invite.");
  }
  try {
    const address = new URL(`https://${host.includes(":") ? `[${host}]` : host}:${port}`);
    if (address.username || address.password || address.pathname !== "/" || address.search || address.hash) {
      throw new Error();
    }
  } catch {
    throw new Error("The gateway address cannot be used in an invite.");
  }
  const server = `${host.includes(":") ? `[${host}]` : host}:${port}`;
  return `pqpn://join?server=${server}&peer=${peerId}&token=${token}${ca ? `&ca_sha256=${ca}` : ""}`;
}

// The reusable proxy token is generated locally and is never part of the invite URL.
export function parseBrowserInvite(text) {
  let url;
  try { url = new URL(String(text).trim()); } catch { throw new Error("Invalid browser invite."); }
  if (url.protocol !== "pqpn-browser:" || url.hostname !== "join" || url.pathname || url.hash || url.username || url.password || url.port ||
      [...url.searchParams.keys()].some((key) => key !== "server" && key !== "token") ||
      url.searchParams.getAll("server").length !== 1 || url.searchParams.getAll("token").length !== 1) {
    throw new Error("Invalid browser invite.");
  }
  const server = url.searchParams.get("server");
  const invite = url.searchParams.get("token");
  if (!/^browser-[0-9a-f]{32}$/.test(invite)) throw new Error("Invalid browser invite.");
  const match = server.match(/^(\[[0-9a-fA-F:]+\]|[a-zA-Z0-9._-]+):(\d{1,5})$/);
  if (!match || Number(match[2]) < 1 || Number(match[2]) > 65535) throw new Error("Invalid gateway address.");
  let gateway;
  try { gateway = new URL(`https://${server}`); } catch { throw new Error("Invalid gateway address."); }
  return { gateway, port: Number(match[2]), invite };
}

export async function redeemBrowserInvite(text, fetcher = fetch) {
  const { gateway, port, invite } = parseBrowserInvite(text);
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  const token = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  const response = await fetcher(`${gateway.origin}/pqpn/v1/browser/join`, {
    method: "POST", body: `${invite}\n${token}`, credentials: "omit", cache: "no-store", redirect: "error",
  });
  if (response.status !== 204) throw new Error(`Browser invite redemption failed (${response.status}).`);
  return { host: gateway.hostname.replace(/^\[|\]$/g, ""), port, token };
}
