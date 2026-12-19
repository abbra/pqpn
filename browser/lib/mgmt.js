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
