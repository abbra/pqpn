// PQPN v1 WebSocket client over RFC 8441 (/pqpn/v1/ws).
// Drives the post-quantum handshake and multiplexes TcpOpen/TcpData/TcpClose streams.

import { FRAME_KIND, SUITE_768, startClientHandshake } from "./pqpn-proto.js";

const ENC = new TextEncoder();

export class PqpnWsClient {
  constructor({ host, port, identity, serverPeerId, suite = SUITE_768, keepaliveIntervalMs = 25_000 }) {
    this.host = host;
    this.port = port;
    this.identity = identity;
    this.serverPeerId = serverPeerId;
    this.suite = suite;
    this.keepaliveIntervalMs = keepaliveIntervalMs;
    this.keepaliveTimer = null;
    this.ws = null;
    this.session = null;
    this.gatewayPeerId = null;
    this.nextStreamId = 1;
    this.streams = new Map();
    this._recvQueue = Promise.resolve();
    this._sendQueue = Promise.resolve();
  }

  _enqueueSend(fn) {
    const next = this._sendQueue.then(fn, fn);
    this._sendQueue = next.catch(() => {});
    return next;
  }

  _stopKeepalive() {
    if (this.keepaliveTimer !== null) {
      clearInterval(this.keepaliveTimer);
      this.keepaliveTimer = null;
    }
  }

  _startKeepalive() {
    this._stopKeepalive();
    if (!(this.keepaliveIntervalMs > 0)) return;
    this.keepaliveTimer = setInterval(() => {
      if (!this.session || this.ws?.readyState !== WebSocket.OPEN) {
        this._stopKeepalive();
        return;
      }
      this._enqueueSend(async () => {
        if (!this.session || this.ws?.readyState !== WebSocket.OPEN) return;
        const wire = await this.session.sealFrame(FRAME_KIND.Keepalive, 0, new Uint8Array(0));
        if (this.ws?.readyState === WebSocket.OPEN) {
          this.ws.send(wire);
        }
      }).catch(() => {
        this._stopKeepalive();
      });
    }, this.keepaliveIntervalMs);
  }

  async connect(timeoutMs = 10000) {
    const urlHost = this.host.includes(":") && !this.host.startsWith("[") ? `[${this.host}]` : this.host;
    const url = `wss://${urlHost}:${this.port}/pqpn/v1/ws`;
    const handshake = await startClientHandshake(this.suite, this.identity, this.serverPeerId);
    // The gateway speaks h2 only, and Chrome reaches RFC 8441 WebSockets only over an
    // already-open h2 session to the same origin, so open one first.
    if (globalThis.chrome?.runtime?.id) {
      await fetch(`https://${urlHost}:${this.port}/pqpn/v1/proxy/status`, { credentials: "include", cache: "no-store" }).catch(() => {});
    }

    return new Promise((resolve, reject) => {
      const ws = new WebSocket(url);
      ws.binaryType = "arraybuffer";
      this.ws = ws;
      let phase = "server_hello";
      const timer = setTimeout(() => {
        ws.close();
        reject(new Error("PQPN WebSocket handshake timed out"));
      }, timeoutMs);

      ws.onopen = () => {
        ws.send(handshake.clientHelloBytes);
      };

      ws.onerror = () => {
        clearTimeout(timer);
        this._stopKeepalive();
        reject(new Error("PQPN WebSocket connection failed"));
      };

      ws.onclose = () => {
        clearTimeout(timer);
        this._stopKeepalive();
        for (const s of this.streams.values()) s.onClose?.();
        this.streams.clear();
        if (phase !== "established") {
          reject(new Error("PQPN WebSocket closed before session established"));
        }
      };

      ws.onmessage = (event) => {
        const bytes = new Uint8Array(event.data);
        this._recvQueue = this._recvQueue.then(async () => {
          try {
            if (phase === "server_hello") {
              const done = await handshake.finishHandshake(bytes);
              this.session = done.session;
              this.gatewayPeerId = done.gatewayPeerId;
              ws.send(done.clientFinishBytes);
              phase = "established";
              clearTimeout(timer);
              this._startKeepalive();
              resolve({ gatewayPeerId: this.gatewayPeerId });
              return;
            }
            if (!this.session) return;
            const frame = await this.session.openFrame(bytes);
            if (frame.kind === FRAME_KIND.Keepalive) {
              // Incoming keepalive (gateway probe or pong) is a no-op; never echo
              // it back, because the gateway echoes client probes and echoing
              // both ways creates an infinite Keepalive storm.
            } else if (frame.kind === FRAME_KIND.TcpOpenOk) {
              this.streams.get(frame.streamId)?.onOpenOk?.();
            } else if (frame.kind === FRAME_KIND.TcpData) {
              this.streams.get(frame.streamId)?.onData?.(frame.payload);
            } else if (frame.kind === FRAME_KIND.TcpClose) {
              const s = this.streams.get(frame.streamId);
              this.streams.delete(frame.streamId);
              s?.onClose?.();
            }
          } catch (err) {
            clearTimeout(timer);
            this._stopKeepalive();
            ws.close();
            if (phase !== "established") reject(err);
          }
        });
      };
    });
  }

  async openTcpStream(targetHost, targetPort) {
    if (!this.session || this.ws?.readyState !== WebSocket.OPEN) {
      throw new Error("PQPN WebSocket session is not established");
    }
    const streamId = this.nextStreamId++;
    const target = targetHost.startsWith("@") ? targetHost : `${targetHost}:${targetPort}`;
    const entry = { onOpenOk: null, onData: null, onClose: null };
    this.streams.set(streamId, entry);
    await this._enqueueSend(async () => {
      if (!this.session || this.ws?.readyState !== WebSocket.OPEN) {
        throw new Error("PQPN WebSocket session is not established");
      }
      const wire = await this.session.sealFrame(FRAME_KIND.TcpOpen, streamId, ENC.encode(target));
      this.ws.send(wire);
    });

    return {
      streamId,
      setHandlers({ onOpenOk, onData, onClose }) {
        if (onOpenOk !== undefined) entry.onOpenOk = onOpenOk;
        entry.onData = onData;
        entry.onClose = onClose;
      },
      send: (data) =>
        this._enqueueSend(async () => {
          if (!this.session || this.ws?.readyState !== WebSocket.OPEN) {
            throw new Error("PQPN WebSocket session is closed");
          }
          const payload = data instanceof Uint8Array ? data : ENC.encode(String(data));
          const msg = await this.session.sealFrame(FRAME_KIND.TcpData, streamId, payload);
          this.ws.send(msg);
        }),
      close: () =>
        this._enqueueSend(async () => {
          this.streams.delete(streamId);
          if (this.session && this.ws?.readyState === WebSocket.OPEN) {
            const msg = await this.session.sealFrame(FRAME_KIND.TcpClose, streamId, new Uint8Array(0));
            this.ws.send(msg);
          }
        }),
    };
  }

  async openTcpStreamChecked(targetHost, targetPort = 0, timeoutMs = 15_000) {
    const buffered = [];
    const stream = await this.openTcpStream(targetHost, targetPort);
    return new Promise((resolve, reject) => {
      let settled = false;
      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        void stream.close();
        reject(new Error(`Timed out waiting for TcpOpenOk on ${targetHost}`));
      }, timeoutMs);
      stream.setHandlers({
        onOpenOk: () => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          resolve({ stream, buffered });
        },
        onData: (chunk) => {
          buffered.push(chunk);
        },
        onClose: () => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          reject(new Error(`Gateway refused or closed stream ${targetHost}`));
        },
      });
    });
  }

  async probeTcpPort(targetHost, targetPort, timeoutMs = 1500) {
    const start = Date.now();
    const stream = await this.openTcpStream(targetHost, targetPort);
    return new Promise((resolve) => {
      let settled = false;
      const finish = (open) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        void stream.close();
        resolve({ port: targetPort, open, latencyMs: Date.now() - start });
      };
      // Gateway sends TcpClose immediately if outbound dial fails or is blocked by ACL.
      stream.setHandlers({
        onData: () => finish(true),
        onClose: () => finish(false),
      });
      // If the gateway doesn't close the stream within timeoutMs, the outbound TCP dial succeeded.
      const timer = setTimeout(() => finish(true), timeoutMs);
    });
  }

  close() {
    this._stopKeepalive();
    this.ws?.close();
  }
}
