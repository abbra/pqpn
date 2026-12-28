"""Shared persistent JSON-RPC client, stats history tracker, and formatters for PQPN GUIs."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import subprocess
import threading
import time
from collections import deque
from io import BytesIO
from dataclasses import dataclass
from typing import Any, Callable

import qrcode
import qrcode.image.svg

from .backend import ClientProfile, find_pqpn_bin


class MgmtError(RuntimeError):
    """Raised when a gateway management RPC or bridge session fails."""


class MgmtCancelled(MgmtError):
    """The user did not give the passphrase or PIN of a protected key."""


def format_bytes(n: int | float) -> str:
    """Format a byte count using binary IEC units."""
    val = float(max(0, n))
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if val < 1024.0 or unit == "TiB":
            if unit == "B":
                return f"{int(val)} B"
            return f"{val:.1f} {unit}"
        val /= 1024.0
    return f"{int(val)} B"


def format_rate(bps: float) -> str:
    """Format a byte-per-second rate using binary IEC units."""
    return f"{format_bytes(max(0.0, bps))}/s"


def format_uptime(secs: int) -> str:
    """Format seconds as a compact human-readable duration."""
    secs = max(0, int(secs))
    d, rem = divmod(secs, 86_400)
    h, rem = divmod(rem, 3600)
    m, s = divmod(rem, 60)
    if d > 0:
        return f"{d}d {h}h {m}m"
    if h > 0:
        return f"{h}h {m}m {s}s"
    if m > 0:
        return f"{m}m {s}s"
    return f"{s}s"


# (heading, body, button) for actions that cut someone off.
CONFIRM_KICK = (
    "Kick this session?",
    "The device is disconnected now. It can reconnect while its peer is authorized.",
    "Kick",
)
CONFIRM_REVOKE_PEER = (
    "Revoke this device?",
    "It is disconnected now and refused for good, however it is authorized. Invites it created "
    "stop working. This cannot be undone here: to come back, the device needs a new profile and "
    "a new invite. To block it for a while, suspend it instead.",
    "Revoke",
)
CONFIRM_SUSPEND = (
    "Suspend this device?",
    "It is disconnected now and refused until you resume it, however it is authorized.",
    "Suspend",
)
CONFIRM_DENY = (
    "Deny this device?",
    "It cannot connect. To join later it needs a new invite.",
    "Deny",
)
CONFIRM_REVOKE_TOKEN = (
    "Revoke this browser token?",
    "Browsers using it lose access and need a new token.",
    "Revoke",
)
CONFIRM_REVOKE_INVITE = (
    "Revoke this invite?",
    "It can no longer be used to join. Devices that already joined are not affected.",
    "Revoke",
)
CONFIRM_KICK_SCREENSHARE = (
    "Kick this screenshare session?",
    "The remote graphics stream is cut immediately and the host is told to stop the session.",
    "Kick",
)


def short_hex(value: str, head: int = 12, tail: int = 6) -> str:
    """Shorten a long hex identifier for compact table display."""
    s = str(value or "")
    if len(s) <= head + tail + 1:
        return s
    return f"{s[:head]}…{s[-tail:]}"


_PEM_CERT_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----\s*(.*?)\s*-----END CERTIFICATE-----",
    re.DOTALL,
)


def peer_tags(state: dict[str, Any], peer_id: str, now: float | None = None) -> list[str]:
    """Short notes for one `peers.list` entry: routes, unverifiable, access deadline."""
    now = time.time() if now is None else now
    tags: list[str] = []
    if peer_id in (state.get("unverifiable_peers") or []):
        tags.append("unverifiable")
    routes = (state.get("peer_routes") or {}).get(peer_id)
    if routes:
        tags.append("routes: " + ", ".join(routes))
    deadline = (state.get("peer_expiry") or {}).get(peer_id)
    if deadline is not None:
        left = int(deadline - now)
        tags.append(f"access ends in {format_uptime(left)}" if left > 0 else "access expired")
    return tags


def peer_rows(state: dict[str, Any], now: float | None = None) -> list[dict[str, Any]]:
    """Rows `{peer_id, title, detail, listed, suspended, revoked}` for `peers.list`.

    A suspended device that is not in the allowlist (it uses a certificate, or
    was removed) is listed too, so that it can be resumed. Revoked devices come last.
    """
    now = time.time() if now is None else now
    revoked = {str(r.get("peer_id", "")): r for r in state.get("revoked_peers") or []}
    listed = [p for p in state.get("peers") or [] if p not in revoked]
    suspended = set(state.get("suspended_peers") or []).difference(revoked)
    labels = state.get("peer_labels") or {}
    rows = []
    for peer_id in listed + sorted(suspended.difference(listed)):
        tags = peer_tags(state, peer_id, now)
        if peer_id in suspended:
            tags.insert(0, "suspended")
        if peer_id not in listed:
            tags.append("not in the allowlist")
        rows.append(
            {
                "peer_id": peer_id,
                "title": str(labels.get(peer_id) or ""),
                "detail": " · ".join(tags) or "authorized",
                "listed": peer_id in listed,
                "suspended": peer_id in suspended,
                "revoked": False,
            }
        )
    for peer_id, item in revoked.items():
        since = int(item.get("revoked_unix", 0) or 0)
        rows.append(
            {
                "peer_id": peer_id,
                "title": str(item.get("label") or ""),
                "detail": f"revoked {format_uptime(int(now - since))} ago" if since else "revoked",
                "listed": False,
                "suspended": False,
                "revoked": True,
            }
        )
    return rows


def suspend_result(res: dict[str, Any]) -> str:
    """What to tell the user after `peers.suspend` or `peers.resume`."""
    device = short_hex(str(res.get("peer_id", "")))
    if "suspended" not in res:
        return f"Resumed {device}"
    if res.get("persistent"):
        return f"Suspended {device}"
    return f"Suspended {device} until the gateway restarts (suspended_file is not set)"


def revoke_result(res: dict[str, Any]) -> str:
    """What to tell the user after `peers.revoke`."""
    text = f"Revoked {short_hex(str(res.get('peer_id', '')))}"
    invites = int(res.get("invites_revoked", 0) or 0)
    if invites:
        text += f" and cancelled {invites} invite(s)"
    if (res.get("admission") or {}).get("other_sources"):
        text += ". Its user may still enroll another device through kuipa or a certificate"
    return text


def session_rows(
    sessions: list[dict[str, Any]], needle: str, rates: dict[str, tuple[float, float]]
) -> list[dict[str, str]]:
    """Rows `{session_id, peer_id, title, detail}` for the sessions that match ``needle``."""
    needle, rows = needle.strip().lower(), []
    for s in sessions:
        sid, pid, label, ip4, ip6 = (
            str(s.get(key) or "")
            for key in ("session_id", "peer_id", "label", "assigned_ipv4", "assigned_ipv6")
        )
        if not any(needle in text.lower() for text in (sid, pid, label, ip4, ip6)):
            continue
        rx_bps, tx_bps = rates.get(sid, (0.0, 0.0))
        rows.append(
            {
                "session_id": sid,
                "peer_id": pid,
                "title": f"{label} ({short_hex(pid, 12, 6)})" if label else short_hex(pid, 16, 8),
                "detail": (
                    f"Session {short_hex(sid, 10, 6)} · {f'{ip4} / {ip6}' if ip6 else ip4} · "
                    f"Epoch {s.get('epoch', 0)} · Age {format_uptime(int(s.get('connected_secs', 0) or 0))} · "
                    f"↓ {format_rate(rx_bps)} ({format_bytes(int(s.get('rx_bytes', 0) or 0))}) · "
                    f"↑ {format_rate(tx_bps)} ({format_bytes(int(s.get('tx_bytes', 0) or 0))})"
                ),
            }
        )
    return rows


def enrollment_rows(state: dict[str, Any], now: float | None = None) -> list[dict[str, str]]:
    """Rows `{peer_id, title, detail, replaces}` for devices waiting for approval."""
    now = time.time() if now is None else now
    rows = []
    for item in state.get("enrollments") or []:
        waited = format_uptime(int(now - int(item.get("requested_unix", 0) or 0)))
        replaces = str(item.get("replaces") or "")
        detail = f"asked {waited} ago"
        if replaces:
            detail += f" · replaces {short_hex(replaces)}"
        rows.append(
            {
                "peer_id": str(item.get("peer_id", "")),
                "title": str(item.get("label") or "device"),
                "detail": detail,
                "replaces": replaces,
            }
        )
    return rows


def confirm_approve(row: dict[str, str]) -> tuple[str, str, str]:
    """The question asked before one of `enrollment_rows` is let in."""
    body = (
        f"\u201c{row['title']}\u201d can then connect. Check that this is the ID the device "
        f"shows:\n\n{row['peer_id']}"
    )
    if row["replaces"]:
        body += f"\n\nThe device it replaces, {short_hex(row['replaces'])}, loses access."
    return "Approve this device?", body, "Approve"


_HISTORY_EVENTS = {
    "minted": "Invite created",
    "redeemed": "Device joined",
    "pending": "Device asked to join",
    "approved": "Device approved",
    "denied": "Device denied",
    "revoked": "Invite revoked",
    "replaced": "Device replaced",
    "device-revoked": "Device revoked",
}


def history_rows(state: dict[str, Any]) -> list[dict[str, str]]:
    """Rows `{when, title, detail}` for `invites.history`, newest first."""
    rows = []
    for event in reversed(state.get("events") or []):
        kind = str(event.get("event", ""))
        label = str(event.get("label") or "")
        label = "" if label == "-" else label
        title = _HISTORY_EVENTS.get(kind, kind)
        details = [
            f"{name} {short_hex(str(event[key]))}"
            for name, key in (("device", "peer_id"), ("replaces", "replaces"), ("by", "actor"))
            if event.get(key)
        ]
        rows.append(
            {
                "when": time.strftime("%Y-%m-%d %H:%M", time.localtime(int(event.get("unix", 0) or 0))),
                "title": f"{title}: {label}" if label else title,
                "detail": " · ".join(details),
            }
        )
    return rows


def invite_detail(inv: dict[str, Any]) -> str:
    """Subtitle for one pending invite, including the access lifetime it grants."""
    by = inv.get("created_by")
    made = f"by {short_hex(str(by), 12, 4)}" if by else "on the gateway"
    text = (
        f"Expires in {format_uptime(int(inv.get('expires_in_secs', 0) or 0))} · created {made} · "
        f"sha256:{short_hex(str(inv.get('hash', '')), 14, 8)}"
    )
    if inv.get("access_secs"):
        text += f" · access {format_uptime(int(inv['access_secs']))} after joining"
    return text


def token_rows(state: dict[str, Any], now: float | None = None) -> list[dict[str, str]]:
    """Rows `{digest, title, detail}` for `browser_tokens.list`: label, expiry, last use.

    Gateways that predate token metadata only send `digests`.
    """
    now = time.time() if now is None else now
    metas = {str(t.get("digest")): t for t in state.get("tokens") or []}
    rows = []
    for digest in state.get("digests") or []:
        meta = metas.get(digest, {})
        label = str(meta.get("label") or "")
        if meta.get("expired"):
            expiry = "expired"
        elif meta.get("expires_at"):
            expiry = f"expires in {format_uptime(int(meta['expires_at'] - now))}"
        else:
            expiry = "no expiry"
        used = meta.get("last_used")
        last = f"last used {format_uptime(int(now - used))} ago" if used else "never used"
        rows.append(
            {
                "digest": digest,
                "title": label or f"sha256:{short_hex(digest, 14, 8)}",
                "detail": f"{expiry} · {last} · sha256:{short_hex(digest, 14, 8)}",
            }
        )
    return rows


def token_mint_params(label: str, ttl_minutes: int) -> dict[str, str]:
    """`browser_tokens.create` params; a zero TTL means the token never expires."""
    params: dict[str, str] = {}
    if label.strip():
        params["label"] = label.strip()
    if ttl_minutes > 0:
        params["ttl_secs"] = str(ttl_minutes * 60)
    return params


def screenshare_host_rows(
    state: dict[str, Any], now: float | None = None
) -> list[dict[str, Any]]:
    """Rows for registered hosts from `screenshare.list`."""
    now = time.time() if now is None else now
    rows: list[dict[str, Any]] = []
    for host in state.get("hosts") or []:
        if not isinstance(host, dict):
            continue
        peer_id = str(host.get("peer_id") or "")
        name = str(host.get("name") or "")
        os_name = str(host.get("os") or "unknown")
        arch = str(host.get("arch") or "")
        active = int(host.get("active_sessions", 0) or 0)
        limit = int(host.get("max_sessions", 0) or 0)
        profiles = [
            str(p.get("name") or "")
            for p in (host.get("profiles") or [])
            if isinstance(p, dict) and p.get("name")
        ]
        backends = [str(b) for b in (host.get("backends") or []) if b]
        parts = [f"{active}/{limit} sessions" if limit else f"{active} sessions"]
        parts.append(f"{os_name}/{arch}" if arch else os_name)
        if profiles:
            parts.append("profiles: " + ", ".join(profiles))
        if backends:
            parts.append("backends: " + ", ".join(backends))
        connected = int(host.get("connected_unix", 0) or 0)
        if connected > 0 and now >= connected:
            parts.append(f"up {format_uptime(int(now - connected))}")
        rows.append(
            {
                "peer_id": peer_id,
                "name": name,
                "selector": name or peer_id,
                "title": f"{name} ({short_hex(peer_id, 12, 6)})" if name else short_hex(peer_id, 16, 8),
                "detail": " · ".join(parts),
                "profiles": profiles,
                "active_sessions": active,
                "max_sessions": limit,
            }
        )
    return rows


def screenshare_session_rows(
    state: dict[str, Any], now: float | None = None
) -> list[dict[str, Any]]:
    """Rows for active/detached screenshare sessions from `screenshare.list`."""
    now = time.time() if now is None else now
    rows: list[dict[str, Any]] = []
    for sess in state.get("sessions") or []:
        if not isinstance(sess, dict):
            continue
        sid = str(sess.get("session_id") or "")
        host_pid = str(sess.get("host_peer_id") or "")
        host_name = str(sess.get("host_name") or "") or short_hex(host_pid, 12, 6)
        viewer_pid = str(sess.get("viewer_peer_id") or "")
        viewer_name = str(sess.get("viewer_name") or "") or short_hex(viewer_pid, 12, 6)
        profile = str(sess.get("profile") or "desktop")
        backend_name = str(sess.get("backend") or "rdp")
        st = str(sess.get("state") or "active")
        persistent = bool(sess.get("persistent", False))
        caps = sess.get("capabilities") if isinstance(sess.get("capabilities"), dict) else {}
        cap_tags: list[str] = []
        if caps.get("view_only"):
            cap_tags.append("view-only")
        clip = str(caps.get("clipboard") or "disabled")
        if clip != "disabled":
            cap_tags.append(f"clipboard:{clip}")
        if caps.get("audio"):
            cap_tags.append("audio")
        created = int(sess.get("created_unix", 0) or 0)
        parts = [
            f"Session {short_hex(sid, 12, 6)}",
            st,
            f"viewer {viewer_name}",
            backend_name,
        ]
        if persistent:
            parts.append("persistent")
        if cap_tags:
            parts.append(", ".join(cap_tags))
        if created > 0 and now >= created:
            parts.append(f"age {format_uptime(int(now - created))}")
        rows.append(
            {
                "session_id": sid,
                "host_peer_id": host_pid,
                "host_name": host_name,
                "viewer_peer_id": viewer_pid,
                "viewer_name": viewer_name,
                "profile": profile,
                "state": st,
                "persistent": persistent,
                "title": f"{host_name} / {profile}",
                "detail": " · ".join(parts),
            }
        )
    return rows


def build_invite_uri(profile: ClientProfile, token: str) -> str:
    """Build a `pqpn://join?...` invite URI matching `pqpn_client::Invite`."""
    server = profile.server.strip()
    peer = profile.server_peer_id.strip()
    parts = [
        f"server={server}",
        f"peer={peer}",
        f"token={token}",
    ]
    host = server.rsplit(":", 1)[0].strip("[]")
    sni = profile.sni.strip()
    if sni and sni != host:
        parts.append(f"sni={sni}")
    ca_path = profile.resolved_ca_cert()
    if ca_path is not None and ca_path.is_file():
        pem = ca_path.read_text(encoding="utf-8")
        ca_b64: list[str] = []
        for b64_body in _PEM_CERT_RE.findall(pem):
            der = base64.b64decode("".join(b64_body.split()))
            ca_b64.append(base64.urlsafe_b64encode(der).decode("ascii").rstrip("="))
        if ca_b64:
            if len(pem.encode("utf-8")) > 1024:
                der = base64.urlsafe_b64decode(ca_b64[0] + "=" * (-len(ca_b64[0]) % 4))
                parts.append("ca_sha256=" + hashlib.sha256(der).hexdigest())
            else:
                parts.append("ca=" + ",".join(ca_b64))
    return "pqpn://join?" + "&".join(parts)


def invite_qr_svg(uri: str) -> bytes:
    """Encode an invite locally as an SVG with a four-module quiet zone."""
    try:
        image = qrcode.make(uri, image_factory=qrcode.image.svg.SvgPathFillImage, border=4)
    except qrcode.exceptions.DataOverflowError as err:
        raise ValueError("Invite is too long for a QR code") from err
    except ValueError as err:
        if str(err) != "Invalid version (was 41, expected 1 to 40)":
            raise
        raise ValueError("Invite is too long for a QR code") from err
    output = BytesIO()
    image.save(output)
    return output.getvalue()


@dataclass(frozen=True)
class StatsSample:
    """One timestamped gateway telemetry sample."""

    timestamp: float
    rx_bps: float
    tx_bps: float
    active_sessions: int
    active_leases: int
    pool_capacity: int
    rx_bytes: int
    tx_bytes: int
    dropped_packets: int


class StatsHistory:
    """Rolling ring buffer of gateway samples and per-session byte-rate calculator."""

    def __init__(self, maxlen: int = 60) -> None:
        self.samples: deque[StatsSample] = deque(maxlen=maxlen)
        self._last_ts: float | None = None
        self._last_rx: int | None = None
        self._last_tx: int | None = None
        self._session_prev: dict[str, tuple[int, int]] = {}

    def reset(self) -> None:
        """Clear all recorded samples and rate state."""
        self.samples.clear()
        self._last_ts = None
        self._last_rx = None
        self._last_tx = None
        self._session_prev.clear()

    def record(
        self,
        stats: dict[str, Any],
        sessions: list[dict[str, Any]],
        now: float | None = None,
    ) -> tuple[StatsSample, dict[str, tuple[float, float]]]:
        """Record one poll snapshot and return `(sample, per_session_rates)`."""
        ts = time.monotonic() if now is None else float(now)
        rx_bytes = int(stats.get("rx_bytes", 0) or 0)
        tx_bytes = int(stats.get("tx_bytes", 0) or 0)

        rx_bps = 0.0
        tx_bps = 0.0
        dt = (ts - self._last_ts) if self._last_ts is not None else 0.0
        if dt > 0.0 and self._last_rx is not None and self._last_tx is not None:
            drx = rx_bytes - self._last_rx
            dtx = tx_bytes - self._last_tx
            if drx >= 0:
                rx_bps = drx / dt
            if dtx >= 0:
                tx_bps = dtx / dt

        per_session: dict[str, tuple[float, float]] = {}
        next_prev: dict[str, tuple[int, int]] = {}
        for sess in sessions:
            sid = str(sess.get("session_id", ""))
            srx = int(sess.get("rx_bytes", 0) or 0)
            stx = int(sess.get("tx_bytes", 0) or 0)
            next_prev[sid] = (srx, stx)
            srx_bps = 0.0
            stx_bps = 0.0
            if dt > 0.0 and sid in self._session_prev:
                prx, ptx = self._session_prev[sid]
                if srx >= prx:
                    srx_bps = (srx - prx) / dt
                if stx >= ptx:
                    stx_bps = (stx - ptx) / dt
            per_session[sid] = (srx_bps, stx_bps)

        self._last_ts = ts
        self._last_rx = rx_bytes
        self._last_tx = tx_bytes
        self._session_prev = next_prev

        sample = StatsSample(
            timestamp=ts,
            rx_bps=rx_bps,
            tx_bps=tx_bps,
            active_sessions=int(stats.get("active_sessions", 0) or 0),
            active_leases=int(stats.get("active_leases", 0) or 0),
            pool_capacity=int(stats.get("pool_capacity", 0) or 0),
            rx_bytes=rx_bytes,
            tx_bytes=tx_bytes,
            dropped_packets=int(stats.get("dropped_packets", 0) or 0),
        )
        self.samples.append(sample)
        return sample, per_session


class MgmtBridge:
    """Persistent `pqpn manage stdio` JSON-RPC bridge over one authenticated tunnel."""

    def __init__(
        self,
        profile: ClientProfile,
        *,
        pqpn_bin: str | None = None,
        timeout: float = 10.0,
        command_override: list[str] | None = None,
        prompter: Callable[[str], str | None] | None = None,
    ) -> None:
        """``prompter`` asks the user what opens a protected key; None cancels.

        It is called in the thread of the first ``rpc``.
        """
        self.profile = profile
        self._prompter = prompter
        self._pqpn_bin = pqpn_bin or find_pqpn_bin()
        self._timeout = max(1.0, float(timeout))
        self._command_override = command_override
        self._proc: subprocess.Popen[str] | None = None
        self._stderr_lines: deque[str] = deque(maxlen=40)
        self._stderr_thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._next_id = 1

    @property
    def is_connected(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

    def _build_cmd(self) -> list[str]:
        if self._command_override is not None:
            return list(self._command_override)
        return [
            self._pqpn_bin,
            "manage",
            "--config",
            str(self.profile.path),
            "--timeout",
            str(int(self._timeout)),
            "stdio",
            *(["--prompt"] if self._prompter else []),
        ]

    def _drain_stderr(self, pipe: Any) -> None:
        try:
            for line in pipe:
                text = line.rstrip()
                if text:
                    self._stderr_lines.append(text)
        except Exception:
            pass

    def connect(self) -> None:
        """Spawn the persistent `pqpn manage stdio` subprocess."""
        with self._lock:
            if self._proc is not None and self._proc.poll() is None:
                return
            self._stderr_lines.clear()
            cmd = self._build_cmd()
            try:
                self._proc = subprocess.Popen(
                    cmd,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    encoding="utf-8",
                    bufsize=1,
                )
            except OSError as exc:
                raise MgmtError(f"Failed to launch `{cmd[0]}`: {exc}") from exc

            if self._proc.stderr is not None:
                self._stderr_thread = threading.Thread(
                    target=self._drain_stderr,
                    args=(self._proc.stderr,),
                    daemon=True,
                )
                self._stderr_thread.start()

    def rpc(self, method: str, params: dict[str, str] | None = None) -> Any:
        """Send one JSON-RPC request over the open bridge and return its result."""
        with self._lock:
            if self._proc is None or self._proc.poll() is not None:
                raise MgmtError(self._format_disconnect_error("Management bridge is not connected"))
            assert self._proc.stdin is not None and self._proc.stdout is not None

            req_id = self._next_id
            self._next_id += 1
            payload = json.dumps(
                {
                    "id": req_id,
                    "method": method,
                    "params": params or {},
                },
                separators=(",", ":"),
            )
            try:
                self._proc.stdin.write(payload + "\n")
                self._proc.stdin.flush()
                raw_reply = self._proc.stdout.readline()
                while self._prompter and raw_reply.startswith('{"prompt":'):
                    answer = self._prompter(str(json.loads(raw_reply)["prompt"]))
                    if answer is None:
                        self._close_locked()
                        raise MgmtCancelled("Cancelled")
                    self._proc.stdin.write(json.dumps({"answer": answer}) + "\n")
                    self._proc.stdin.flush()
                    raw_reply = self._proc.stdout.readline()
            except OSError as exc:
                self._close_locked()
                raise MgmtError(self._format_disconnect_error(f"Bridge I/O error: {exc}")) from exc

            if not raw_reply:
                self._close_locked()
                raise MgmtError(
                    self._format_disconnect_error("Gateway management stream closed")
                )

            try:
                resp = json.loads(raw_reply)
            except json.JSONDecodeError as exc:
                raise MgmtError(f"Malformed JSON from management bridge: {exc}") from exc

            if not resp.get("ok"):
                raise MgmtError(str(resp.get("error") or f"RPC `{method}` failed"))
            return resp.get("result")

    def poll_snapshot(self) -> dict[str, Any]:
        """Fetch all observability views over the single persistent stream."""
        info = self.rpc("gateway.info")
        if info.get("role") == "member":
            # A member may only create invites; the gateway refuses every other method.
            return {"info": info, "invites": {"enabled": True, "count": 0, "invites": []}}
        stats = self.rpc("gateway.stats")
        router = self.rpc("router.status")
        sessions = self.rpc("sessions.list")
        peers = self.rpc("peers.list")
        tokens = self.rpc("browser_tokens.list")
        invites = self.rpc("invites.list")
        joining = bool((invites or {}).get("enabled"))
        enrollments = self.rpc("enrollments.list") if joining else {}
        history = self.rpc("invites.history", {"limit": "50"}) if joining else {}
        try:
            screenshare = self.rpc("screenshare.list")
        except MgmtError:
            screenshare = {"enabled": False, "hosts": [], "sessions": []}
        return {
            "info": info,
            "stats": stats,
            "router": router,
            "sessions": sessions,
            "peers": peers,
            "tokens": tokens,
            "invites": invites,
            "enrollments": enrollments,
            "history": history,
            "screenshare": screenshare,
        }

    def close(self) -> None:
        """Close the bridge subprocess cleanly."""
        with self._lock:
            self._close_locked()

    def _close_locked(self) -> None:
        proc = self._proc
        self._proc = None
        if proc is None:
            return
        try:
            if proc.stdin is not None:
                proc.stdin.close()
        except OSError:
            pass
        try:
            proc.wait(timeout=1.5)
        except subprocess.TimeoutExpired:
            proc.terminate()
            try:
                proc.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=1.0)
        if self._stderr_thread is not None:
            self._stderr_thread.join(timeout=0.5)
            self._stderr_thread = None
        for pipe in (proc.stdout, proc.stderr):
            if pipe is not None:
                try:
                    pipe.close()
                except OSError:
                    pass

    def _format_disconnect_error(self, fallback: str) -> str:
        if self._stderr_lines:
            return " | ".join(list(self._stderr_lines)[-4:])
        return fallback
