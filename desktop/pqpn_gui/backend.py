"""Shared profile, keygen, validation, and NetworkManager backend for PQPN GUIs."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import subprocess
import threading
import time
import tomllib
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Callable, Iterable

NM_SERVICE_TYPE = "org.freedesktop.NetworkManager.pqpn"
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def config_dir() -> Path:
    """Return `$XDG_CONFIG_HOME/pqpn` (matching `pqpn-cli`)."""
    xdg = os.environ.get("XDG_CONFIG_HOME")
    if xdg:
        return Path(xdg) / "pqpn"
    return Path.home() / ".config" / "pqpn"


def find_pqpn_bin() -> str:
    """Locate the `pqpn` binary (env override, local build tree, or PATH)."""
    env_bin = os.environ.get("PQPN_BIN")
    if env_bin and Path(env_bin).is_file():
        return env_bin
    repo_root = Path(__file__).resolve().parents[2]
    local_cands = [
        cand
        for rel in ("target/debug/pqpn", "target/release/pqpn")
        if (cand := repo_root / rel).is_file()
    ]
    if local_cands:
        newest = max(local_cands, key=lambda p: p.stat().st_mtime)
        return str(newest)
    found = shutil.which("pqpn")
    if found:
        return found
    return "pqpn"


def _toml_quote(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
    return f'"{escaped}"'


def _resolve_path(raw: str, base: Path) -> Path:
    p = Path(os.path.expanduser(raw))
    return p if p.is_absolute() else (base / p)


def _edit_toml(text: str, changes: dict[str, str | None]) -> str:
    """Set (or with None remove) top-level keys, keeping comments and all other settings."""
    want = tomllib.loads(text)
    has_tables = any(isinstance(value, dict) for value in want.values())
    lines = text.splitlines(keepends=True)
    if lines and not lines[-1].endswith("\n"):
        lines[-1] += "\n"
    for key, value in changes.items():
        new = [f"{key} = {value}\n"] if value is not None else []
        start = next((i for i, line in enumerate(lines) if re.match(rf"\s*{key}\s*=", line)), None)
        if start is not None:
            end = start + 1
            while end < len(lines) and not _is_toml("".join(lines[start:end])):
                end += 1  # a list over several lines
            lines[start:end] = new
        elif has_tables:
            lines[:0] = new  # after a table it would belong to that
        else:
            lines += new
        want.pop(key, None)
        if value is not None:
            want.update(tomllib.loads(f"{key} = {value}"))
    out = "".join(lines)
    if not _is_toml(out) or tomllib.loads(out) != want:
        raise ValueError("This profile is written in a way the editor cannot change. Edit the file by hand.")
    return out


def _is_toml(text: str) -> bool:
    try:
        tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return False
    return True


@dataclass
class ClientProfile:
    """In-memory representation of a `~/.config/pqpn/<name>.toml` client profile."""

    name: str
    path: Path
    server: str = ""
    sni: str = ""
    server_peer_id: str = ""
    identity: str = ""
    client_cert: str = ""
    ca_cert: str = ""
    suite: str = "768"
    proxy_listen: str = "127.0.0.1:1080"
    routes: list[str] = field(default_factory=list)
    exclude_routes: list[str] = field(default_factory=list)
    netns: bool = False
    tun: bool = False
    exit_node: bool = False
    shards: int = 1
    ifname: str = "pqpn0"
    command: list[str] = field(default_factory=list)
    kuipa_bin: str = ""
    kuipa_passphrase_file: str = ""
    kuipa_passkey_pin_file: str = ""
    kuipa_request: str = ""
    kuipa_enrollment_file: str = ""
    kuipa_enroll_server: str = ""
    kuipa_enroll_hostname: str = ""
    kuipa_voucher_file: str = ""
    # The settings as last read from or written to the file.
    loaded: dict[str, str | None] | None = field(default=None, compare=False, repr=False)

    @classmethod
    def new_default(cls, name: str, base_dir: Path | None = None) -> "ClientProfile":
        base = base_dir or config_dir()
        return cls(
            name=name,
            path=base / f"{name}.toml",
            identity=f"{name}/identity.json",
        )

    @classmethod
    def load(cls, path: Path) -> "ClientProfile":
        data = tomllib.loads(path.read_text(encoding="utf-8"))
        suite_raw = data.get("suite", "768")
        suite = str(suite_raw) if suite_raw in ("768", "1024", 768, 1024) else "768"
        prof = cls(
            name=path.stem,
            path=path,
            server=str(data.get("server", "")),
            sni=str(data.get("sni", "")),
            server_peer_id=str(data.get("server_peer_id", "")),
            identity=str(data.get("identity", "")),
            client_cert=str(data.get("client_cert", "")),
            ca_cert=str(data.get("ca_cert", "")),
            suite=suite,
            proxy_listen=str(data.get("proxy_listen", "127.0.0.1:1080")),
            routes=[str(r) for r in data.get("routes", [])],
            exclude_routes=[str(r) for r in data.get("exclude_routes", [])],
            netns=bool(data.get("netns", False)),
            tun=bool(data.get("tun", False)),
            exit_node=bool(data.get("exit_node", False)),
            shards=int(data.get("shards", 1)),
            ifname=str(data.get("ifname", "pqpn0")),
            command=[str(c) for c in data.get("command", [])],
            kuipa_bin=str(data.get("kuipa_bin", "")),
            kuipa_passphrase_file=str(data.get("kuipa_passphrase_file", "")),
            kuipa_passkey_pin_file=str(data.get("kuipa_passkey_pin_file", "")),
            kuipa_request=str(data.get("kuipa_request", "")),
            kuipa_enrollment_file=str(data.get("kuipa_enrollment_file", "")),
            kuipa_enroll_server=str(data.get("kuipa_enroll_server", "")),
            kuipa_enroll_hostname=str(data.get("kuipa_enroll_hostname", "")),
            kuipa_voucher_file=str(data.get("kuipa_voucher_file", "")),
        )
        prof.loaded = prof._settings()
        return prof

    def resolved_identity(self) -> Path | None:
        if not self.identity.strip():
            return None
        return _resolve_path(self.identity.strip(), self.path.parent)

    def resolved_ca_cert(self) -> Path | None:
        if not self.ca_cert.strip():
            return None
        return _resolve_path(self.ca_cert.strip(), self.path.parent)

    def validate(self) -> list[str]:
        """Return a list of human-readable validation errors (empty if valid)."""
        errors: list[str] = []
        if not self.name or not _SAFE_NAME_RE.match(self.name):
            errors.append("Profile name must use letters, digits, '.', '_' or '-'.")
        if not self.server.strip():
            errors.append("Gateway address (`host:port`) is required.")
        elif ":" not in self.server.strip():
            errors.append("Gateway address must include a port (e.g. `vpn.example.com:8444`).")
        pid = self.server_peer_id.strip()
        if not pid:
            errors.append("Gateway Peer ID is required.")
        elif not _HEX64_RE.match(pid):
            errors.append("Gateway Peer ID must be a 64-character hex SHA-256 digest.")
        if not self.identity.strip() and not self.kuipa_enrollment_file.strip():
            errors.append(
                "Client identity key path (or a kuipa enrollment file) is required."
            )
        if self.netns and self.tun:
            errors.append("Rootless `--netns` and host-wide `--tun` cannot both be enabled.")
        if self.suite not in ("768", "1024"):
            errors.append("Cipher suite must be `768` or `1024`.")
        if not (1 <= self.shards <= 16):
            errors.append("Parallel shards must be between 1 and 16.")
        for label, cidrs in (("route", self.routes), ("exclude route", self.exclude_routes)):
            for cidr in cidrs:
                try:
                    ipaddress.ip_network(cidr, strict=False)
                except ValueError:
                    errors.append(f"Invalid {label} CIDR: `{cidr}`.")
        return errors

    def _settings(self) -> dict[str, str | None]:
        """Each setting the editors know as a TOML value; None: the default, not written."""

        def text(value: str, default: str = "") -> str | None:
            value = value.strip()
            return _toml_quote(value) if value and value != default else None

        def items(values: list[str]) -> str | None:
            return f"[{', '.join(_toml_quote(v) for v in values)}]" if values else None

        return {
            "server": _toml_quote(self.server.strip()),
            "server_peer_id": _toml_quote(self.server_peer_id.strip()),
            "identity": text(self.identity),
            "client_cert": text(self.client_cert),
            "sni": text(self.sni),
            "ca_cert": text(self.ca_cert),
            "suite": self.suite if self.suite != "768" else None,
            "proxy_listen": text(self.proxy_listen, "127.0.0.1:1080"),
            "netns": "true" if self.netns else "false",
            "tun": "true" if self.tun else None,
            "exit_node": "true" if self.exit_node else None,
            "shards": str(self.shards) if self.shards != 1 else None,
            "ifname": text(self.ifname, "pqpn0"),
            "command": items(self.command),
            "routes": items(self.routes),
            "exclude_routes": items(self.exclude_routes),
            "kuipa_bin": text(self.kuipa_bin),
            "kuipa_passphrase_file": text(self.kuipa_passphrase_file),
            "kuipa_passkey_pin_file": text(self.kuipa_passkey_pin_file),
            "kuipa_request": text(self.kuipa_request),
            "kuipa_enrollment_file": text(self.kuipa_enrollment_file),
            "kuipa_enroll_server": text(self.kuipa_enroll_server),
            "kuipa_enroll_hostname": text(self.kuipa_enroll_hostname),
            "kuipa_voucher_file": text(self.kuipa_voucher_file),
        }

    def to_toml(self) -> str:
        """A new profile file."""
        return "\n".join([
            f"# pqpn client profile; run with `pqpn connect{'' if self.name == 'client' else ' ' + self.name}`.",
            "# Written by pqpn-editor (safe to edit by hand).",
            "",
            *(f"{key} = {value}" for key, value in self._settings().items() if value is not None),
            "",
        ])

    def save(self) -> None:
        """Write what changed since ``load``, leaving the rest of an existing file as it is.

        Raises ValueError, changing nothing, if the file cannot be edited that way.
        """
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.exists():
            before = self.loaded or ClientProfile.load(self.path)._settings()
            changes = {k: v for k, v in self._settings().items() if v != before[k]}
            if changes:
                text = _edit_toml(self.path.read_text(encoding="utf-8"), changes)
                self.path.write_text(text, encoding="utf-8")
        else:
            self.path.write_text(self.to_toml(), encoding="utf-8")
        self.loaded = self._settings()

    def nm_connection_name(self) -> str:
        return f"pqpn-{self.name}"


def parse_csv(text: str) -> list[str]:
    return [part.strip() for part in text.split(",") if part.strip()]


def active_gateway_routes(profile_path: object) -> list[str] | None:
    """Routes the gateway pushed to a live session of this profile, else None.

    Looks at `pqpn connect` sessions first, then at the profile's active
    NetworkManager connection.
    """
    if not isinstance(profile_path, Path):
        return None
    ok, output = _run([find_pqpn_bin(), "status", "--json"])
    if ok:
        try:
            want = profile_path.resolve()
            for st in json.loads(output):
                if st.get("profile") and Path(st["profile"]).resolve() == want:
                    routes = st.get("gateway_routes")
                    return list(routes) if routes is not None else None
        except (ValueError, TypeError, AttributeError, OSError):
            return None
    return _nm_pushed_routes(f"pqpn-{profile_path.stem}")


def _nm_pushed_routes(con_name: str) -> list[str] | None:
    """Destinations NetworkManager reports for the active VPN connection, else None."""
    if nm_connection_status(con_name) != "active":
        return None
    routes: list[str] = []
    for version in (4, 6):
        ok, out = _run(["nmcli", "--escape", "no", "-g", f"IP{version}.ROUTE",
                        "connection", "show", "--active", "id", con_name])
        if not ok:
            return None
        routes += [
            dst for dst in re.findall(r"dst = ([^,\s]+)", out)
            if not ipaddress.ip_network(dst, strict=False).is_link_local  # kernel's own, not pushed
        ]
    return routes


def routing_preview(
    routes: list[str], exclusions: list[str], exit_node: bool, lans: list[str],
    detected: tuple[list[str], str] | None = None,
    gateway_routes: list[str] | None = None,
) -> tuple[str, str, str]:
    """Describe configured route candidates and overlaps, not active routing decisions."""
    parsed: dict[str, list] = {"routes": [], "exclusions": [], "LANs": []}
    invalid: list[str] = []
    for label, values in (("routes", routes), ("exclusions", exclusions), ("LANs", lans)):
        for value in values:
            try:
                parsed[label].append(ipaddress.ip_network(value, strict=False))
            except ValueError:
                invalid.append(f"{label}: {value}")

    families = []
    for version in (4, 6):
        via = [str(n) for n in parsed["routes"] if n.version == version]
        direct = [str(n) for n in parsed["exclusions"] if n.version == version]
        families.append(
            f"Profile tunnel candidates: {', '.join(via) if via else 'none configured'}\n"
            f"Proxy exclusions: {', '.join(direct) if direct else 'none configured'}\n"
            + ("CLI IPv4 exit node requested.\n" if version == 4 and exit_node else "")
            + _gateway_line(gateway_routes, version)
        )

    if detected is not None:
        detected_lans, source = detected
        parsed["LANs"].extend(ipaddress.ip_network(cidr) for cidr in detected_lans)

    overlaps = []
    for route in parsed["routes"]:
        for label in ("LANs", "exclusions"):
            for other in parsed[label]:
                if route.version == other.version and route.overlaps(other):
                    overlaps.append(f"{route} overlaps {label}: {other}")
    if exit_node:
        for label in ("LANs", "exclusions"):
            for other in parsed[label]:
                if other.version == 4:
                    overlaps.append(f"IPv4 exit route overlaps {label}: {other}")
    for value in gateway_routes or []:
        try:
            route = ipaddress.ip_network(value, strict=False)
        except ValueError:
            continue
        for label in ("LANs", "exclusions"):
            for other in parsed[label]:
                if route.version == other.version and route.overlaps(other):
                    overlaps.append(f"gateway route {route} overlaps {label}: {other}")
    notes = "\n".join(overlaps) if overlaps else "No overlap found among valid supplied CIDRs."
    if detected is not None:
        notes += f"\n{source}"
    if not parsed["LANs"] or any(item.startswith("LANs:") for item in invalid):
        notes += "\nLAN overlap unknown: enter valid local LAN CIDRs."
    notes += (
        "\nOther system routes are not checked."
        if gateway_routes is not None
        else "\nGateway routes and other system routes are not checked."
    )
    if invalid:
        notes += "\nInvalid CIDRs: " + ", ".join(invalid)
    return families[0], families[1], notes


def _gateway_line(gateway_routes: list[str] | None, version: int) -> str:
    if gateway_routes is None:
        return "Gateway-pushed routes and effective default route: unknown (connect to see them)."
    nets = []
    for value in gateway_routes:
        try:
            net = ipaddress.ip_network(value, strict=False)
        except ValueError:
            continue
        if net.version == version:
            nets.append(net)
    if not nets:
        return f"Gateway-pushed IPv{version} routes (live session): none; IPv{version} stays outside the tunnel."
    default = any(n.prefixlen == 0 for n in nets)
    return (
        f"Gateway-pushed IPv{version} routes (live session): {', '.join(map(str, nets))}"
        + (f"; default route: all IPv{version} traffic is tunnelled." if default else ".")
    )


_NON_PROFILE_TOMLS = frozenset({"server.toml", "screenshare_seals.toml", "host.toml"})


def list_profiles(base_dir: Path | None = None) -> list[ClientProfile]:
    """Discover all client `.toml` profiles in `config_dir()` (skipping non-profile configs)."""
    base = base_dir or config_dir()
    if not base.is_dir():
        return []
    profiles: list[ClientProfile] = []
    for path in sorted(base.glob("*.toml")):
        if path.name in _NON_PROFILE_TOMLS:
            continue
        try:
            profiles.append(ClientProfile.load(path))
        except Exception:
            # Skip unreadable or malformed files rather than breaking the UI.
            continue
    return profiles


def _run(
    cmd: Iterable[str], *, input_text: str | None = None, timeout: float | None = None
) -> tuple[bool, str]:
    args = list(cmd)
    try:
        res = subprocess.run(
            args,
            capture_output=True,
            text=True,
            input=input_text,
            check=False,
            env={**os.environ, "LC_ALL": "C"} if args[0] == "nmcli" else None,
            timeout=2 if args[0] == "nmcli" and "show" in args else timeout,
        )
    except subprocess.TimeoutExpired as exc:
        # Not str(exc): it quotes the command line, which is long and can hold private paths.
        return False, f"No answer within {exc.timeout:g} seconds."
    except OSError as exc:
        return False, str(exc)
    output = (res.stdout + ("\n" + res.stderr if res.stderr else "")).strip()
    return res.returncode == 0, output


def detect_local_lans() -> tuple[list[str], str]:
    """Read address-derived LAN candidates from connected physical NM devices."""
    ok, output = _run([
        "nmcli", "-t", "-f",
        "GENERAL.DEVICE,GENERAL.TYPE,GENERAL.STATE,IP4.ADDRESS,IP6.ADDRESS",
        "device", "show",
    ])
    if not ok:
        return [], f"LAN detection unavailable (NetworkManager): {output or 'unknown error'}"
    devices: list[dict[str, object]] = []
    device: dict[str, object] | None = None
    for line in output.splitlines():
        key, sep, value = line.partition(":")
        if not sep:
            continue
        value = re.sub(r"\\(.)", r"\1", value)
        if key == "GENERAL.DEVICE":
            device = {"name": value, "addresses": []}
            devices.append(device)
        elif device is not None:
            if key == "GENERAL.TYPE":
                device["type"] = value
            elif key == "GENERAL.STATE":
                device["state"] = value
            elif key.startswith(("IP4.ADDRESS[", "IP6.ADDRESS[")):
                device["addresses"].append(value)

    if not devices or any("type" not in device or "state" not in device for device in devices):
        return [], "LAN detection unavailable: incomplete NetworkManager device data."

    networks = set()
    for device in devices:
        name = device["name"]
        if (device.get("type") not in ("ethernet", "wifi")
                or not str(device.get("state", "")).startswith("100 ")
                or not re.fullmatch(r"[A-Za-z0-9_.-]+", name)
                or not (Path("/sys/class/net") / name / "device").exists()):
            continue
        for address in device["addresses"]:
            try:
                interface = ipaddress.ip_interface(address)
            except ValueError:
                return [], "LAN detection unavailable: NetworkManager returned an invalid address."
            network = interface.network
            if (network.prefixlen in (0, network.max_prefixlen)
                    or interface.ip.is_link_local or interface.ip.is_loopback):
                continue
            networks.add(str(network))
    lans = sorted(networks)
    return lans, (
        "LAN candidates from connected physical Ethernet/Wi-Fi addresses (NetworkManager): "
        + (", ".join(lans) if lans else "none found")
        + ". Other interfaces and routes are not checked."
    )


class TaskRunner:
    """Run one slow command at a time off the UI thread.

    ``dispatch`` hands a callback to the UI thread; ``busy_changed`` runs there.
    """

    def __init__(self, dispatch: Callable, busy_changed: Callable[[], None]) -> None:
        self._dispatch = dispatch
        self._busy_changed = busy_changed
        self._lock = threading.RLock()
        self._closed = False
        self.label = ""

    @property
    def busy(self) -> bool:
        return bool(self.label)

    def run(self, label: str, work: Callable[[], tuple], done: Callable[..., None]) -> bool:
        """Call ``done(*work())`` when finished; False if another task is running.

        Call from the UI thread. ``work`` must return ``(ok, text, ...)``.
        """
        if self._closed or self.busy:
            return False
        self.label = label
        self._busy_changed()

        def deliver(result: tuple) -> None:
            if self._closed:
                return
            self.label = ""
            self._busy_changed()
            done(*result)

        def target() -> None:
            result = work()
            # Serialize with close so Qt cannot be destroyed before the signal is emitted.
            with self._lock:
                if not self._closed:
                    try:
                        self._dispatch(lambda: deliver(result))
                    except RuntimeError:
                        pass

        threading.Thread(target=target, daemon=True).start()
        return True

    def close(self) -> None:
        with self._lock:
            self._closed = True


class LanPoller:
    """Refresh LAN candidates (or another ``query``) off the UI thread, discarding results after close."""

    def __init__(self, dispatch: Callable, update: Callable, query: Callable | None = None) -> None:
        self._query = query
        self._dispatch = dispatch
        self._update = update
        self._lock = threading.RLock()
        self._running = False
        self._closed = False
        self._generation = 0

    def request(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._generation += 1
            if self._running:
                return
            self._running = True
        threading.Thread(target=self._run, daemon=True).start()

    def close(self) -> None:
        with self._lock:
            self._closed = True

    def _run(self) -> None:
        while True:
            with self._lock:
                if self._closed:
                    self._running = False
                    return
                generation = self._generation
            result = (self._query or detect_local_lans)()
            def deliver(generation=generation, result=result) -> None:
                with self._lock:
                    current = not self._closed and generation == self._generation
                if current:
                    self._update(result)

            with self._lock:
                if self._closed:
                    self._running = False
                    return
                if generation != self._generation:
                    continue
                self._running = False
                # Serialize the nonblocking dispatch with close so Qt cannot be
                # destroyed between checking the poller and emitting its signal.
                try:
                    self._dispatch(deliver)
                except RuntimeError:
                    pass
            return


def read_peer_id(identity_path: Path) -> tuple[bool, str]:
    """Compute the SHA-256 PeerId of `identity.json` via `pqpn peer-id`."""
    if not identity_path.is_file():
        return False, f"File not found: {identity_path}"
    return _run([find_pqpn_bin(), "peer-id", "--identity", str(identity_path)])


# ── Protecting the identity key with kuipa ───────────────────────────────────

_KUIPA_REALM = Path("/etc/ipa/ku/realm.json")  # there, and readable, on an enrolled computer

UNLOCK_TEXT = {  # what opens the key: how it is called, and what that means
    "tpm": ("This computer",
            "Opens by itself while you are signed in. A copy of your files is useless elsewhere."),
    "security-key": ("A security key", "You touch it each time you connect."),
    "passphrase": ("A passphrase", "You type it each time you connect."),
    "token": ("A smart card or token", "You enter its PIN each time you connect."),
    "other": ("The device key kuipa already has here", ""),
}
LOST_KEY_TEXT = (
    "If what opens the key is lost, so is the key. You would then join the gateway again with a new invite."
)

# As `pqpn nm add` sets it: ask for these secrets each time and never store them.
_ASK_EACH_TIME = ", ".join(
    f"kuipa-{secret}-flags=2" for secret in ("passphrase", "passkey-pin", "password", "response")
)

_PROTECT_PROBLEMS = {
    "no-kuipa": "kuipa is not installed on this computer.",
    "not-enrolled": "This computer is not enrolled in a FreeIPA realm with kuipa. Ask your administrator.",
    "no-ticket": "Sign in to your organization first: add your account in Settings, Online Accounts, "
                 "or run kinit in a terminal.",
    "realm-unreachable": "Your organization's servers did not answer. If they are only reachable "
                         "through a VPN, connect first and try again.",
    "no-relay": "This gateway cannot open protected keys, so you could not connect any more. Ask its "
                "administrator to turn on the kuipa relay.",
    "shared-key": "Another connection uses the same key. Give each connection a key of its own first.",
}


@dataclass
class Protection:
    """Whether and how a connection's key can be protected; ``problem`` is empty if it can."""

    problem: str = ""
    device: str = ""  # what opens the device key kuipa already has here
    tpm: bool = False
    seals: list[str] = field(default_factory=list)
    seal: str = "pqpn"

    def choices(self) -> list[str]:
        if self.device:
            return [self.device]
        return (["tpm"] if self.tpm else []) + ["security-key", "passphrase"]


def is_protected(prof: ClientProfile) -> bool:
    return prof.identity.strip().lower().endswith(".sealed")


def can_offer_protection(prof: ClientProfile) -> bool:
    """A quick look, without the network: does it make sense to mention kuipa at all?"""
    # Not `kuipa status`, which tells everyone but root that the computer is not enrolled.
    key = prof.resolved_identity()
    return bool(
        key and key.is_file() and not is_protected(prof)
        and _KUIPA_REALM.is_file() and shutil.which(prof.kuipa_bin.strip() or "kuipa")
    )


def _pqpn_error(output: str) -> str:
    """The error a pqpn command ended with, without the log lines before it."""
    return re.split(r"^error: ", output, flags=re.MULTILINE)[-1].strip()


def check_protection(prof: ClientProfile) -> tuple[bool, str, Protection | None]:
    """Ask kuipa and the gateway whether this connection's key can be protected."""
    ok, out = _run([find_pqpn_bin(), "-q", "protect", str(prof.path), "--check", "--json"], timeout=90)
    if not ok:
        return False, _pqpn_error(out), None
    try:
        data = json.loads(out.splitlines()[0])
        problem = data["problem"]
        text = ""
        if data["protected"]:
            text = "This key is protected already."
        elif problem:
            advice = _PROTECT_PROBLEMS.get(problem["code"]) or failure_advice(problem["text"])
            text = f"{advice}\n\nDetails: {problem['text']}" if advice else problem["text"]
        return True, "", Protection(
            text, data["device"] or "", data["tpm"], list(data["seals"]), data["seal"]
        )
    except (ValueError, KeyError, IndexError, TypeError):
        return False, out or "pqpn did not answer.", None


def protect_key(prof: ClientProfile, unlock: str, seal: str, secret: str = "") -> tuple[bool, str]:
    """Seal the key, check it with the gateway and delete the plain one.

    On success the text is empty, or says what is left to do.
    """
    old = str(prof.resolved_identity())
    cmd = [find_pqpn_bin(), "-q", "protect", str(prof.path), "--seal", seal, "--secret-stdin"]
    if unlock in ("tpm", "security-key", "passphrase"):
        cmd += ["--with", unlock]
    ok, out = _run(cmd, input_text=f"{secret}\n")
    if not ok:
        return False, _pqpn_error(out)
    con = prof.nm_connection_name()
    exists, data = _run(["nmcli", "-g", "vpn.data", "connection", "show", "id", con])
    if not exists:
        return True, ""
    if re.search(rf"\bidentity\s*=\s*{re.escape(old)}\s*(,|$)", data):
        # A connection synced with all settings inside names the key file itself.
        try:
            ok, out = nm_sync_profile(ClientProfile.load(prof.path), inline=True)
        except (OSError, ValueError) as exc:
            ok, out = False, str(exc)
    elif "kuipa-passphrase-flags" not in data:
        # Added by an older version: let NetworkManager take what the desktop asks the user for.
        ok, out = _run(["nmcli", "connection", "modify", "id", con, "+vpn.data", _ASK_EACH_TIME])
    if not ok:
        return True, (
            "The key is protected, but the connection in NetworkManager could not be updated for it. "
            f"Edit the connection and sync it to NetworkManager.\n\nDetails: {out}"
        )
    return True, ""


def generate_keys(target_dir: Path, suite: str = "768") -> tuple[bool, str]:
    """Run `pqpn keygen --dir <dir> --suite <suite>`."""
    return _run([find_pqpn_bin(), "keygen", "--dir", str(target_dir), "--suite", suite])


def check_profile(profile: ClientProfile) -> tuple[bool, str]:
    """Validate a saved profile using `pqpn connect --config <path> --check`."""
    return _run([find_pqpn_bin(), "connect", "--config", str(profile.path), "--check"])


def nm_sync_profile(profile: ClientProfile, *, inline: bool = False) -> tuple[bool, str]:
    """Create or replace the NetworkManager VPN connection for `profile`."""
    con_name = profile.nm_connection_name()
    cmd = [find_pqpn_bin(), "nm", "add", str(profile.path), "--name", con_name]
    exists, permissions = _run(
        ["nmcli", "-g", "connection.permissions", "connection", "show", "id", con_name]
    )
    # A connection of one user needs no administrator password. Keep an older one for all users.
    if not exists or permissions.strip():
        cmd.append("--only-me")
    if exists:
        ok, out = _run(["nmcli", "connection", "delete", con_name])
        if not ok:  # adding now would leave two connections with this name
            return ok, out
    if inline:
        cmd.append("--inline")
    return _run(cmd)


def nm_export_keyfile(
    profile: ClientProfile, out_path: Path, *, inline: bool = True
) -> tuple[bool, str]:
    """Export a `.nmconnection` file via `pqpn nm keyfile`."""
    cmd = [
        find_pqpn_bin(),
        "nm",
        "keyfile",
        str(profile.path),
        "--name",
        profile.nm_connection_name(),
        "--out",
        str(out_path),
    ]
    if inline:
        cmd.append("--inline")
    return _run(cmd)


def nm_connection_status(con_name: str) -> str:
    """Return the NetworkManager connection state, including transitional states."""
    if not shutil.which("nmcli"):
        return "unavailable"
    ok, out = _run(["nmcli", "-g", "GENERAL.STATE", "connection", "show", con_name])
    if not ok:
        error = out.lower()
        return "not-registered" if (
            "unknown connection" in error or "no such connection" in error
        ) else "unavailable"
    state = out.lower().strip()
    if re.search(r"\bactivating\b|\bdeactivating\b", state):
        return "transitioning"
    if re.search(r"\bactivated\b", state):
        return "active"
    if not state or state == "--" or re.search(r"\bdeactivated\b", state):
        return "inactive"
    return "unavailable"


def _nm_active_path(con_name: str) -> str | None:
    ok, path = _run(
        ["nmcli", "-g", "GENERAL.DBUS-PATH", "connection", "show", "--active", "id", con_name]
    )
    path = path.strip()
    if ok and re.fullmatch(r"/org/freedesktop/NetworkManager/ActiveConnection/\d+", path):
        return path
    return None


@dataclass(frozen=True)
class Scope:
    """What a connection reaches. ``str()`` is the plain-text form."""

    routes4: list[str] = field(default_factory=list)
    routes6: list[str] = field(default_factory=list)
    dns: list[str] | None = None  # None: not asked
    address: str = ""
    mode: str = ""  # "tun", "netns" or "proxy" for a `pqpn connect` session, "" for NetworkManager
    latency_ms: int | None = None
    shares: list[dict] | None = None  # `shares.list` rows; None: unknown
    screenshare_hosts: list[dict] | None = None  # `screenshare.list` hosts; None: unknown
    screenshare_sessions: list[dict] | None = None  # `screenshare.list` sessions; None: unknown
    looked_up: bool = False  # shares and conflicts were asked for
    conflicts: list[str] = field(default_factory=list)
    note: str = ""  # shown instead of the rest
    reconnecting: bool = False  # NetworkManager has the connection up, but its gateway is gone

    def __str__(self) -> str:
        if self.note:
            lines = [self.note]
        elif self.mode:
            lines = [
                f"Routing: {_ROUTING_MODES.get(self.mode, 'unknown routing')}",
                "Routes: " + (", ".join(self.routes4 + self.routes6) or "none"),
                "Latency: not yet measured" if self.latency_ms is None else f"Latency: {self.latency_ms} ms",
            ]
            if self.dns:
                lines.append("DNS: " + ", ".join(self.dns))
        else:
            none = "no routes reported by NetworkManager"
            lines = ["IPv4: " + (", ".join(self.routes4) or none), "IPv6: " + (", ".join(self.routes6) or none)]
            if self.dns is not None:
                lines.append("DNS: " + (", ".join(self.dns) or "none reported"))
        if self.looked_up:
            lines.append(shares_text(self.shares))
        if self.conflicts:
            more = len(self.conflicts) - 1
            lines.append(self.conflicts[0] + (f" (+{more} more; see `pqpn status`)" if more else ""))
        return "\n".join(lines)


def is_default_route(routes: list[str]) -> bool:
    """Whether ``routes`` of one IP version cover every address, also as two halves."""
    nets = []
    for route in routes:
        if route == "all traffic":
            return True
        try:
            nets.append(ipaddress.ip_network(route, strict=False))
        except ValueError:
            continue
    return bool(nets) and any(net.prefixlen == 0 for net in ipaddress.collapse_addresses(nets))


NOT_CONNECTED = Scope(note="Unavailable unless connected")
_NM_SCOPE_UNKNOWN = Scope(note="Unavailable from NetworkManager")


def nm_routing_scope(con_name: str) -> Scope:
    """Routes reported for the active VPN, not system route selection."""
    routes = []
    for version in (4, 6):
        ok, out = _run(
            ["nmcli", "--escape", "no", "-g", f"IP{version}.ROUTE",
             "connection", "show", "--active", "id", con_name]
        )
        routes.append(_route_destinations(out) if ok else [])
    return Scope(routes4=routes[0], routes6=routes[1])


def _route_destinations(nmcli_routes: str) -> list[str]:
    """Readable destinations from nmcli's ``dst = …, nh = …, mt = …`` route list."""
    found: list[str] = []
    for dst in re.findall(r"dst = ([^,|\s]+)", nmcli_routes):
        try:
            net = ipaddress.ip_network(dst, strict=False)
        except ValueError:
            text = dst
        else:
            if net.is_link_local:  # the kernel's own, not pushed by the gateway
                continue
            if net.prefixlen == 0:
                text = "all traffic"
            else:
                text = str(net.network_address) if net.num_addresses == 1 else str(net)
        if text not in found:
            found.append(text)
    return found


def nm_active_since(con_name: str) -> int | None:
    """Unix time NetworkManager last activated the profile, or None if unknown.

    NetworkManager records this in ``connection.timestamp``; while the
    connection is active it is when the current activation succeeded.
    """
    ok, out = _run(["nmcli", "-g", "connection.timestamp", "connection", "show", "id", con_name])
    value = out.strip()
    return int(value) if ok and value.isdigit() and int(value) > 0 else None


def _nm_vpn_tun_device(con_name: str) -> str | None:
    """The tun device of an active VPN connection.

    For VPNs NetworkManager may report the parent device as the connection's
    interface; the tunnel is the ``tun`` device holding the VPN's address.
    """
    ok, vpn = _run(["nmcli", "-g", "GENERAL.VPN", "connection", "show", "--active", "id", con_name])
    if not ok or vpn.strip() != "yes":
        return None
    ok, addr = _run(["nmcli", "-g", "IP4.ADDRESS", "connection", "show", "--active", "id", con_name])
    addr = addr.strip().split("|")[0].strip()
    if not ok or not addr:
        return None
    ok, devices = _run(["nmcli", "-t", "-f", "DEVICE,TYPE", "device"])
    for line in devices.splitlines() if ok else []:
        dev, _, kind = line.rpartition(":")
        if kind != "tun" or not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", dev):
            continue
        ok, dev_addr = _run(["nmcli", "-g", "IP4.ADDRESS", "device", "show", dev])
        if ok and addr in dev_addr.replace("|", "\n").split():
            return dev
    return None


def nm_tunnel_traffic(con_name: str, sysfs: Path = Path("/sys/class/net")) -> tuple[int, int] | None:
    """Bytes (received, sent) on the active connection's tunnel interface.

    Counters belong to the interface NetworkManager reports for this
    connection and restart when it is recreated. None when unknown.
    """
    ok, out = _run(["nmcli", "-g", "GENERAL.IP-IFACE", "connection", "show", "--active", "id", con_name])
    iface = out.strip()
    if not ok or not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", iface):
        return None
    iface = _nm_vpn_tun_device(con_name) or iface
    try:
        stats = sysfs / iface / "statistics"
        return int((stats / "rx_bytes").read_text()), int((stats / "tx_bytes").read_text())
    except (OSError, ValueError):
        return None


def traffic_text(traffic: tuple[int, int] | None) -> str:
    if traffic is None:
        return "Unavailable unless connected"
    from .mgmt_client import format_bytes

    return f"{format_bytes(traffic[0])} received, {format_bytes(traffic[1])} sent"


def format_elapsed(seconds: float) -> str:
    """Render a non-negative duration as ``1d 2h``, ``3h 4m`` or ``5m`` style text."""
    minutes = max(0, int(seconds)) // 60
    days, rest = divmod(minutes, 1440)
    hours, minutes = divmod(rest, 60)
    if days:
        return f"{days}d {hours}h"
    return f"{hours}h {minutes}m" if hours else f"{minutes}m"


def elapsed_text(since: int | None, now: float | None = None) -> str:
    if since is None:
        return "Unavailable unless connected"
    return format_elapsed((time.time() if now is None else now) - since)


_ROUTING_MODES = {
    "tun": "device-wide routes",
    "netns": "isolated command network namespace",
    "proxy": "proxy only (applications must use the proxy)",
}


def cli_session_for(name: str, sessions: list[dict] | None = None) -> dict | None:
    """The live `pqpn connect` session started from profile ``name`` (its file stem), if any.

    NetworkManager does not manage these, so `pqpn status --json` is the only source.
    """
    if sessions is None:
        ok, output = _run([find_pqpn_bin(), "status", "--json"])
        if not ok:
            return None
        try:
            sessions = json.loads(output)
        except ValueError:
            return None
    for st in sessions if isinstance(sessions, list) else []:
        if isinstance(st, dict) and st.get("profile") and Path(str(st["profile"])).stem == name:
            return st
    return None


def shares_text(rows: object) -> str:
    """One line for the services other devices share with you (`shares.list` rows)."""
    if rows is None:
        return "Shared with you: unavailable"
    if not isinstance(rows, list) or not rows:
        return "Shared with you: nothing"
    items = []
    for r in rows:
        if not isinstance(r, dict):
            continue
        owner = r.get("owner") or str(r.get("owner_peer_id", ""))[:12]
        left = -(-int(r.get("expires_in_secs") or 0) // 60)
        items.append(f"{r.get('name')} at {r.get('address')}:{r.get('port')} from {owner} ({left}m left)")
    if not items:
        return "Shared with you: nothing"
    # One line per service so several shares stay readable.
    return "Shared with you: " + items[0] if len(items) == 1 else "Shared with you:\n  " + "\n  ".join(items)


def share_rows(rows: object) -> list[dict]:
    """The usable ``shares.list`` rows: ``name``, ``owner``, ``host`` (``ADDR:PORT``) and ``minutes`` left.

    The text comes from other devices, so show it without markup.
    """
    found = []
    for r in rows if isinstance(rows, list) else []:
        try:
            address = ipaddress.ip_address(str(r["address"]))
            port, left = int(r["port"]), int(r.get("expires_in_secs") or 0)
        except (AttributeError, KeyError, TypeError, ValueError):
            continue
        if 0 < port < 65536:
            found.append({
                "name": str(r.get("name") or "Service"),
                "owner": str(r.get("owner") or str(r.get("owner_peer_id", ""))[:12]),
                "host": f"[{address}]:{port}" if address.version == 6 else f"{address}:{port}",
                "minutes": -(-left // 60),
            })
    return found


def nm_pushed_shares(con_name: str) -> list[dict] | str | None:
    """Services shared with this device, as the gateway keeps the running connection informed.

    "reconnecting" while the plugin has no tunnel to the gateway and tries to get it back.
    None if the gateway or the running plugin does not support that.
    """
    try:
        res = subprocess.run(
            [find_pqpn_bin(), "nm", "shares", con_name],
            capture_output=True, text=True, check=False, timeout=10,
        )
        rows = json.loads(res.stdout) if res.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return None
    return rows if isinstance(rows, list) or rows == "reconnecting" else None


def shared_services(profile: str) -> list[dict] | None:
    """Ask the gateway (a short separate session) which services are shared with this profile."""
    try:
        # stdout only: the client logs warnings to stderr.
        res = subprocess.run(
            [find_pqpn_bin(), "manage", "--json", "--profile", profile, "shares"],
            capture_output=True, text=True, check=False, timeout=20,
        )
        rows = json.loads(res.stdout) if res.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return None
    return rows if isinstance(rows, list) else None


def screenshare_overview_rows(
    hosts: object,
    sessions: object,
) -> tuple[list[dict], list[dict]]:
    """Normalize `screenshare.list` hosts and caller sessions for the Overview page."""
    host_rows: list[dict] = []
    for h in hosts if isinstance(hosts, list) else []:
        if not isinstance(h, dict):
            continue
        peer_id = str(h.get("peer_id") or "")
        name = str(h.get("name") or peer_id[:12] or "Host")
        profiles = [
            str(p["name"])
            for p in (h.get("profiles") or [])
            if isinstance(p, dict) and p.get("name")
        ]
        active = int(h.get("active_sessions") or 0)
        maximum = int(h.get("max_sessions") or 0)
        host_rows.append({
            "name": name,
            "selector": str(h.get("name") or peer_id),
            "peer_id": peer_id,
            "profiles": profiles,
            "default_profile": profiles[0] if profiles else "desktop",
            "active_sessions": active,
            "max_sessions": maximum,
        })
    session_rows: list[dict] = []
    for s in sessions if isinstance(sessions, list) else []:
        if not isinstance(s, dict) or not s.get("session_id"):
            continue
        caps = s.get("capabilities") if isinstance(s.get("capabilities"), dict) else {}
        session_rows.append({
            "session_id": str(s["session_id"]),
            "host_name": str(s.get("host_name") or str(s.get("host_peer_id", ""))[:12] or "Host"),
            "profile": str(s.get("profile") or "desktop"),
            "state": str(s.get("state") or "detached"),
            "view_only": bool(s.get("view_only") or caps.get("view_only")),
            "audio": bool(s.get("audio") or caps.get("audio")),
        })
    return host_rows, session_rows


def screenshare_list_for_profile(profile: str) -> tuple[list[dict] | None, list[dict] | None]:
    """Query `pqpn screenshare list --json` for a profile (returns `(None, None)` when unavailable)."""
    try:
        res = subprocess.run(
            [find_pqpn_bin(), "screenshare", "list", "--json", "--profile", profile],
            capture_output=True, text=True, check=False, timeout=20,
        )
        data = json.loads(res.stdout) if res.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return None, None
    if not isinstance(data, dict) or not data.get("enabled"):
        return [], []
    hosts = data.get("hosts") if isinstance(data.get("hosts"), list) else []
    sessions = data.get("sessions") if isinstance(data.get("sessions"), list) else []
    return hosts, sessions


def file_drop_list_for_profile(profile: str) -> list[dict] | None:
    """Query `pqpn send --list --json` for a profile (returns `None` when unavailable)."""
    try:
        res = subprocess.run(
            [find_pqpn_bin(), "send", "--list", "--json", "--profile", profile],
            capture_output=True, text=True, check=False, timeout=20,
        )
        data = json.loads(res.stdout) if res.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return None
    if not isinstance(data, dict) or not data.get("enabled"):
        return []
    receivers = data.get("receivers")
    return receivers if isinstance(receivers, list) else []


def file_drop_send_cmd(
    profile: ClientProfile,
    target: str,
    files: list[str],
    *,
    trust: str = "",
    accept_new: bool = False,
) -> tuple[list[str] | None, str]:
    """Build a safe `pqpn send` command line for standalone P2P file drop."""
    if not profile.path:
        return None, "Save the profile before sending files."
    if not _is_safe_cli_token(target):
        return None, "Invalid target device name."
    clean_files = [f for f in files if f]
    if not clean_files:
        return None, "Select at least one file to send."
    cmd = [find_pqpn_bin(), "send", "--profile", str(profile.path)]
    if trust:
        if not _is_safe_cli_token(trust):
            return None, "Invalid trust mode."
        cmd += ["--trust", trust]
    if accept_new:
        cmd.append("--accept-new")
    cmd += ["--", target, *clean_files]
    return cmd, target


def tunnel_conflicts() -> list[str]:
    """Route/DNS conflicts between simultaneous tunnels, as `pqpn status --conflicts` reports them."""
    try:
        res = subprocess.run(
            [find_pqpn_bin(), "status", "--conflicts", "--json"],
            capture_output=True, text=True, check=False, timeout=10,
        )
        found = json.loads(res.stdout) if res.returncode == 0 else []
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return []
    return [c for c in found if isinstance(c, str)]


def cli_down(profile: str) -> tuple[bool, str]:
    """Stop the `pqpn connect` session of a saved profile (`pqpn down`)."""
    return _run([find_pqpn_bin(), "down", profile])


def _is_safe_cli_token(value: str) -> bool:
    """Reject empty strings, leading dashes (option injection), whitespace, and control chars."""
    if not value or value.startswith("-"):
        return False
    return all(ord(ch) >= 0x20 and ord(ch) != 0x7F and not ch.isspace() for ch in value)


def screenshare_cmd(
    profile: ClientProfile,
    *,
    host: str = "",
    session_profile: str = "desktop",
    session_id: str = "",
    takeover: bool = False,
    audio: bool = True,
    viewer: str = "",
) -> tuple[list[str] | None, str]:
    """Build the `pqpn screenshare connect|attach` command and display label."""
    if not profile.path.is_file():
        return None, "Save the profile before starting a screenshare session."
    if viewer and not _is_safe_cli_token(viewer):
        return None, "Invalid screenshare viewer name."
    cmd = [find_pqpn_bin(), "screenshare"]
    if session_id:
        if not _is_safe_cli_token(session_id):
            return None, "Invalid screenshare session ID."
        cmd += ["attach", "--config", str(profile.path)]
        if takeover:
            cmd.append("--takeover")
        if viewer:
            cmd += ["--viewer", viewer]
        cmd += ["--", session_id]
        label = f"session {session_id[:12]}"
    elif host:
        prof_name = session_profile or "desktop"
        if not _is_safe_cli_token(host):
            return None, "Invalid screenshare host name."
        if not _is_safe_cli_token(prof_name):
            return None, "Invalid screenshare profile name."
        cmd += [
            "connect",
            "--session-profile",
            prof_name,
            "--config",
            str(profile.path),
        ]
        if not audio:
            cmd.append("--no-audio")
        if viewer:
            cmd += ["--viewer", viewer]
        cmd += ["--", host]
        label = f"{host} ({prof_name})"
    else:
        return None, "Specify a screenshare host or session ID."
    return cmd, label


def launch_screenshare(
    profile: ClientProfile,
    *,
    host: str = "",
    session_profile: str = "desktop",
    session_id: str = "",
    takeover: bool = False,
    audio: bool = True,
) -> tuple[bool, str]:
    """Start `pqpn screenshare connect` or `attach` detached in the background."""
    cmd, label = screenshare_cmd(
        profile,
        host=host,
        session_profile=session_profile,
        session_id=session_id,
        takeover=takeover,
        audio=audio,
    )
    if cmd is None:
        return False, label
    try:
        subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    except OSError as exc:
        return False, f"Failed to launch `{cmd[0]}`: {exc}"
    return True, f"Launching screenshare viewer for {label}…"


def cli_session_summary(st: dict) -> tuple[str, Scope, int | None, tuple[int, int] | None]:
    """(status label, scope, start time, (rx, tx)) for a `pqpn status --json` record."""
    routes = [str(r) for r in st.get("gateway_routes") or st.get("routes") or []]
    scope = Scope(
        routes4=[r for r in routes if ":" not in r],
        routes6=[r for r in routes if ":" in r],
        dns=[str(d) for d in st.get("dns_servers") or []],
        mode=str(st.get("mode") or "unknown"),
        latency_ms=st.get("latency_ms"),
        shares=shares if isinstance(shares := st.get("shares"), list) else None,
    )
    rx, tx = st.get("rx_bytes"), st.get("tx_bytes")
    traffic = (int(rx), int(tx)) if rx is not None and tx is not None else None
    return f"pqpn connect (PID {st.get('pid')})", scope, st.get("started_at_unix"), traffic


def nm_dns_servers(con_name: str) -> list[str]:
    """DNS servers NetworkManager reports for the active VPN (not what apps use)."""
    servers: list[str] = []
    for field_name in ("IP4.DNS", "IP6.DNS"):
        ok, out = _run(["nmcli", "--escape", "no", "-g", field_name,
                        "connection", "show", "--active", "id", con_name])
        if ok:
            servers += [t for t in re.split(r"[\s|]+", out) if re.fullmatch(r"[0-9a-fA-F:.]+", t)]
    return servers


def nm_address(con_name: str) -> str:
    """This device's address in the active VPN, or "" if unknown."""
    ok, out = _run(["nmcli", "-g", "IP4.ADDRESS", "connection", "show", "--active", "id", con_name])
    match = re.match(r"[0-9.]+", out.strip()) if ok else None
    return match.group(0) if match else ""


def nm_active_connections() -> set[str]:
    """Names of the active NetworkManager VPN connections."""
    ok, out = _run(["nmcli", "-t", "-f", "TYPE,STATE,NAME", "connection", "show", "--active"])
    names = set()
    for line in out.splitlines() if ok else []:
        kind, _, rest = line.partition(":")
        state, _, name = rest.partition(":")
        if kind == "vpn" and state == "activated":
            names.add(name.replace("\\:", ":").replace("\\\\", "\\"))
    return names


# (pattern, explanation), first match wins. Patterns match the text of pqpn and nmcli errors;
# android/…/Failures.kt has the same list for the errors the app can see.
_FAILURES = [
    (r"invite is invalid, expired or already used",
     "This invite has expired or was already used. Ask the gateway administrator for a new one."),
    (r"does not accept invites",
     "This gateway does not accept invites. Ask its administrator how to connect."),
    # Older pqpn versions report a gateway with the wrong identity as an "unauthorized peer".
    (r"identity does not match|unauthorized peer|SHA-256 mismatch",
     "This is not the gateway you expected: its identity does not match. Do not continue until "
     "the gateway administrator confirms the change."),
    (r"certificate|tls error",
     "The gateway's certificate is not trusted. Ask the gateway administrator for its CA "
     "certificate or a new invite."),
    (r"failed to lookup address|name or service not known",
     "The gateway's name could not be found. Check the address and your internet connection."),
    (r"connection refused",
     "The gateway is not accepting connections. It may be down, or the port may be wrong."),
    (r"timed out|no answer within|unreachable",
     "The gateway did not answer. Check your internet connection and the gateway address."),
    (r"stream no longer needed|EOF waiting|rejected tunnel|tunnel closed",
     "The gateway closed the connection. This device may not be authorized, or its access may "
     "have ended. Ask the gateway administrator."),
    (r"insufficient privileges|not authorized to",
     "An administrator has to allow this change to the network settings. Try again and enter "
     "an administrator's password."),
    (r"support private connections",
     "NetworkManager still uses an older PQPN plugin. Restart the computer to finish the update."),
    (r"kuipa seal open failed",
     "This device's protected key was not opened. Try again and check the passphrase or PIN."),
    # nmcli adds the first line whenever the desktop had to ask the user for something.
    (r"cannot ask without '--ask'[\s\S]*Unknown reason",
     "This device's protected key was not opened, or the gateway refused this device. Try again "
     "and check the passphrase or PIN."),
    (r"connection activation failed",
     "NetworkManager could not start the VPN. Check that the gateway is reachable and that this "
     "device is authorized."),
]


def failure_advice(output: str) -> str | None:
    """Explain a failed command and what to do next, or None for an unknown error."""
    return next((text for pattern, text in _FAILURES if re.search(pattern, output, re.IGNORECASE)), None)


def failure_text(output: str) -> str:
    """``failure_advice`` with the command's output kept as details."""
    output = output.strip()
    advice = failure_advice(output)
    if advice:
        return f"{advice}\n\nDetails: {output}"
    return output or "The command failed without an error message."


class NmOutageTracker:
    """Report a sustained loss and subsequent recovery of an observed connection."""

    def __init__(self) -> None:
        self.reset()

    def ended_by_user(self) -> None:
        """Ignore statuses until ``activated()``: a query may still return the old one."""
        self.reset()
        self._ended = True

    def activated(self) -> None:
        self._ended = False

    def reset(self) -> None:
        self._ended = False
        self._connected = False
        self._outage_since: float | None = None
        self._reported = False

    def observe(self, status: str, now: float | None = None) -> str | None:
        now = time.monotonic() if now is None else now
        if self._ended:
            return None
        if status == "active":
            recovered = self._reported
            self.reset()
            self._connected = True
            return "recovered" if recovered else None
        if status != "inactive":
            self._outage_since = None
            return None
        if not self._connected:
            return None
        if self._outage_since is None:
            self._outage_since = now
        elif not self._reported and now - self._outage_since >= 30:
            self._reported = True
            return "outage"
        return None


# NetworkManager's VpnStateChanged: NMVpnConnectionState, and the reasons
# (NMActiveConnectionStateReason) for an end the user asked for: they disconnected,
# or deleted the connection.
VPN_ACTIVATED, VPN_FAILED, VPN_DISCONNECTED = 5, 6, 7
VPN_ENDED_BY_USER = (2, 11)


class NmStatusPoller:
    """Coalesce background queries and deliver only the latest result on the UI thread."""

    def __init__(
        self,
        dispatch: Callable[[Callable[[], None]], object],
        update: Callable[[str, str, Scope, int | None, tuple[int, int] | None], None],
    ) -> None:
        self._dispatch = dispatch
        self._update = update
        self._lock = threading.RLock()
        self._generation = 0
        self._pending: tuple[int, str] | None = None
        self._requested_name: str | None = None
        self._running = False
        self._closed = False
        # The last connected result, and what the slower lookups added to it.
        self._connected: tuple[int, str, str, Scope, int | None, tuple[int, int] | None] | None = None
        self._extras: tuple[str, dict] | None = None  # (connection name, Scope fields)
        self._extras_running = False
        # When an older gateway, which pushes no share list, was last asked for it.
        self._asked: tuple[str, float, list[dict] | None] | None = None
        self._asked_screenshare: tuple[str, float, list[dict] | None, list[dict] | None] | None = None

    def request(self, name: str) -> None:
        with self._lock:
            if self._closed or (self._running and self._requested_name == name):
                return
            self._requested_name = name
            self._generation += 1
            self._pending = (self._generation, name)
            if not self._running:
                self._running = True
                threading.Thread(target=self._run, daemon=True).start()

    def close(self) -> None:
        with self._lock:
            self._closed = True
            self._pending = None

    def _run(self) -> None:
        while True:
            with self._lock:
                if self._closed or self._pending is None:
                    self._running = False
                    return
                generation, name = self._pending
                self._pending = None
            status = nm_connection_status(name)
            scope = NOT_CONNECTED
            since = None
            traffic = None
            if status in ("inactive", "not-registered", "unavailable"):
                session = cli_session_for(name.removeprefix("pqpn-"))
                if session:
                    label, scope, since, traffic = cli_session_summary(session)
                    status = f"cli:{label}"
            if status == "active":
                path = _nm_active_path(name)
                scope = nm_routing_scope(name) if path else _NM_SCOPE_UNKNOWN
                status = nm_connection_status(name)
                if status != "active":
                    scope = NOT_CONNECTED
                elif path and _nm_active_path(name) != path:
                    scope = _NM_SCOPE_UNKNOWN
                else:
                    pushed = nm_pushed_shares(name)
                    lost = pushed == "reconnecting"
                    scope = replace(scope, dns=nm_dns_servers(name), address=nm_address(name),
                                    shares=None if lost else pushed, reconnecting=lost)
                    since = nm_active_since(name)
                    traffic = nm_tunnel_traffic(name)

            connected = status == "active" or status.startswith("cli:")
            if scope.shares is not None:
                scope = replace(scope, looked_up=True)
            with self._lock:
                result = (generation, name, status, scope, since, traffic)
                self._connected = result if connected else None
                if not connected or (self._extras and self._extras[0] != name):
                    self._extras = self._asked = self._asked_screenshare = None
                if self._extras:
                    scope = self._with_extras(scope, self._extras[1])
                if not self._deliver(generation, name, status, scope, since, traffic):
                    return
                # The gateway may take long to answer: never hold up the status for it.
                if connected and not scope.reconnecting and not self._closed and not self._extras_running:
                    self._extras_running = True
                    threading.Thread(target=self._run_extras, args=(name,), daemon=True).start()

    def _deliver(self, generation: int, *result: object) -> bool:
        """Hand a result to the UI thread; False once that is gone. Call with the lock held."""

        def deliver() -> None:
            with self._lock:
                current = not self._closed and generation == self._generation
            if current:
                self._update(*result)

        if not self._closed:
            try:
                self._dispatch(deliver)
            except RuntimeError:
                return False
        return True

    @staticmethod
    def _with_extras(scope: Scope, extras: dict) -> Scope:
        shares = extras["shares"] if scope.shares is None else scope.shares
        return replace(scope, **{**extras, "shares": shares})

    def _ask_shares(self, name: str) -> list[dict] | None:
        """Ask a gateway that does not push the share list, at most once a minute."""
        asked = self._asked
        if asked and asked[0] == name and time.monotonic() - asked[1] < 60:
            return asked[2]
        rows = shared_services(name.removeprefix("pqpn-"))
        self._asked = (name, time.monotonic(), rows)
        return rows

    def _ask_screenshare(self, name: str) -> tuple[list[dict] | None, list[dict] | None]:
        """Ask the gateway for authorized screenshare hosts/sessions, at most once a minute."""
        asked = self._asked_screenshare
        if asked and asked[0] == name and time.monotonic() - asked[1] < 60:
            return asked[2], asked[3]
        hosts, sessions = screenshare_list_for_profile(name.removeprefix("pqpn-"))
        self._asked_screenshare = (name, time.monotonic(), hosts, sessions)
        return hosts, sessions

    def _run_extras(self, name: str) -> None:
        """Look up conflicts, shared services, and screenshare hosts, then add them to the status."""
        try:
            with self._lock:
                pushed = self._connected is not None and self._connected[3].shares is not None
            shares = None if pushed else self._ask_shares(name)
            ss_hosts, ss_sessions = self._ask_screenshare(name)
            extras = {
                "looked_up": True,
                "shares": shares,
                "screenshare_hosts": ss_hosts,
                "screenshare_sessions": ss_sessions,
                "conflicts": tunnel_conflicts(),
            }
        finally:
            with self._lock:
                self._extras_running = False
        with self._lock:
            # The connection may have dropped, or another profile been selected, meanwhile.
            if self._connected is None or self._connected[1] != name:
                return
            generation, _name, status, scope, since, traffic = self._connected
            self._extras = (name, extras)
            self._deliver(generation, name, status, self._with_extras(scope, extras), since, traffic)


def status_text(status: str) -> str:
    """The connection state in words, for a ``NmStatusPoller`` status."""
    if status.startswith("cli:"):
        return f"Connected by {status[4:]}"
    return {
        "active": "Connected",
        "inactive": "Not connected",
        "not-registered": "Not set up yet. Open Configure and sync this profile to NetworkManager.",
        "unavailable": "NetworkManager is not available",
        "transitioning": "Connecting or disconnecting…",
    }.get(status, status)


@dataclass(frozen=True)
class Overview:
    """The headline of a connection's page. ``action`` is what its button does, "" for none."""

    kind: str  # "on", "off", "busy" or "error"
    title: str
    text: str
    button: str = ""
    action: str = ""  # "connect", "disconnect" or "edit"


def overview(
    prof: ClientProfile, status: str, *, since: int | None = None,
    traffic: tuple[int, int] | None = None, failure: str | None = None, busy: str = "",
    reconnecting: bool = False,
) -> Overview:
    """Headline for a ``NmStatusPoller`` status, the last connect error or a running task."""
    if busy:
        return Overview("busy", busy, "")
    if status == "active" and reconnecting:
        return Overview("busy", "Reconnecting…", "The gateway does not answer. Traffic for it waits meanwhile.",
                        "Disconnect", "disconnect")
    if status == "active" or status.startswith("cli:"):
        parts = [] if since is None else ["Just now" if time.time() - since < 60 else elapsed_text(since)]
        parts += [] if traffic is None else traffic_text(traffic).split(", ")
        if status != "active":
            parts.insert(0, f"Started by {status[4:]}")
        return Overview("on", "Connected", "  \u00b7  ".join(parts), "Disconnect", "disconnect")
    if status == "transitioning":
        return Overview("busy", "Connecting or Disconnecting…", "")
    if status == "checking":
        return Overview("busy", "Checking…", "")
    if not prof.server or not prof.server_peer_id:
        return Overview("off", "Not Set Up", "Add the gateway address and ID first.", "Edit Connection", "edit")
    if status == "unavailable":
        return Overview("off", "Not Connected", "NetworkManager is not available. "
                        f"Use `pqpn connect {prof.name}` in a terminal instead.")
    if failure is not None:
        text = failure_advice(failure) or "NetworkManager could not start this connection."
        return Overview("error", "Could Not Connect", text, "Try Again", "connect")
    return Overview("off", "Not Connected", prof.server, "Connect", "connect")


def reach_rows(scope: Scope) -> list[tuple[str, str, str]]:
    """What a connection reaches, as ``(title, text, icon name)``."""
    if scope.note:
        return [("Unknown", scope.note, "dialog-question-symbolic")]
    rows = []
    all4, all6 = is_default_route(scope.routes4), is_default_route(scope.routes6)
    private = ([] if all4 else scope.routes4) + ([] if all6 else scope.routes6)
    if private:
        rows.append(("Private network", ", ".join(private), "network-workgroup-symbolic"))
    if scope.mode in ("netns", "proxy"):
        text = ("Only programs that use the `pqpn connect` proxy" if scope.mode == "proxy"
                else "Only programs started by `pqpn connect`")
        rows.append(("Limited to some programs", text, "utilities-terminal-symbolic"))
    elif all4 or all6:
        version = "" if all4 and all6 else "IPv4 only. IPv6 is not covered." if all4 else "IPv6 only. IPv4 is not covered."
        rows.append(("All internet traffic", version or "Goes through the gateway", "network-vpn-symbolic"))
    else:
        rows.append(("Everything else", "Uses your normal internet connection", "network-wired-symbolic"))
    return rows + [("Address Conflict", text, "dialog-warning-symbolic") for text in scope.conflicts]


def detail_rows(prof: ClientProfile, device_id: str, scope: Scope | None) -> list[tuple[str, str, str]]:
    """Connection details as ``(title, text, what to copy or "")``; ``scope`` is None unless connected."""
    suite = "ML-KEM-1024, ML-DSA-87" if prof.suite == "1024" else "ML-KEM-768, ML-DSA-65"
    rows = [("Gateway", prof.server or "Not set", "")]
    for title, peer in (("Gateway ID", prof.server_peer_id), ("This Device\u2019s ID", device_id)):
        short = peer_fingerprint(peer)
        rows.append((title, short or "Not set", peer if short else ""))
    rows.append(("Encryption", f"{suite}, AES-256-GCM", ""))
    if scope:
        if scope.address:
            rows.append(("Address", scope.address, ""))
        rows.append(("DNS", ", ".join(scope.dns or []) or "None reported", ""))
    return rows


def peer_fingerprint(peer_id: str) -> str:
    """The short form of a peer ID, as `pqpn` prints it (``PeerId::short_fingerprint``); "" if invalid."""
    if not re.fullmatch(r"[0-9a-fA-F]{64}", peer_id):
        return ""
    top, alphabet = int(peer_id[:15], 16), "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
    chars = "".join(alphabet[(top >> (55 - 5 * i)) & 31] for i in range(12))
    return "-".join((chars[:4], chars[4:8], chars[8:]))


def free_profile_name(base_dir: Path | None = None) -> str:
    """The first unused profile name of ``client``, ``client-2``, …"""
    folder, n = base_dir or config_dir(), 1
    while (folder / ((name := "client" if n == 1 else f"client-{n}") + ".toml")).exists():
        n += 1
    return name


def nm_connect(prof: ClientProfile) -> tuple[bool, str]:
    """Activate the profile's NetworkManager connection, adding it first if it is missing."""
    con = prof.nm_connection_name()
    if nm_connection_status(con) == "not-registered":
        if not nm_plugin_installed():
            return False, "The PQPN plugin for NetworkManager is not installed."
        ok, out = nm_sync_profile(prof)
        if not ok:
            return ok, out
    return nm_set_active(con, True)


def delete_profile_text(prof: ClientProfile) -> str:
    """What deleting a profile in the editor removes, and what it leaves behind."""
    return (
        f"The settings file {prof.path} will be deleted. This cannot be undone.\n\n"
        "Identity keys and any NetworkManager connection made from this profile are kept."
    )


def nm_set_active(con_name: str, active: bool) -> tuple[bool, str]:
    """Activate or deactivate a NetworkManager VPN connection."""
    verb = "up" if active else "down"
    return _run(["nmcli", "connection", verb, con_name])


def nm_switch(old_con: str | None, new_con: str) -> tuple[bool, str]:
    """Disconnect ``old_con`` (when given), then connect ``new_con``.

    Stops without connecting if the disconnect fails, so two tunnels are never
    up together; if the connect fails the old one is already down.
    """
    if old_con and old_con != new_con:
        ok, out = nm_set_active(old_con, False)
        if not ok:
            return False, f"Could not disconnect {old_con}: {out}"
    ok, out = nm_set_active(new_con, True)
    return (True, f"Switched to {new_con}") if ok else (
        False, f"Could not connect {new_con}" + (f" ({old_con} is now disconnected)" if old_con and old_con != new_con else "") + f": {out}")


_AUTOSTART_MARKER = "X-PQPN-Autostart=true"


def autostart_path() -> Path:
    """Return the per-user autostart entry owned by PQPN."""
    return config_dir().parent / "autostart" / "org.pqpn.Editor.desktop"


def autostart_enabled() -> bool:
    try:
        return _AUTOSTART_MARKER in autostart_path().read_text(encoding="utf-8")
    except OSError:
        return False


def set_autostart(enabled: bool, toolkit: str = "qt") -> tuple[bool, str]:
    """Start the editor hidden at login; never replace a foreign entry."""
    path = autostart_path()
    if path.exists() and _AUTOSTART_MARKER not in path.read_text(encoding="utf-8", errors="replace"):
        return False, f"{path} exists and was not created by PQPN; leaving it unchanged."
    try:
        if enabled:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(
                "[Desktop Entry]\nType=Application\nName=PQPN VPN Editor\n"
                f"Exec=pqpn-editor --{toolkit} --background\nIcon=org.pqpn.Editor\n"
                f"Terminal=false\n{_AUTOSTART_MARKER}\n",
                encoding="utf-8",
            )
        else:
            path.unlink(missing_ok=True)
    except OSError as exc:
        return False, f"Cannot update {path}: {exc}"
    return True, "Enabled start at login." if enabled else "Disabled start at login."


def is_invite_uri(value: str) -> bool:
    """Return True if *value* looks like a ``pqpn://`` invite URI."""
    return value.strip().startswith("pqpn://")


class InviteError(Exception):
    """Why an invite cannot be used, without its token."""


@dataclass(frozen=True)
class InviteCheck:
    """What an invite leads to; the gateway has proved ``peer_id`` and states the rest."""

    server: str
    peer_id: str
    routes: list[str]
    dns: list[str]
    default_route: bool
    scope_id: str  # for ``join_invite``, so that a changed scope is refused


def _invite_uri(invite_url: str) -> str:
    uri = invite_url.strip()
    if not is_invite_uri(uri) or any(ch.isspace() for ch in uri):
        raise InviteError("Invite URL must start with pqpn:// and contain no whitespace.")
    return uri


def _invite_gateway(invite_url: str) -> tuple[str, str]:
    """The invited gateway's address and peer ID, validated by the CLI. Works offline."""
    ok, output = _run([find_pqpn_bin(), "join", "--preview"], input_text=f"{_invite_uri(invite_url)}\n")
    if not ok:
        raise InviteError("Unable to preview invite. Check the URL and pqpn version.")
    try:
        preview = json.loads(output)
        server = preview["server"]
        peer = preview["server_peer_id"]
        if (not isinstance(server, str) or not re.fullmatch(r"[A-Za-z0-9._:\[\]-]+", server)
                or not isinstance(peer, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", peer)
                or preview["routing_scope"] is not None):
            raise ValueError("invalid preview")
    except (ValueError, KeyError, TypeError):
        raise InviteError("Unable to read the gateway preview.") from None
    return server, peer


def _invite_scope(invite_url: str) -> tuple[list[str], list[str], bool, str]:
    """The gateway-signed (routes, DNS servers, default route, scope ID). Sends no token."""
    uri = _invite_uri(invite_url)
    # Nothing is redeemed yet, so giving up on a silent gateway is safe.
    ok, output = _run([find_pqpn_bin(), "join", "--scope"], input_text=f"{uri}\n", timeout=30)
    if not ok:
        raise InviteError("Gateway could not prove its identity or routing scope.\n"
                          + output.replace(uri, "[invite redacted]"))
    try:
        scope = json.loads(output)
        routes, dns, default = scope["routes"], scope["dns_servers"], scope["default_route"]
        scope_id = scope["scope_id"]
        if (not isinstance(default, bool) or not isinstance(scope_id, str)
                or not all(isinstance(x, str) and re.fullmatch(r"[0-9a-fA-F:.\/]+", x) for x in routes + dns)):
            raise ValueError("invalid scope")
    except (ValueError, KeyError, TypeError):
        raise InviteError("Unable to read the gateway's routing scope.") from None
    return routes, dns, default, scope_id


def check_invite(invite_url: str) -> tuple[bool, str, InviteCheck | None]:
    """Ask the invited gateway to prove its identity and state its scope. Sends no token."""
    try:
        return True, "", InviteCheck(*_invite_gateway(invite_url), *_invite_scope(invite_url))
    except InviteError as exc:
        return False, str(exc), None


def invite_from_image(path: Path) -> tuple[bool, str]:
    """Read a ``pqpn://`` invite from a picture of its QR code (needs ``zbarimg``)."""
    ok, output = _run(["zbarimg", "--quiet", "--raw", str(path)], timeout=15)
    uri = next((line.strip() for line in output.splitlines() if is_invite_uri(line)), "") if ok else ""
    return (True, uri) if uri else (False, "No PQPN invite was found in this picture.")


def join_invite(
    invite_url: str,
    name: str,
    *,
    nm: bool = False,
    force: bool = False,
    base_dir: Path | None = None,
    approved: bool = False,
    accept_default_route: bool = False,
    scope_id: str | None = None,
) -> tuple[bool, str]:
    """Redeem a ``pqpn://`` invite URI via ``pqpn join``."""
    uri = invite_url.strip()
    if not is_invite_uri(uri) or any(ch.isspace() for ch in uri):
        return False, "Invite URL must start with pqpn:// and contain no whitespace."
    clean_name = name.strip()
    if not clean_name or "/" in clean_name or clean_name in (".", ".."):
        return False, "Invalid profile name."
    if not approved:
        return False, "Gateway preview must be approved before joining."
    target_dir = base_dir or config_dir()
    cmd = [find_pqpn_bin(), "join", "--name", clean_name, "--dir", str(target_dir)]
    if force:
        cmd.append("--force")
    if accept_default_route:
        cmd.append("--accept-default-route")
    if scope_id is not None:
        cmd += ["--expect-scope", scope_id]
    # On standard input: other users can see the arguments.
    ok, output = _run(cmd, input_text=f"{uri}\nyes\n")
    output = output.replace(uri, "[invite redacted]")
    if ok and nm:
        # The invite is spent and the device has joined, even if this fails.
        try:
            added, error = nm_sync_profile(ClientProfile.load(target_dir / f"{clean_name}.toml"))
        except (OSError, ValueError) as exc:
            added, error = False, str(exc)
        if not added:
            waiting = f"\n\n{output.strip()}" if pending_approval(output) else ""
            return True, f"{_NOT_REGISTERED}\n\nDetails: {error}{waiting}"
    return ok, output


_NOT_REGISTERED = (
    "This device joined the gateway, but the connection was not added to NetworkManager. "
    "To add it, open Configure and sync the profile to NetworkManager."
)


def join_warning(output: str) -> str | None:
    """What a successful ``join_invite`` left undone, if anything."""
    return output if output.startswith(_NOT_REGISTERED) else None


def pending_approval(output: str) -> str | None:
    """The ID of this device if ``join_invite`` left it waiting for an administrator."""
    found = re.search(r"must approve this device \(([0-9a-f]{64})\)", output)
    return found.group(1) if found else None


def nm_plugin_installed() -> bool:
    """Whether NetworkManager can run PQPN connections on this machine."""
    return shutil.which("nmcli") is not None and any(
        Path(d, "nm-pqpn-service.name").exists()
        for d in ("/usr/lib/NetworkManager/VPN", "/etc/NetworkManager/VPN")
    )
