"""Shared profile, keygen, validation, and NetworkManager backend for PQPN GUIs."""

from __future__ import annotations

import ipaddress
import os
import re
import shutil
import subprocess
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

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
        return cls(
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

    def to_toml(self) -> str:
        lines = [
            f"# pqpn client profile; run with `pqpn connect{'' if self.name == 'client' else ' ' + self.name}`.",
            "# Managed by pqpn-editor (safe to edit by hand).",
            "",
            f"server = {_toml_quote(self.server.strip())}",
            f"server_peer_id = {_toml_quote(self.server_peer_id.strip())}",
        ]
        if self.identity.strip():
            lines.append(f"identity = {_toml_quote(self.identity.strip())}")
        if self.client_cert.strip():
            lines.append(f"client_cert = {_toml_quote(self.client_cert.strip())}")
        if self.sni.strip():
            lines.append(f"sni = {_toml_quote(self.sni.strip())}")
        if self.ca_cert.strip():
            lines.append(f"ca_cert = {_toml_quote(self.ca_cert.strip())}")
        if self.suite != "768":
            lines.append(f"suite = {self.suite}")
        lines.append("")
        if self.proxy_listen.strip() and self.proxy_listen.strip() != "127.0.0.1:1080":
            lines.append(f"proxy_listen = {_toml_quote(self.proxy_listen.strip())}")
        lines.append(f"netns = {'true' if self.netns else 'false'}")
        if self.tun:
            lines.append("tun = true")
        if self.exit_node:
            lines.append("exit_node = true")
        if self.shards != 1:
            lines.append(f"shards = {self.shards}")
        if self.ifname.strip() and self.ifname.strip() != "pqpn0":
            lines.append(f"ifname = {_toml_quote(self.ifname.strip())}")
        if self.command:
            items = ", ".join(_toml_quote(c) for c in self.command)
            lines.append(f"command = [{items}]")
        if self.routes:
            items = ", ".join(_toml_quote(r) for r in self.routes)
            lines.append(f"routes = [{items}]")
        if self.exclude_routes:
            items = ", ".join(_toml_quote(r) for r in self.exclude_routes)
            lines.append(f"exclude_routes = [{items}]")
        for key, val in (
            ("kuipa_bin", self.kuipa_bin),
            ("kuipa_passphrase_file", self.kuipa_passphrase_file),
            ("kuipa_passkey_pin_file", self.kuipa_passkey_pin_file),
            ("kuipa_request", self.kuipa_request),
            ("kuipa_enrollment_file", self.kuipa_enrollment_file),
            ("kuipa_enroll_server", self.kuipa_enroll_server),
            ("kuipa_enroll_hostname", self.kuipa_enroll_hostname),
            ("kuipa_voucher_file", self.kuipa_voucher_file),
        ):
            if val.strip():
                lines.append(f"{key} = {_toml_quote(val.strip())}")
        lines.append("")
        return "\n".join(lines)

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(self.to_toml(), encoding="utf-8")

    def nm_connection_name(self) -> str:
        return f"pqpn-{self.name}"


def parse_csv(text: str) -> list[str]:
    return [part.strip() for part in text.split(",") if part.strip()]


def list_profiles(base_dir: Path | None = None) -> list[ClientProfile]:
    """Discover all client `.toml` profiles in `config_dir()` (skipping `server.toml`)."""
    base = base_dir or config_dir()
    if not base.is_dir():
        return []
    profiles: list[ClientProfile] = []
    for path in sorted(base.glob("*.toml")):
        if path.name == "server.toml":
            continue
        try:
            profiles.append(ClientProfile.load(path))
        except Exception:
            # Skip unreadable or malformed files rather than breaking the UI.
            continue
    return profiles


def _run(cmd: Iterable[str]) -> tuple[bool, str]:
    try:
        res = subprocess.run(
            list(cmd),
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        return False, str(exc)
    output = (res.stdout + ("\n" + res.stderr if res.stderr else "")).strip()
    return res.returncode == 0, output


def read_peer_id(identity_path: Path) -> tuple[bool, str]:
    """Compute the SHA-256 PeerId of `identity.json` via `pqpn peer-id`."""
    if not identity_path.is_file():
        return False, f"File not found: {identity_path}"
    return _run([find_pqpn_bin(), "peer-id", "--identity", str(identity_path)])


def generate_keys(target_dir: Path, suite: str = "768") -> tuple[bool, str]:
    """Run `pqpn keygen --dir <dir> --suite <suite>`."""
    return _run([find_pqpn_bin(), "keygen", "--dir", str(target_dir), "--suite", suite])


def check_profile(profile: ClientProfile) -> tuple[bool, str]:
    """Validate a saved profile using `pqpn connect --config <path> --check`."""
    return _run([find_pqpn_bin(), "connect", "--config", str(profile.path), "--check"])


def nm_sync_profile(profile: ClientProfile, *, inline: bool = False) -> tuple[bool, str]:
    """Create or replace the NetworkManager VPN connection for `profile`."""
    con_name = profile.nm_connection_name()
    # Replace cleanly if an older connection with the same name exists.
    _run(["nmcli", "connection", "delete", con_name])
    cmd = [find_pqpn_bin(), "nm", "add", str(profile.path), "--name", con_name]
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
    """Return `'active'`, `'inactive'`, `'not-registered'`, or `'unavailable'`."""
    if not shutil.which("nmcli"):
        return "unavailable"
    ok, out = _run(["nmcli", "-g", "GENERAL.STATE", "connection", "show", con_name])
    if not ok:
        if "not running" in out.lower() or "could not create nmclient" in out.lower():
            return "unavailable"
        return "not-registered"
    return "active" if "activated" in out.lower() else "inactive"


def nm_set_active(con_name: str, active: bool) -> tuple[bool, str]:
    """Activate or deactivate a NetworkManager VPN connection."""
    verb = "up" if active else "down"
    return _run(["nmcli", "connection", verb, con_name])


def is_invite_uri(value: str) -> bool:
    """Return True if *value* looks like a ``pqpn://`` invite URI."""
    return value.strip().startswith("pqpn://")


def join_invite(
    invite_url: str,
    name: str,
    *,
    nm: bool = False,
    force: bool = False,
    base_dir: Path | None = None,
) -> tuple[bool, str]:
    """Redeem a ``pqpn://`` invite URI via ``pqpn join``."""
    uri = invite_url.strip()
    if not is_invite_uri(uri) or any(ch.isspace() for ch in uri):
        return False, "Invite URL must start with pqpn:// and contain no whitespace."
    clean_name = name.strip()
    if not clean_name or "/" in clean_name or clean_name in (".", ".."):
        return False, "Invalid profile name."
    target_dir = base_dir or config_dir()
    cmd = [find_pqpn_bin(), "join", uri, "--name", clean_name, "--dir", str(target_dir)]
    if force:
        cmd.append("--force")
    if nm:
        cmd.append("--nm")
    return _run(cmd)
