"""Automated tests for the PQPN desktop backend, Qt6 UI (offscreen), and GTK4 module."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "desktop"))

from pqpn_gui import backend, mgmt_client  # noqa: E402
from pqpn_gui.backend import ClientProfile  # noqa: E402
from pqpn_gui.mgmt_client import MgmtBridge, MgmtCancelled, MgmtError, StatsHistory  # noqa: E402


def pump_qt(app, ready, timeout: float = 5.0) -> None:
    """Process Qt events until ``ready()``, so background tasks can deliver."""
    deadline = time.monotonic() + timeout
    while not ready():
        if time.monotonic() > deadline:
            raise AssertionError("timed out waiting for the Qt window")
        app.processEvents()
        time.sleep(0.005)


class TokenRowTests(unittest.TestCase):
    def test_rows_show_label_expiry_and_last_use(self) -> None:
        from pqpn_gui.mgmt_client import token_mint_params, token_rows

        a, b = "aa" * 32, "bb" * 32
        rows = token_rows(
            {
                "digests": [a, b],
                "tokens": [{"digest": a, "label": "CI", "expires_at": 4600, "last_used": 910}],
            },
            now=1000,
        )
        self.assertEqual(rows[0]["title"], "CI")
        self.assertTrue(rows[0]["detail"].startswith("expires in 1h 0m 0s · last used 1m 30s ago"))
        self.assertTrue(rows[1]["title"].startswith("sha256:"))
        self.assertTrue(rows[1]["detail"].startswith("no expiry · never used"))
        self.assertEqual(token_mint_params("  ", 0), {})
        self.assertEqual(token_mint_params(" CI ", 2), {"label": "CI", "ttl_secs": "120"})


class AccessLifetimeTests(unittest.TestCase):
    def test_peer_tags_show_deadline_and_invites_show_lifetime(self) -> None:
        a, b = "aa" * 32, "bb" * 32
        state = {
            "unverifiable_peers": [a],
            "peer_routes": {a: ["10.0.0.0/24"]},
            "peer_expiry": {a: 4600, b: 900},
        }
        self.assertEqual(
            mgmt_client.peer_tags(state, a, now=1000),
            ["unverifiable", "routes: 10.0.0.0/24", "access ends in 1h 0m 0s"],
        )
        self.assertEqual(mgmt_client.peer_tags(state, b, now=1000), ["access expired"])
        self.assertEqual(mgmt_client.peer_tags({}, a, now=1000), [])
        inv = {"expires_in_secs": 60, "hash": "cd" * 32, "access_secs": 7200}
        self.assertIn("access 2h 0m 0s after joining", mgmt_client.invite_detail(inv))
        self.assertNotIn("access", mgmt_client.invite_detail({"hash": "cd" * 32}))


class DeviceAdmissionTests(unittest.TestCase):
    def test_peer_rows_list_suspended_devices_outside_the_allowlist(self) -> None:
        a, b, c = "aa" * 32, "bb" * 32, "cc" * 32
        rows = mgmt_client.peer_rows(
            {"peers": [a, b], "suspended_peers": [c, a], "peer_labels": {a: "laptop"}}
        )
        self.assertEqual([r["peer_id"] for r in rows], [a, b, c])
        self.assertEqual([r["suspended"] for r in rows], [True, False, True])
        self.assertEqual([r["listed"] for r in rows], [True, True, False])
        self.assertEqual([r["title"] for r in rows], ["laptop", "", ""])
        self.assertEqual(
            [r["detail"] for r in rows],
            ["suspended", "authorized", "suspended · not in the allowlist"],
        )

    def test_a_revoked_device_is_listed_once_and_last(self) -> None:
        a, b = "aa" * 32, "bb" * 32
        rows = mgmt_client.peer_rows(
            {
                "peers": [a, b],
                "suspended_peers": [a],
                "revoked_peers": [{"peer_id": a, "revoked_unix": 940, "label": "phone"}],
            },
            now=1000,
        )
        self.assertEqual([r["peer_id"] for r in rows], [b, a])
        self.assertEqual([r["revoked"] for r in rows], [False, True])
        self.assertEqual((rows[1]["title"], rows[1]["detail"]), ("phone", "revoked 1m 0s ago"))

    def test_revoke_result_mentions_other_ways_in(self) -> None:
        res = {"peer_id": "aa" * 32, "invites_revoked": 2, "admission": {"other_sources": True}}
        self.assertIn("cancelled 2 invite(s). Its user may", mgmt_client.revoke_result(res))
        self.assertNotIn("invite", mgmt_client.revoke_result({"peer_id": "aa" * 32}))

    def test_suspend_result_says_when_a_restart_lifts_it(self) -> None:
        res = {"peer_id": "aa" * 32, "suspended": True, "persistent": False}
        self.assertIn("until the gateway restarts", mgmt_client.suspend_result(res))
        self.assertNotIn("restarts", mgmt_client.suspend_result({**res, "persistent": True}))
        self.assertIn("Resumed", mgmt_client.suspend_result({"peer_id": "aa" * 32, "resumed": True}))

    def test_enrollment_rows_and_approval_question(self) -> None:
        new, old = "aa" * 32, "bb" * 32
        rows = mgmt_client.enrollment_rows(
            {
                "enrollments": [
                    {"peer_id": new, "requested_unix": 940, "label": "phone", "replaces": old},
                    {"peer_id": old, "requested_unix": 1000, "label": "tv", "replaces": None},
                ]
            },
            now=1000,
        )
        self.assertIn("asked 1m 0s ago · replaces bbbb", rows[0]["detail"])
        self.assertEqual(rows[1]["detail"], "asked 0s ago")
        body = mgmt_client.confirm_approve(rows[0])[1]
        self.assertIn(new, body)
        self.assertIn("loses access", body)
        self.assertNotIn("loses access", mgmt_client.confirm_approve(rows[1])[1])

    def test_history_is_newest_first(self) -> None:
        rows = mgmt_client.history_rows(
            {
                "events": [
                    {"unix": 1, "event": "minted", "label": "phone", "actor": "cc" * 32},
                    {"unix": 2, "event": "revoked", "label": "-"},
                    {"unix": 3, "event": "someday", "label": "x", "peer_id": "aa" * 32},
                ]
            }
        )
        self.assertEqual([r["title"] for r in rows], ["someday: x", "Invite revoked", "Invite created: phone"])
        self.assertIn("by cccc", rows[2]["detail"])
        self.assertEqual(rows[1]["detail"], "")


class CliSessionOverviewTests(unittest.TestCase):
    def test_session_is_found_by_profile_stem_and_summarised(self) -> None:
        from pqpn_gui import backend

        st = {
            "pid": 42, "profile": "/home/u/.config/pqpn/work.toml", "mode": "tun",
            "gateway_routes": ["10.0.0.0/8"], "latency_ms": 12, "dns_servers": ["10.0.0.1"],
            "started_at_unix": 1000, "rx_bytes": 5, "tx_bytes": 7,
        }
        other = {"pid": 1, "profile": "/x/home.toml", "mode": "proxy"}
        self.assertIs(backend.cli_session_for("work", [other, st]), st)
        self.assertIsNone(backend.cli_session_for("missing", [other, st]))
        label, summary, since, traffic = backend.cli_session_summary(st)
        scope = str(summary)
        self.assertEqual(label, "pqpn connect (PID 42)")
        self.assertIn("device-wide routes", scope)
        self.assertIn("Routes: 10.0.0.0/8", scope)
        self.assertIn("Latency: 12 ms", scope)
        self.assertIn("DNS: 10.0.0.1", scope)
        self.assertEqual((since, traffic), (1000, (5, 7)))
        fresh = backend.cli_session_summary({"pid": 2, "mode": "proxy"})
        self.assertIn("Latency: not yet measured", str(fresh[1]))
        self.assertIsNone(fresh[3])
        self.assertEqual(backend.status_text("cli:" + label), "Connected by pqpn connect (PID 42)")


class SharesTextTests(unittest.TestCase):
    def test_rows_are_summarised_and_empty_or_bad_input_says_nothing(self) -> None:
        from pqpn_gui import backend

        rows = [{"name": "demo", "address": "10.100.0.2", "port": 8080, "owner": "alice",
                 "expires_in_secs": 61}]
        self.assertEqual(
            backend.shares_text(rows),
            "Shared with you: demo at 10.100.0.2:8080 from alice (2m left)",
        )
        self.assertEqual(backend.shares_text([]), "Shared with you: nothing")
        two = rows + [dict(rows[0], name="wiki", port=80)]
        self.assertEqual(
            backend.shares_text(two).splitlines()[1:],
            ["  demo at 10.100.0.2:8080 from alice (2m left)",
             "  wiki at 10.100.0.2:80 from alice (2m left)"],
        )
        self.assertEqual(backend.shares_text({"error": 1}), "Shared with you: nothing")
        self.assertEqual(backend.shares_text(None), "Shared with you: unavailable")
        self.assertEqual(
            backend.share_rows(rows + [dict(rows[0], address="fd00::1"), dict(rows[0], address="x/../"), "bad"]),
            [{"name": "demo", "owner": "alice", "host": "10.100.0.2:8080", "minutes": 2},
             {"name": "demo", "owner": "alice", "host": "[fd00::1]:8080", "minutes": 2}],
        )


class InviteQrTests(unittest.TestCase):
    def test_svg_encodes_invite_with_white_background(self) -> None:
        from xml.etree import ElementTree

        uri = "pqpn://join?server=vpn.example:443&peer=" + "a" * 64 + "&token=secret"
        svg = mgmt_client.invite_qr_svg(uri)
        root = ElementTree.fromstring(svg)
        self.assertTrue(root.tag.endswith("svg"))
        self.assertTrue(any(element.tag.endswith("path") for element in root))
        self.assertTrue(any(element.tag.endswith("rect") for element in root))
        self.assertNotIn(b"secret", svg)

    def test_oversized_invite_reports_error(self) -> None:
        with self.assertRaisesRegex(ValueError, "too long"):
            mgmt_client.invite_qr_svg("pqpn://join?" + "x" * 5000)


class AutostartTests(unittest.TestCase):
    def test_autostart_toggles_only_pqpn_owned_entry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {"XDG_CONFIG_HOME": tmp}):
            self.assertFalse(backend.autostart_enabled())
            self.assertTrue(backend.set_autostart(True)[0])
            self.assertTrue(backend.autostart_enabled())
            self.assertIn("--qt --background", backend.autostart_path().read_text())
            self.assertTrue(backend.set_autostart(True, "gtk")[0])
            self.assertIn("--gtk --background", backend.autostart_path().read_text())
            self.assertTrue(backend.set_autostart(False)[0])
            self.assertFalse(backend.autostart_path().exists())
            foreign = backend.autostart_path()
            foreign.parent.mkdir(parents=True, exist_ok=True)
            foreign.write_text("[Desktop Entry]\nExec=other\n")
            self.assertFalse(backend.set_autostart(True)[0])
            self.assertFalse(backend.set_autostart(False)[0])
            self.assertEqual(foreign.read_text(), "[Desktop Entry]\nExec=other\n")


class BackendTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.cfg_dir = Path(self._tmp.name) / "pqpn"
        self.cfg_dir.mkdir(parents=True)
        self._old_xdg = os.environ.get("XDG_CONFIG_HOME")
        os.environ["XDG_CONFIG_HOME"] = self._tmp.name

    def tearDown(self) -> None:
        if self._old_xdg is None:
            os.environ.pop("XDG_CONFIG_HOME", None)
        else:
            os.environ["XDG_CONFIG_HOME"] = self._old_xdg
        self._tmp.cleanup()

    def test_profile_roundtrip_and_cli_integration(self) -> None:
        # Generate real post-quantum keys via the pqpn binary.
        key_dir = self.cfg_dir / "work"
        ok, out = backend.generate_keys(key_dir, suite="768")
        self.assertTrue(ok, out)

        ok, peer_id = backend.read_peer_id(key_dir / "identity.json")
        self.assertTrue(ok, peer_id)
        self.assertEqual(len(peer_id.strip()), 64)

        prof = ClientProfile(
            name="work",
            path=self.cfg_dir / "work.toml",
            server="vpn.example.test:8443",
            sni="vpn.example.test",
            server_peer_id=peer_id.strip(),
            identity="work/identity.json",
            suite="768",
            routes=["10.100.0.0/16", "192.168.50.0/24"],
            exclude_routes=["127.0.0.0/8"],
            netns=True,
            shards=4,
            ifname="pqpn0",
        )
        self.assertEqual(prof.validate(), [])
        prof.save()

        # Reload and compare.
        loaded = backend.list_profiles(self.cfg_dir)
        self.assertEqual(len(loaded), 1)
        got = loaded[0]
        self.assertEqual(got.server, prof.server)
        self.assertEqual(got.server_peer_id, prof.server_peer_id)
        self.assertEqual(got.routes, prof.routes)
        self.assertEqual(got.shards, 4)
        self.assertTrue(got.netns)

        # Validate with `pqpn connect --config ... --check`.
        ok, report = backend.check_profile(got)
        self.assertTrue(ok, report)
        self.assertIn("Configuration OK", report)

        # Export `.nmconnection` keyfile via `pqpn nm keyfile`.
        kf_path = Path(self._tmp.name) / "pqpn-work.nmconnection"
        ok, out = backend.nm_export_keyfile(got, kf_path, inline=True)
        self.assertTrue(ok, out)
        text = kf_path.read_text(encoding="utf-8")
        self.assertIn("service-type=org.freedesktop.NetworkManager.pqpn", text)
        self.assertIn("shards=4", text)
        self.assertIn("routes=10.100.0.0/16,192.168.50.0/24", text)

    def test_validation_catches_errors(self) -> None:
        bad = ClientProfile(
            name="bad/name",
            path=self.cfg_dir / "bad.toml",
            server="no-port-here",
            server_peer_id="not-hex",
            identity="",
            suite="999",
            shards=99,
            routes=["not-a-cidr"],
        )
        errs = bad.validate()
        self.assertGreaterEqual(len(errs), 6, errs)

    def test_routing_preview_reports_candidates_and_uncertainty(self) -> None:
        ipv4, ipv6, overlaps = backend.routing_preview(
            ["10.0.0.1/8", "fd00::/8"],
            ["10.1.0.0/16", "fd12::/16"],
            True,
            ["10.2.0.0/16", "fd34::/16"],
        )
        self.assertIn("10.0.0.0/8", ipv4)
        self.assertIn("10.1.0.0/16", ipv4)
        self.assertIn("CLI IPv4 exit node requested", ipv4)
        self.assertIn("fd00::/8", ipv6)
        self.assertIn("fd12::/16", ipv6)
        self.assertIn("unknown (connect to see them)", ipv6)
        self.assertIn("Gateway-pushed routes", ipv4)
        self.assertIn("10.0.0.0/8 overlaps LANs: 10.2.0.0/16", overlaps)
        self.assertIn("fd00::/8 overlaps LANs: fd34::/16", overlaps)
        self.assertIn("10.0.0.0/8 overlaps exclusions: 10.1.0.0/16", overlaps)
        self.assertIn("IPv4 exit route overlaps exclusions", overlaps)

        _, _, notes = backend.routing_preview([], [], False, ["bad"])
        self.assertIn("LAN overlap unknown", notes)
        self.assertIn("Invalid CIDRs", notes)
        self.assertIn("Gateway routes and other system routes are not checked", notes)

    def test_routing_preview_uses_live_gateway_routes(self) -> None:
        ipv4, ipv6, notes = backend.routing_preview(
            [], ["192.168.1.0/24"], False, ["192.168.0.0/16"],
            gateway_routes=["0.0.0.0/0", "10.100.0.0/16"],
        )
        self.assertIn("all IPv4 traffic is tunnelled", ipv4)
        self.assertIn("IPv6 routes (live session): none", ipv6)
        self.assertIn("gateway route 0.0.0.0/0 overlaps LANs: 192.168.0.0/16", notes)
        self.assertIn("gateway route 0.0.0.0/0 overlaps exclusions: 192.168.1.0/24", notes)
        self.assertNotIn("Gateway routes and other", notes)
        # No live session: stays explicit about what is unknown.
        ipv4, _, notes = backend.routing_preview([], [], False, [])
        self.assertIn("unknown (connect to see them)", ipv4)
        self.assertIn("Gateway routes and other", notes)
        self.assertIsNone(backend.active_gateway_routes("not-a-path"))

    def test_gtk_routing_preview_uses_unsaved_form_values(self) -> None:
        from pqpn_gui.gtk_editor import PqpnGtkWindow

        window = SimpleNamespace(
            _loading=False,
            _current=None,
            _routes_row=Mock(get_text=Mock(return_value="10.0.0.0/8, fd00::/8")),
            _exclude_row=Mock(get_text=Mock(return_value="10.1.0.0/16")),
            _exit_node_row=Mock(get_active=Mock(return_value=False)),
            _preview_lans=Mock(get_text=Mock(return_value="10.2.0.0/16")),
            _detected_lans=(["fd34::/16"], "NetworkManager snapshot"),
            _preview_ipv4=Mock(), _preview_ipv6=Mock(), _preview_overlaps=Mock(),
        )
        PqpnGtkWindow._refresh_routing_preview(window)
        self.assertIn("10.1.0.0/16", window._preview_ipv4.set_subtitle.call_args.args[0])
        self.assertIn("fd00::/8", window._preview_ipv6.set_subtitle.call_args.args[0])
        self.assertIn("10.2.0.0/16", window._preview_overlaps.set_subtitle.call_args.args[0])
        self.assertIn("fd34::/16", window._preview_overlaps.set_subtitle.call_args.args[0])

    def test_detect_lans_ignores_vpn_defaults_and_disconnected_devices(self) -> None:
        output = "\n".join([
            "GENERAL.DEVICE:eth0", "GENERAL.TYPE:ethernet", "GENERAL.STATE:100 (connected)",
            "IP4.ADDRESS[1]:192.168.10.7/24", r"IP6.ADDRESS[1]:fd12\:\:7/64",
            "IP4.ADDRESS[2]:10.2.3.4/0", r"IP6.ADDRESS[2]:fe80\:\:7/64",
            "GENERAL.DEVICE:tun0", "GENERAL.TYPE:tun", "GENERAL.STATE:100 (connected)",
            "IP4.ADDRESS[1]:10.8.0.2/24",
            "GENERAL.DEVICE:tap0", "GENERAL.TYPE:ethernet", "GENERAL.STATE:100 (connected)",
            "IP4.ADDRESS[1]:10.9.0.2/24",
            "GENERAL.DEVICE:wlan0", "GENERAL.TYPE:wifi", "GENERAL.STATE:30 (disconnected)",
            "IP4.ADDRESS[1]:172.16.0.2/16",
        ])
        with patch.object(backend, "_run", return_value=(True, output)), \
             patch.object(Path, "exists", lambda path: "eth0" in str(path)):
            lans, source = backend.detect_local_lans()
        self.assertEqual(lans, ["192.168.10.0/24", "fd12::/64"])
        self.assertIn("NetworkManager", source)
        _, _, notes = backend.routing_preview(
            ["192.168.0.0/16", "fd12::/48"], [], False,
            ["10.0.0.0/8"], (lans, source),
        )
        self.assertIn("192.168.10.0/24", notes)
        self.assertIn("fd12::/64", notes)
        self.assertNotIn("10.8.0.0/24", notes)

    def test_lan_detection_failure_does_not_reuse_or_invent_networks(self) -> None:
        with patch.object(backend, "_run", return_value=(False, "NetworkManager unavailable")):
            lans, source = backend.detect_local_lans()
        self.assertEqual(lans, [])
        _, _, notes = backend.routing_preview(["10.0.0.0/8"], [], False, ["10.1.0.0/16"], (lans, source))
        self.assertIn("10.1.0.0/16", notes)
        self.assertIn("detection unavailable", notes)
        with patch.object(backend, "_run", return_value=(True, "GENERAL.DEVICE:eth0")):
            self.assertIn("incomplete", backend.detect_local_lans()[1])

    def test_qt_routing_preview_combines_manual_and_detected_lans(self) -> None:
        from pqpn_gui.qt_editor import PqpnQtWindow

        window = SimpleNamespace(
            _loading=False,
            _current=None,
            _routes=Mock(text=Mock(return_value="10.0.0.0/8, fd00::/8")),
            _exclude=Mock(text=Mock(return_value="")),
            _exit_node=Mock(isChecked=Mock(return_value=False)),
            _preview_lans=Mock(text=Mock(return_value="10.1.0.0/16")),
            _detected_lans=(["fd34::/16"], "NetworkManager snapshot"),
            _preview_ipv4=Mock(), _preview_ipv6=Mock(), _preview_overlaps=Mock(),
        )
        PqpnQtWindow._refresh_routing_preview(window)
        notes = window._preview_overlaps.setText.call_args.args[0]
        self.assertIn("10.1.0.0/16", notes)
        self.assertIn("fd34::/16", notes)
        self.assertIn("NetworkManager snapshot", notes)

    def test_lan_poller_discards_old_and_closed_results(self) -> None:
        queued = []
        updates = []
        poller = backend.LanPoller(queued.append, updates.append)
        with patch.object(backend.threading, "Thread"), \
             patch.object(backend, "detect_local_lans", side_effect=[
                 (["10.0.0.0/8"], "old"), (["192.168.0.0/16"], "new"),
                 ([], "closed"),
             ]):
            poller.request()
            poller._run()
            poller.request()
            queued.pop(0)()
            self.assertEqual(updates, [])
            poller._run()
            queued.pop(0)()
            self.assertEqual(updates, [(["192.168.0.0/16"], "new")])
            poller.request()
            poller._run()
            poller.close()
            queued.pop(0)()
            self.assertEqual(len(updates), 1)

    def test_lan_worker_does_not_dispatch_after_close_during_query(self) -> None:
        started = threading.Event()
        release = threading.Event()
        finished = threading.Event()
        dispatch = Mock()

        def detect() -> tuple[list[str], str]:
            started.set()
            if not release.wait(2):
                raise AssertionError("query was not released")
            return ["192.168.0.0/16"], "NetworkManager"

        poller = backend.LanPoller(dispatch, Mock())
        with patch.object(backend, "detect_local_lans", side_effect=detect):
            worker = threading.Thread(target=lambda: (poller._run(), finished.set()))
            worker.start()
            try:
                self.assertTrue(started.wait(2))
                poller.close()
                release.set()
                self.assertTrue(finished.wait(2))
                dispatch.assert_not_called()
            finally:
                release.set()
                worker.join(2)

    def test_nm_worker_does_not_dispatch_after_close_during_query(self) -> None:
        started = threading.Event()
        release = threading.Event()
        finished = threading.Event()
        dispatch = Mock()

        def status(_name: str) -> str:
            started.set()
            if not release.wait(2):
                raise AssertionError("query was not released")
            return "inactive"

        with patch.object(backend, "nm_connection_status", side_effect=status):
            poller = backend.NmStatusPoller(dispatch, Mock())
            worker = threading.Thread(target=lambda: (poller._run(), finished.set()))
            with patch.object(backend.threading, "Thread"):
                poller.request("work")
            worker.start()
            try:
                self.assertTrue(started.wait(2))
                poller.close()
                release.set()
                self.assertTrue(finished.wait(2))
                dispatch.assert_not_called()
            finally:
                release.set()
                worker.join(2)

    def test_nm_status_and_routing(self) -> None:
        with patch.object(backend.shutil, "which", return_value="/usr/bin/nmcli"), \
             patch.object(backend, "_run") as run:
            for output, expected in (
                ("activated", "active"),
                ("deactivated", "inactive"),
                ("activating", "transitioning"),
                ("deactivating", "transitioning"),
            ):
                run.return_value = (True, output)
                self.assertEqual(backend.nm_connection_status("pqpn-work"), expected)
            run.return_value = (False, "NetworkManager is not running")
            self.assertEqual(backend.nm_connection_status("pqpn-work"), "unavailable")
            run.return_value = (False, "unknown connection")
            self.assertEqual(backend.nm_connection_status("pqpn-work"), "not-registered")
            run.return_value = (False, "permission denied")
            self.assertEqual(backend.nm_connection_status("pqpn-work"), "unavailable")
            run.return_value = (True, "unknown state")
            self.assertEqual(backend.nm_connection_status("pqpn-work"), "unavailable")
            run.side_effect = [(True, "dst = 0.0.0.0/0"), (True, "dst = fd00::/8")]
            scope = str(backend.nm_routing_scope("pqpn-work"))
            self.assertIn("IPv4: all traffic", scope)
            self.assertIn("IPv6: fd00::/8", scope)
            self.assertIn("IP6.ROUTE", run.call_args_list[-1].args[0])
            self.assertIn("--escape", run.call_args_list[-1].args[0])
            run.side_effect = [(True, "dst = 10.0.0.0/24, nh = 0.0.0.0 | dst = 192.0.2.1/32"), (True, "dst = fe80::/64, nh = ::")]
            self.assertEqual(str(backend.nm_routing_scope("pqpn-work")),
                             "IPv4: 10.0.0.0/24, 192.0.2.1\nIPv6: no routes reported by NetworkManager")
            run.side_effect = [(True, "--"), (False, "no active connection")]
            scope = str(backend.nm_routing_scope("pqpn-work"))
            self.assertEqual(scope.count("no routes reported"), 2)
            self.assertNotIn("no active connection", scope)

    def test_invite_preview_and_join_require_approval(self) -> None:
        uri = "pqpn://join?server=vpn.example:443&peer=" + "a" * 64 + "&token=secret"
        result = '{"server":"vpn.example:443","server_peer_id":"' + "a" * 64 + '","routing_scope":null}'
        with patch.object(backend, "_run", return_value=(True, result)) as run:
            self.assertEqual(backend._invite_gateway(uri), ("vpn.example:443", "a" * 64))
            self.assertEqual(run.call_args.args[0][-2:], ["join", "--preview"])
            self.assertEqual(run.call_args.kwargs["input_text"], f"{uri}\n")
            run.reset_mock()
            self.assertFalse(backend.join_invite(uri, "home")[0])
            run.assert_not_called()
            backend.join_invite(uri, "home", approved=True)
            self.assertNotIn(uri, run.call_args.args[0])
            self.assertEqual(run.call_args.kwargs["input_text"], f"{uri}\nyes\n")
            run.return_value = (True, '{"server":"x","server_peer_id":"bad","routing_scope":null}')
            self.assertFalse(backend.check_invite(uri)[0])
            run.return_value = (False, uri)
            self.assertNotIn("secret", backend.check_invite(uri)[1])
            self.assertNotIn("secret", backend.join_invite(uri, "home", approved=True)[1])

    def test_launcher_moves_the_invite_out_of_the_arguments(self) -> None:
        import runpy

        launcher = str(Path(__file__).resolve().parents[1] / "pqpn-editor")
        uri = "pqpn://join?token=secret"
        path = list(sys.path)
        try:
            main = runpy.run_path(launcher)["main"]
            with patch.object(sys, "argv", [launcher, "--gtk", uri]), \
                 patch.object(sys, "orig_argv", ["python3", launcher, "--gtk", uri]), \
                 patch("os.execve", side_effect=SystemExit) as again:
                self.assertRaises(SystemExit, main)
            _program, args, env = again.call_args.args
            self.assertEqual(args, ["python3", launcher, "--gtk"])
            with patch.object(sys, "argv", args[1:]), patch.dict(os.environ, env), \
                 patch("pqpn_gui.gtk_editor.main", return_value=0) as editor:
                self.assertEqual(main(), 0)
                self.assertNotIn(uri, os.environ.values())
            self.assertEqual(editor.call_args.args[0][1:], ["--join-uri", uri])
        finally:
            sys.path[:] = path

    def test_scope_preview_and_default_route_flag(self) -> None:
        uri = "pqpn://join?server=vpn.example:443&peer=" + "a" * 64 + "&token=secret"
        scope = '{"routes":["0.0.0.0/0"],"dns_servers":["10.0.0.1"],"default_route":true,"scope_id":"0.0.0.0/0|10.0.0.1"}'
        with patch.object(backend, "_run", return_value=(True, scope)) as run:
            self.assertEqual(
                backend._invite_scope(uri), (["0.0.0.0/0"], ["10.0.0.1"], True, "0.0.0.0/0|10.0.0.1")
            )
            self.assertEqual(run.call_args.args[0][-2:], ["join", "--scope"])
            self.assertEqual(run.call_args.kwargs["input_text"], f"{uri}\n")
            backend.join_invite(uri, "home", approved=True)
            self.assertNotIn("--accept-default-route", run.call_args.args[0])
            backend.join_invite(uri, "home", approved=True, accept_default_route=True)
            self.assertIn("--accept-default-route", run.call_args.args[0])
            backend.join_invite(uri, "home", approved=True, scope_id="x|y")
            self.assertEqual(run.call_args.args[0][-2:], ["--expect-scope", "x|y"])
            run.return_value = (True, '{"routes":["bad route"],"dns_servers":[],"default_route":false,"scope_id":""}')
            with self.assertRaises(backend.InviteError):
                backend._invite_scope(uri)
            run.return_value = (False, "failed for " + uri)
            with self.assertRaises(backend.InviteError) as refused:
                backend._invite_scope(uri)
            self.assertNotIn("secret", str(refused.exception))

    def _qt_join(self, app, win, *, default_route: bool = False, uri: str = "pqpn://join?token=secret"):
        """The join dialog of ``win``, with the gateway checked."""
        route = "0.0.0.0/0" if default_route else "10.0.0.0/8"
        check = backend.InviteCheck("vpn.example:443", "a" * 64, [route], ["10.0.0.1"], default_route, "scope")
        win._on_join_invite(uri)
        with patch.object(backend, "check_invite", return_value=(True, "", check)) as asked:
            win._join_dialog.continue_btn.click()
            pump_qt(app, lambda: not win._tasks.busy)
        asked.assert_called_once_with(uri)
        return win._join_dialog

    def test_qt_join_shows_the_gateway_before_redeeming(self) -> None:
        app, win = self._qt_window("a")
        with patch.object(backend, "join_invite") as join:
            dlg = self._qt_join(app, win)
            self.assertEqual(dlg.gateway.rows[0].title, "vpn.example:443")
            self.assertEqual([r.title for r in dlg.reach.rows], ["10.0.0.0/8", "Everything else"])
            dlg.step.buttons["Back"].click()
            self.assertIs(dlg.step, dlg._first)
            self.assertEqual(dlg.windowTitle(), "Join with an Invite")
            self.assertEqual(dlg.uri_edit.text(), "pqpn://join?token=secret")
            dlg.reject()
            dlg = self._qt_join(app, win)
            win._on_join_invite("pqpn://other")  # must not swap the invite being looked at
            self.assertIs(win._join_dialog, dlg)
            self.assertEqual(dlg.uri_edit.text(), "pqpn://join?token=secret")
            dlg.reject()
            self.assertFalse(dlg.is_open)
            join.assert_not_called()
        win.close()

    def test_qt_join_checks_the_name_and_reports_an_unusable_invite(self) -> None:
        app, win = self._qt_window("a")
        win._on_join_invite()
        dlg = win._join_dialog
        self.assertFalse(dlg.continue_btn.isEnabled())
        dlg.uri_edit.setText("pqpn://join?token=secret")
        with patch.object(backend, "check_invite", return_value=(False, "<b>no</b>", None)) as check:
            for name, says in (("a", "already have"), ("../x", "cannot contain")):
                dlg.name_edit.setText(name)
                dlg.continue_btn.click()
                self.assertIn(says, dlg.step.message.text())
            check.assert_not_called()
            dlg.name_edit.setText("b")
            dlg.continue_btn.click()
            self.assertFalse(dlg.name_edit.isEnabled())
            pump_qt(app, lambda: not win._tasks.busy)
        self.assertIn("<b>no</b>", dlg.step.message.text())
        self.assertTrue(dlg.continue_btn.isEnabled() and dlg.name_edit.isEnabled())
        dlg.reject()
        win.close()

    def test_qt_join_with_a_default_route_says_so_and_connects_when_asked(self) -> None:
        app, win = self._qt_window("a")

        def joins(_uri: str, name: str, **_options: object) -> tuple[bool, str]:
            ClientProfile.new_default(name, self.cfg_dir).save()
            return True, "Joined"

        with patch.object(backend, "nm_plugin_installed", return_value=True), \
             patch.object(backend, "nm_connect", return_value=(True, "")) as connect, \
             patch.object(backend, "join_invite", side_effect=[(False, "refused")]) as join:
            dlg = self._qt_join(app, win, default_route=True)
            self.assertEqual(dlg.join_btn.text(), "Route All Traffic and Join")
            self.assertTrue(dlg.step.buttons["Back"].isDefault() and not dlg.join_btn.isDefault())
            self.assertEqual(dlg.reach.rows[0].title, "All internet traffic")
            dlg.join_btn.click()
            self.assertFalse(dlg.join_btn.isEnabled())
            pump_qt(app, lambda: not win._tasks.busy)
            self.assertIn("refused", dlg.step.message.text())
            join.side_effect = joins
            dlg.join_btn.click()
            pump_qt(app, lambda: not win._tasks.busy)
            options = join.call_args.kwargs
            self.assertTrue(options["accept_default_route"] and options["approved"])
            self.assertEqual(options["scope_id"], "scope")
            self.assertEqual(win._current.name, "client")
            connect.assert_not_called()
            dlg.step.buttons["Connect Now"].click()
            pump_qt(app, lambda: not win._tasks.busy)
            self.assertEqual(connect.call_args.args[0].name, "client")
            self.assertFalse(dlg.isVisible())
        win.close()

    def test_qt_join_finishes_after_its_dialog_was_closed(self) -> None:
        app, win = self._qt_window("a")
        from PyQt6.QtWidgets import QMessageBox

        for ok in (True, False):
            release = threading.Event()

            def slow(_uri: str, name: str, ok=ok, release=release, **_options: object) -> tuple[bool, str]:
                release.wait(5)
                if ok:
                    ClientProfile.new_default(name, self.cfg_dir).save()
                return ok, "output"

            with patch.object(backend, "join_invite", side_effect=slow), \
                 patch.object(QMessageBox, "open") as told:
                dlg = self._qt_join(app, win)
                dlg.join_btn.click()
                dlg.reject()
                release.set()
                pump_qt(app, lambda: not win._tasks.busy)
                self.assertEqual(told.called, not ok)
            self.assertEqual(win._current.name, "client")
        win.close()

    def _qt_window(self, *names: str):
        os.environ["QT_QPA_PLATFORM"] = "offscreen"
        from PyQt6.QtWidgets import QApplication, QSystemTrayIcon
        from pqpn_gui.qt_editor import PqpnQtWindow

        app = QApplication.instance() or QApplication([])
        for name in names:
            prof = ClientProfile.new_default(name, self.cfg_dir)
            prof.server, prof.server_peer_id = f"{name}.example:443", "a" * 64
            prof.save()
        for patcher in (
            patch.object(backend, "NmStatusPoller"),
            patch.object(QSystemTrayIcon, "isSystemTrayAvailable", return_value=False),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)
        return app, PqpnQtWindow()

    def test_qt_switching_profiles_never_loses_edits_silently(self) -> None:
        app, win = self._qt_window("a", "b")
        from PyQt6.QtWidgets import QMessageBox

        buttons = QMessageBox.StandardButton
        with patch.object(QMessageBox, "question") as question:
            win._list.setCurrentRow(1)  # clean form: no prompt
            question.assert_not_called()
            win._list.setCurrentRow(0)

            question.return_value = buttons.Cancel
            win._identity.setText("edited.json")
            win._list.setCurrentRow(1)
            pump_qt(app, lambda: question.call_count == 1)
            self.assertEqual((win._current.name, win._list.currentRow()), ("a", 0))
            self.assertEqual(win._identity.text(), "edited.json")
            self.assertFalse(win.close())  # cancelling also keeps the window open

            question.return_value = buttons.Discard
            win._list.setCurrentRow(1)
            pump_qt(app, lambda: win._current.name == "b")
            win._list.setCurrentRow(0)
            self.assertEqual(win._identity.text(), "a/identity.json")

            question.return_value = buttons.Save
            win._server.setText("new.example:443")
            win._list.setCurrentRow(1)
            pump_qt(app, lambda: win._current.name == "b")
            self.assertEqual(ClientProfile.load(self.cfg_dir / "a.toml").server, "new.example:443")
            self.assertTrue(win.close())

    def test_joining_says_when_an_administrator_must_approve(self) -> None:
        app, win = self._qt_window()
        out = f"Joined vpn:1, but an administrator must approve this device ({'ab' * 32}) before it can connect."
        self.assertEqual(backend.pending_approval(out), "ab" * 32)
        self.assertIsNone(backend.pending_approval("Joined vpn:1"))
        with patch.object(backend, "nm_plugin_installed", return_value=True), \
             patch.object(backend, "join_invite", return_value=(True, out)):
            dlg = self._qt_join(app, win)
            dlg.join_btn.click()
            pump_qt(app, lambda: not win._tasks.busy)
        self.assertEqual(list(dlg.step.buttons), ["Close"])  # connecting would be refused
        dlg.step.buttons["Close"].click()
        win.close()

    def test_qt_delete_needs_confirmation(self) -> None:
        app, win = self._qt_window("a", "b")
        from PyQt6.QtWidgets import QMessageBox

        buttons = QMessageBox.StandardButton
        with patch.object(QMessageBox, "question", return_value=buttons.Cancel) as question:
            win._on_delete_profile()
            self.assertTrue((self.cfg_dir / "a.toml").exists())
            question.return_value = buttons.Yes
            win._on_delete_profile()
            self.assertFalse((self.cfg_dir / "a.toml").exists())
        win.close()

    def test_qt_connect_does_not_block_the_window(self) -> None:
        app, win = self._qt_window("a")
        release = threading.Event()

        def slow(_prof):
            release.wait(5)
            return True, ""

        with patch.object(backend, "nm_connect", side_effect=slow) as act:
            win._on_nm_toggle()  # returns while nmcli is still running
            self.assertIn("Connecting", win._overview.title_label.text())
            self.assertTrue(win._overview.button.isHidden())
            win._apply_nm_status("pqpn-a", "inactive", backend.NOT_CONNECTED)
            self.assertIn("Connecting", win._overview.title_label.text())
            win._on_nm_toggle()  # a second click does not start another
            release.set()
            pump_qt(app, lambda: not win._tasks.busy)
            act.assert_called_once_with(win._current)
        win.close()

    def test_qt_admin_actions_need_confirmation(self) -> None:
        app, win = self._qt_window()
        pane = win._admin_pane
        with patch.object(pane, "_run_admin_rpc") as rpc:
            for confirmed in (False, True):
                with patch.object(pane, "_confirm", return_value=confirmed):
                    pane._on_kick("s")
                    pane._on_suspend("ab" * 32, True)
                    pane._on_enrollment({"peer_id": "ab" * 32, "title": "x", "replaces": ""}, True)
                    pane._on_enrollment({"peer_id": "ab" * 32, "title": "x", "replaces": ""}, False)
                    pane._on_revoke_peer("ab" * 32)
                    pane._on_revoke_token("cd" * 32)
                    pane._on_revoke_invite("ef" * 32)
                self.assertEqual(rpc.call_count, 7 if confirmed else 0)
            pane._on_suspend("ab" * 32, False)  # letting a device back in cuts nobody off
            self.assertEqual(rpc.call_args.args[0], "peers.resume")
        win.close()

    def test_failures_explain_what_to_do_and_keep_the_original_error(self) -> None:
        for error, advice in (
            ("error: transport protocol error: invite is invalid, expired or already used", "already used"),
            ("error: transport protocol error: gateway identity does not match the invite", "not the gateway"),
            ("error: protocol error: unauthorized peer: af3e", "not the gateway"),
            ("error: protocol error: gateway identity does not match the pinned peer ID: the gateway is af3e", "not the gateway"),
            ("error: http/2 error: stream error received: stream no longer needed", "may not be authorized"),
            ("error: io error: Connection refused (os error 111)", "not accepting"),
            ("error: io error: unexpected error: upstream certificate rejected", "not trusted"),
            ("No answer within 30 seconds.", "did not answer"),
        ):
            text = backend.failure_text(error)
            self.assertIn(advice, text)
            self.assertTrue(text.endswith(f"Details: {error}"))
        self.assertEqual(backend.failure_text("something odd"), "something odd")
        self.assertIn("without an error", backend.failure_text(""))

    def _saved(self, text: str, **changes: object) -> str:
        path = self.cfg_dir / "kept.toml"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        prof = ClientProfile.load(path)
        for key, value in changes.items():
            setattr(prof, key, value)
        prof.save()
        return path.read_text(encoding="utf-8")

    def test_saving_keeps_what_the_editor_does_not_know(self) -> None:
        text = ('# mine\nserver = "a:1"\nroutes = [\n  "10.0.0.0/8", # office\n]\n'
                'allow_default_route = false\nfail_closed = true\nshards = 2')
        self.assertEqual(self._saved(text), text)
        self.assertEqual(
            self._saved(text, server="b:2", routes=["10.1.0.0/16"], shards=1, exit_node=True),
            '# mine\nserver = "b:2"\nroutes = ["10.1.0.0/16"]\n'
            'allow_default_route = false\nfail_closed = true\nexit_node = true\n')
        # After a table header a new key would belong to that table.
        self.assertEqual(self._saved('server = "a:1"\n[later]\nx = 1\n', tun=True),
                         'tun = true\nserver = "a:1"\n[later]\nx = 1\n')

    def test_saving_keeps_changes_made_to_the_file_meanwhile(self) -> None:
        path = self.cfg_dir / "kept.toml"
        self._saved('server = "a:1"\nidentity = "key.json"\n')
        prof = ClientProfile.load(path)
        path.write_text('server = "a:1"\nidentity = "key.json.sealed"\n', encoding="utf-8")
        prof.server = "b:2"
        prof.save()
        self.assertEqual(path.read_text(encoding="utf-8"), 'server = "b:2"\nidentity = "key.json.sealed"\n')

    def test_a_file_the_editor_cannot_change_is_left_alone(self) -> None:
        text = '"server" = "a:1"\n'
        with self.assertRaises(ValueError):
            self._saved(text, server="b:2")
        self.assertEqual((self.cfg_dir / "kept.toml").read_text(encoding="utf-8"), text)

    def test_unopened_key_is_not_blamed_on_the_gateway(self) -> None:
        output = ("Warning: password for 'vpn.secrets.kuipa-passkey-pin' not given in 'passwd-file' and nmcli "
                  "cannot ask without '--ask' option.\nError: Connection activation failed: Unknown reason")
        self.assertIn("passphrase or PIN", backend.failure_text(output))

    def test_timeout_error_does_not_quote_the_invite(self) -> None:
        exc = backend.subprocess.TimeoutExpired(["pqpn", "join", "pqpn://join?token=secret"], 30)
        with patch.object(backend.subprocess, "run", side_effect=exc):
            self.assertEqual(backend._run(["pqpn"]), (False, "No answer within 30 seconds."))

    def test_gtk_reports_only_connections_lost_against_the_users_will(self) -> None:
        from pqpn_gui import gtk_outage

        timers: dict[int, tuple] = {}
        notes: list[tuple] = []
        bus = Mock()
        with patch.object(gtk_outage.OutageWatch, "_get", autospec=True) as get, \
             patch.object(gtk_outage.GLib, "timeout_add_seconds",
                          side_effect=lambda _s, run, name: timers.update({len(timers) + 1: (run, name)}) or len(timers)), \
             patch.object(gtk_outage.GLib, "source_remove", side_effect=lambda t: timers.pop(t)):
            get.side_effect = lambda _w, path, _i, prop, then: then(
                {"ActiveConnections": ["/old"], "VpnState": 5, "Id": f"pqpn-{path[1:]}"}[prop])
            profiles = {"pqpn-old": "old", "pqpn-new": "new"}
            watch = gtk_outage.OutageWatch(profiles.get, lambda *a: notes.append(a), bus)

            watch._on_state("/old", 7, 2)  # switched off by the user
            self.assertEqual(timers, {})

            watch._on_state("/new", 5, 1)
            watch._on_state("/new", 6, 4)
            self.assertEqual(len(timers), 1)
            watch._on_state("/new", 5, 1)  # back in time
            self.assertEqual((timers, notes), ({}, []))

            watch._on_state("/new", 6, 4)
            run, name = timers[1]
            self.assertFalse(run(name))
            self.assertEqual(notes, [("new", "The connection to the gateway was lost.", True)])
            timers.clear()
            watch._on_state("/new", 5, 1)
            self.assertEqual(notes[1:], [("new", "Connected again.", False)])

            watch._on_state("/never-up", 6, 9)
            watch._on_state("/other", 5, 1)  # not one of our connections
            watch._on_state("/other", 6, 4)
            for run, name in list(timers.values()):
                run(name)
            self.assertEqual(len(notes), 2)
            timers.clear()
            watch.close()
        bus.signal_unsubscribe.assert_called_once()

    def test_outage_notifications_require_sustained_observed_disconnect(self) -> None:
        tracker = backend.NmOutageTracker()
        self.assertIsNone(tracker.observe("inactive", 0))
        self.assertIsNone(tracker.observe("active", 1))
        self.assertIsNone(tracker.observe("inactive", 2))
        self.assertIsNone(tracker.observe("active", 31))
        self.assertIsNone(tracker.observe("inactive", 32))
        self.assertIsNone(tracker.observe("unavailable", 63))
        self.assertIsNone(tracker.observe("inactive", 64))
        self.assertEqual(tracker.observe("inactive", 94), "outage")
        self.assertIsNone(tracker.observe("inactive", 100))
        self.assertEqual(tracker.observe("active", 101), "recovered")
        self.assertIsNone(tracker.observe("active", 102))
        tracker.reset()
        self.assertIsNone(tracker.observe("inactive", 200))
        self.assertIsNone(tracker.observe("inactive", 240))

        tracker.observe("active", 300)
        tracker.ended_by_user()
        self.assertIsNone(tracker.observe("active", 301))  # a query from before the end
        self.assertIsNone(tracker.observe("inactive", 302))
        self.assertIsNone(tracker.observe("inactive", 340))
        tracker.activated()
        tracker.observe("active", 341)
        self.assertIsNone(tracker.observe("inactive", 342))
        self.assertEqual(tracker.observe("inactive", 372), "outage")

    def test_qt_learns_which_connections_the_user_ended(self) -> None:
        from pqpn_gui.qt_nm import VpnEnds

        with patch("pqpn_gui.qt_nm.QDBusConnection"), \
             patch.object(VpnEnds, "_get", lambda _s, path, _i, prop, then: prop == "Id" and then(path[1:])):
            ends = VpnEnds()
            up, ended = [], []
            ends.activated.connect(up.append)
            ends.ended_by_user.connect(ended.append)
            for path in ("/a", "/b"):
                ends._on_state(path, backend.VPN_ACTIVATED, 0)
            ends._on_state("/a", backend.VPN_FAILED, 0)
            ends._on_state("/b", backend.VPN_DISCONNECTED, 2)
            ends._on_state("/unknown", backend.VPN_DISCONNECTED, 2)
        self.assertEqual((up, ended), (["a", "b"], ["b"]))

    def test_qt_tray_selects_profile_without_connecting(self) -> None:
        os.environ["QT_QPA_PLATFORM"] = "offscreen"
        from PyQt6.QtWidgets import QApplication, QSystemTrayIcon
        from pqpn_gui.qt_editor import PqpnQtWindow

        app = QApplication.instance() or QApplication([])
        profiles = [
            ClientProfile.new_default("work", self.cfg_dir),
            ClientProfile.new_default("home", self.cfg_dir),
        ]
        with patch.object(backend, "list_profiles", return_value=profiles), \
             patch.object(backend, "NmStatusPoller"), \
             patch.object(backend, "nm_set_active") as connect, \
             patch.object(QSystemTrayIcon, "isSystemTrayAvailable", return_value=True):
            win = PqpnQtWindow()
            win._build_tray_menu()
            actions = win._tray_menu.actions()[1].menu().actions()
            actions[1].trigger()
            self.assertEqual(win._current.name, "home")
            connect.assert_not_called()
            win._quitting = True
            win.close()
            app.processEvents()

    def test_nm_poller_discards_routes_if_connection_drops_during_query(self) -> None:
        callbacks = []
        update = Mock()
        poller = backend.NmStatusPoller(callbacks.append, update)
        with patch.object(backend.threading, "Thread"), \
             patch.object(backend, "nm_connection_status", side_effect=["active", "inactive"]), \
             patch.object(backend, "_nm_active_path", return_value="/old"), \
             patch.object(backend, "nm_routing_scope", return_value=backend.Scope(routes4=["old"])):
            poller.request("pqpn-work")
            poller._run()
        callbacks[0]()
        update.assert_called_once_with("pqpn-work", "inactive", backend.NOT_CONNECTED, None, None)
        poller.close()

    def test_nm_poller_discards_routes_if_active_instance_changes(self) -> None:
        callbacks = []
        update = Mock()
        poller = backend.NmStatusPoller(callbacks.append, update)
        with patch.object(backend.threading, "Thread"), \
             patch.object(backend, "nm_connection_status", return_value="active"), \
             patch.object(backend, "_nm_active_path", side_effect=["/old", "/new"]), \
             patch.object(backend, "nm_routing_scope", return_value=backend.Scope(routes4=["old"])):
            poller.request("pqpn-work")
            poller._run()
        callbacks[0]()
        update.assert_called_once_with(
            "pqpn-work", "active", backend.Scope(note="Unavailable from NetworkManager"), None, None
        )
        poller.close()

    def test_nm_poller_shows_the_status_before_the_slow_gateway_lookup(self) -> None:
        release, status = threading.Event(), ["active"]
        updates: list[tuple] = []

        def shares(_profile: str) -> str:
            release.wait(5)
            return [{"name": "demo", "address": "10.0.0.3", "port": 80, "owner": "pub", "expires_in_secs": 60}]

        def wait_for(cond) -> None:
            deadline = time.monotonic() + 2
            while not cond() and time.monotonic() < deadline:
                time.sleep(0.005)
            self.assertTrue(cond(), updates)

        poller = backend.NmStatusPoller(lambda cb: cb(), lambda *a: updates.append(a))
        with patch.object(backend, "nm_connection_status", side_effect=lambda _n: status[0]), \
             patch.object(backend, "_nm_active_path", return_value="/a"), \
             patch.object(backend, "nm_routing_scope", return_value=backend.Scope(routes4=["10.0.0.0/8"])), \
             patch.object(backend, "nm_dns_servers", return_value=["10.0.0.1"]), \
             patch.object(backend, "nm_address", return_value="10.0.0.2"), \
             patch.object(backend, "nm_active_since", return_value=None), \
             patch.object(backend, "nm_tunnel_traffic", return_value=None), \
             patch.object(backend, "cli_session_for", return_value=None), \
             patch.object(backend, "tunnel_conflicts", return_value=[]), \
             patch.object(backend, "nm_pushed_shares", return_value=None), \
             patch.object(backend, "shared_services", side_effect=shares) as lookup:
            try:
                poller.request("pqpn-work")
                wait_for(lambda: updates)
                self.assertEqual(updates[0][1], "active")
                self.assertEqual((updates[0][2].dns, updates[0][2].looked_up), (["10.0.0.1"], False))
                wait_for(lambda: not poller._running)
                poller.request("pqpn-work")  # a second poll does not start a second lookup
                wait_for(lambda: len(updates) == 2 and not poller._running)
                self.assertEqual(lookup.call_count, 1)
                release.set()
                wait_for(lambda: len(updates) == 3 and not poller._extras_running)
                self.assertIn("Shared with you: demo at 10.0.0.3:80", str(updates[2][2]))
                self.assertEqual(updates[2][2].address, "10.0.0.2")

                # A lookup that ends after the connection dropped changes nothing.
                release.clear()
                poller._asked = None  # as after a minute
                poller.request("pqpn-work")
                wait_for(lambda: len(updates) == 4 and not poller._running)
                self.assertIn("demo", str(updates[3][2]))  # the last answer stays on screen
                status[0] = "inactive"
                poller.request("pqpn-work")
                wait_for(lambda: len(updates) == 5 and not poller._running)
                release.set()
                wait_for(lambda: not poller._extras_running)
                time.sleep(0.05)
                self.assertEqual((len(updates), updates[-1][1]), (5, "inactive"))
            finally:
                release.set()
                poller.close()

    def test_pushed_shares_spare_the_gateway_a_question(self) -> None:
        row = {"name": "demo", "address": "10.0.0.3", "port": 80, "owner": "pub", "expires_in_secs": 60}
        for pushed, asked in ([row], 0), ([], 0), (None, 1), ("reconnecting", 0):
            updates: list[tuple] = []
            poller = backend.NmStatusPoller(lambda cb: cb(), lambda *a, u=updates: u.append(a))
            with patch.object(backend, "nm_connection_status", return_value="active"), \
                 patch.object(backend, "_nm_active_path", return_value="/a"), \
                 patch.object(backend, "_run", return_value=(False, "")), \
                 patch.object(backend, "tunnel_conflicts", return_value=["overlap"]), \
                 patch.object(backend, "nm_pushed_shares", return_value=pushed), \
                 patch.object(backend, "shared_services", return_value=[row]) as gateway:
                lost = pushed == "reconnecting"  # then there is nobody to ask
                for seen in (1, 2) if lost else (2, 4):  # an older gateway is not asked again at each poll
                    poller.request("pqpn-work")
                    deadline = time.monotonic() + 2
                    while (len(updates) < seen or poller._running or poller._extras_running) \
                            and time.monotonic() < deadline:
                        time.sleep(0.005)
                poller.close()
            self.assertEqual(gateway.call_count, asked, pushed)
            self.assertEqual(updates[-1][2].reconnecting, lost)
            if lost:
                self.assertIsNone(updates[-1][2].shares)
                continue
            self.assertEqual(updates[0][2].shares, pushed)
            self.assertEqual(updates[-1][2].shares, [row] if pushed is None else pushed)
            self.assertEqual(updates[-1][2].conflicts, ["overlap"])

    def test_join_that_only_fails_to_register_is_reported_as_joined(self) -> None:
        uri = "pqpn://join?server=vpn.example:443&token=secret"
        ClientProfile.new_default("x", self.cfg_dir).save()
        with patch.object(backend, "_run", return_value=(True, "Client profile written to ~/x.toml")), \
             patch.object(backend, "nm_sync_profile", return_value=(False, "nmcli failed")) as sync:
            ok, out = backend.join_invite(uri, "x", nm=True, approved=True, base_dir=self.cfg_dir)
            self.assertTrue(ok)
            self.assertIn("not added to NetworkManager", backend.join_warning(out) or "")
            self.assertTrue(out.endswith("Details: nmcli failed"))
            sync.return_value = (True, "")
            ok, out = backend.join_invite(uri, "x", nm=True, approved=True, base_dir=self.cfg_dir)
            self.assertEqual((ok, backend.join_warning(out)), (True, None))
        with patch.object(backend, "_run", return_value=(False, "error: invite is invalid")), \
             patch.object(backend, "nm_sync_profile") as sync:
            self.assertFalse(backend.join_invite(uri, "x", nm=True, approved=True)[0])
            sync.assert_not_called()

    def test_sync_adds_for_the_user_but_keeps_connections_of_all_users(self) -> None:
        prof = ClientProfile.new_default("x", self.cfg_dir)
        for results, verbs, only_me in (
            ([(False, "no such connection"), (True, "")], ["show", "add"], True),
            ([(True, "user:me"), (True, ""), (True, "")], ["show", "delete", "add"], True),
            ([(True, ""), (True, ""), (True, "")], ["show", "delete", "add"], False),
            ([(True, ""), (False, "denied")], ["show", "delete"], False),  # not two of one name
        ):
            with patch.object(backend, "_run", side_effect=results) as run:
                self.assertEqual(backend.nm_sync_profile(prof), results[-1])
            cmds = [call.args[0] for call in run.call_args_list]
            self.assertEqual([next(v for v in ("show", "delete", "add") if v in c) for c in cmds], verbs)
            self.assertEqual("--only-me" in cmds[-1], only_me)

    def test_nm_switch_never_connects_after_failed_disconnect(self) -> None:
        with patch.object(backend, "nm_set_active", side_effect=[(False, "busy")]) as act:
            ok, msg = backend.nm_switch("old", "new")
        self.assertFalse(ok)
        act.assert_called_once_with("old", False)
        with patch.object(backend, "nm_set_active", side_effect=[(True, ""), (True, "")]) as act:
            self.assertTrue(backend.nm_switch("old", "new")[0])
        self.assertEqual([c.args for c in act.call_args_list], [("old", False), ("new", True)])
        with patch.object(backend, "nm_set_active", side_effect=[(True, ""), (False, "x")]):
            ok, msg = backend.nm_switch("old", "new")
        self.assertFalse(ok)
        self.assertIn("old is now disconnected", msg)
        with patch.object(backend, "nm_set_active", return_value=(True, "")) as act:
            backend.nm_switch(None, "new")
        act.assert_called_once_with("new", True)

    def test_nm_tunnel_traffic_reads_the_connections_interface(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            stats = Path(d) / "tun0" / "statistics"
            stats.mkdir(parents=True)
            (stats / "rx_bytes").write_text("2048\n")
            (stats / "tx_bytes").write_text("10\n")
            with patch.object(backend, "_run", return_value=(True, "tun0\n")):
                self.assertEqual(backend.nm_tunnel_traffic("c", Path(d)), (2048, 10))
            for bad in ((True, "../etc"), (True, ""), (False, "tun0"), (True, "tun1")):
                with patch.object(backend, "_run", return_value=bad):
                    self.assertIsNone(backend.nm_tunnel_traffic("c", Path(d)))
        self.assertEqual(backend.traffic_text((2048, 10)), "2.0 KiB received, 10 B sent")
        self.assertEqual(backend.traffic_text(None), "Unavailable unless connected")

    def test_nm_tunnel_traffic_prefers_the_vpn_tun_device_over_the_parent(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            for name, rx in (("enp0s2", "999999"), ("pqpn0", "84")):
                stats = Path(d) / name / "statistics"
                stats.mkdir(parents=True)
                (stats / "rx_bytes").write_text(rx)
                (stats / "tx_bytes").write_text("1")
            replies = [
                (True, "enp0s2\n"),  # GENERAL.IP-IFACE: the parent device
                (True, "yes\n"),  # GENERAL.VPN
                (True, "10.100.0.2/32\n"),  # connection IP4.ADDRESS
                (True, "enp0s2:ethernet\npqpn0:tun\n"),  # devices
                (True, "10.100.0.2/32\n"),  # pqpn0 IP4.ADDRESS
            ]
            with patch.object(backend, "_run", side_effect=replies):
                self.assertEqual(backend.nm_tunnel_traffic("c", Path(d)), (84, 1))

    def test_active_gateway_routes_falls_back_to_the_networkmanager_connection(self) -> None:
        replies = [
            (True, "[]"),  # pqpn status --json: no CLI session
            (True, "activated\n"),  # connection state
            (True, "dst = 10.100.0.0/24, nh = 0.0.0.0, mt = 50\n"),
            (True, "dst = 2001:db8::/32, nh = ::, mt = 50 | dst = fe80::/64, nh = ::, mt = 256\n"),
        ]
        with patch.object(backend, "_run", side_effect=replies):
            self.assertEqual(
                backend.active_gateway_routes(Path("/x/work.toml")),
                ["10.100.0.0/24", "2001:db8::/32"],
            )
        with patch.object(backend, "_run", side_effect=[(True, "[]"), (True, "--")]):
            self.assertIsNone(backend.active_gateway_routes(Path("/x/work.toml")))

    def test_nm_dns_lists_reported_servers_only(self) -> None:
        with patch.object(backend, "_run", side_effect=[(True, "10.0.0.1 | 10.0.0.2\n"), (True, "--")]):
            self.assertEqual(backend.nm_dns_servers("c"), ["10.0.0.1", "10.0.0.2"])
        with patch.object(backend, "_run", side_effect=[(True, "--"), (False, "error")]):
            self.assertEqual(backend.nm_dns_servers("c"), [])
            self.assertIn("DNS: none reported", str(backend.Scope(dns=[])))

    def test_nm_active_since_and_elapsed_text(self) -> None:
        with patch.object(backend, "_run") as run:
            run.return_value = (True, "1700000000\n")
            self.assertEqual(backend.nm_active_since("pqpn-work"), 1700000000)
            for bad in ((True, "0"), (True, ""), (True, "--"), (False, "1700000000")):
                run.return_value = bad
                self.assertIsNone(backend.nm_active_since("pqpn-work"))
        self.assertEqual(backend.format_elapsed(90), "1m")
        self.assertEqual(backend.format_elapsed(3 * 3600 + 5 * 60), "3h 5m")
        self.assertEqual(backend.format_elapsed(2 * 86400 + 3600), "2d 1h")
        self.assertEqual("1h 0m", backend.elapsed_text(1000, now=1000 + 3600))
        self.assertEqual(backend.elapsed_text(None), "Unavailable unless connected")

    def test_nm_active_path_requires_one_active_connection(self) -> None:
        with patch.object(backend, "_run") as run:
            run.return_value = (True, "/org/freedesktop/NetworkManager/ActiveConnection/12")
            self.assertEqual(
                backend._nm_active_path("pqpn-work"),
                "/org/freedesktop/NetworkManager/ActiveConnection/12",
            )
            run.return_value = (True, "/org/freedesktop/NetworkManager/ActiveConnection/12\n"
                                      "/org/freedesktop/NetworkManager/ActiveConnection/13")
            self.assertIsNone(backend._nm_active_path("pqpn-work"))
            run.return_value = (False, "unknown connection")
            self.assertIsNone(backend._nm_active_path("pqpn-work"))

    def test_nm_poller_repeated_request_does_not_invalidate_slow_result(self) -> None:
        callbacks = []
        update = Mock()
        poller = backend.NmStatusPoller(callbacks.append, update)
        with patch.object(backend.threading, "Thread"), \
             patch.object(backend, "nm_connection_status", return_value="inactive"):
            poller.request("pqpn-work")
            poller.request("pqpn-work")
            poller._run()
        callbacks[0]()
        update.assert_called_once_with("pqpn-work", "inactive", backend.NOT_CONNECTED, None, None)
        poller.close()

    def test_nm_poller_discards_old_and_closed_results(self) -> None:
        started = threading.Event()
        release = threading.Event()
        delivered = threading.Event()
        callbacks = []
        update = Mock()

        def status(name: str) -> str:
            if name == "work":
                started.set()
                if not release.wait(2):
                    raise AssertionError("query was not released")
            return "inactive"

        def dispatch(callback: object) -> None:
            callbacks.append(callback)
            if len(callbacks) == 2:
                delivered.set()

        with patch.object(backend, "nm_connection_status", side_effect=status):
            poller = backend.NmStatusPoller(dispatch, update)
            try:
                poller.request("work")
                self.assertTrue(started.wait(2))
                poller.request("home")
                release.set()
                self.assertTrue(delivered.wait(2))
                callbacks[0]()
                update.assert_not_called()
                callbacks[1]()
                update.assert_called_once_with("home", "inactive", backend.NOT_CONNECTED, None, None)
                poller.close()
                callbacks[1]()
                update.assert_called_once()
            finally:
                release.set()
                poller.close()

    def test_gtk_status_ignores_other_connections_and_clears_old_errors(self) -> None:
        from pqpn_gui.gtk_editor import PqpnGtkWindow

        window = SimpleNamespace(
            _current=ClientProfile.new_default("home", self.cfg_dir), _connecting="", _state=("checking",),
            _failures={"home": "refused"}, _nm_status_row=Mock(),
            _refresh_overview=Mock(), _refresh_marks=Mock(),
        )
        scope = backend.Scope(routes4=["10.0.0.0/8"])
        PqpnGtkWindow._apply_nm_status(window, "pqpn-work", "active", scope)
        self.assertEqual(window._state, ("checking",))
        PqpnGtkWindow._apply_nm_status(window, "pqpn-home", "inactive", backend.NOT_CONNECTED)
        self.assertIn("home", window._failures)  # still why it is not connected
        PqpnGtkWindow._apply_nm_status(window, "pqpn-home", "active", scope, 5, (1, 2))
        self.assertEqual(window._state, ("active", scope, 5, (1, 2)))
        self.assertEqual((window._failures, window._nm_active), ({}, True))
        window._connecting = "home"  # the running task owns the state
        PqpnGtkWindow._apply_nm_status(window, "pqpn-home", "inactive", backend.NOT_CONNECTED)
        self.assertTrue(window._nm_active)

    def test_default_route_is_recognised_whole_or_in_halves(self) -> None:
        for routes, expected in (
            (["all traffic"], True), (["0.0.0.0/0"], True), (["0.0.0.0/1", "128.0.0.0/1"], True),
            (["::/0"], True), (["10.0.0.0/8"], False), (["0.0.0.0/1"], False), ([], False), (["x"], False),
        ):
            self.assertEqual(backend.is_default_route(routes), expected, routes)

    def test_overview_headline_and_action(self) -> None:
        prof = ClientProfile.new_default("work", self.cfg_dir)
        self.assertEqual(backend.overview(prof, "inactive").action, "edit")  # no gateway yet
        prof.server, prof.server_peer_id = "vpn.example:8444", "a" * 64
        for status, kind, action in (
            ("inactive", "off", "connect"), ("not-registered", "off", "connect"),
            ("active", "on", "disconnect"), ("cli:pqpn connect (PID 4)", "on", "disconnect"),
            ("transitioning", "busy", ""), ("checking", "busy", ""), ("unavailable", "off", ""),
        ):
            view = backend.overview(prof, status)
            self.assertEqual((view.kind, view.action, bool(view.button)), (kind, action, bool(action)), status)
        view = backend.overview(prof, "active", since=int(time.time()) - 900, traffic=(2048, 10))
        self.assertEqual(view.text, "15m  \u00b7  2.0 KiB received  \u00b7  10 B sent")
        view = backend.overview(prof, "not-registered", failure="Connection refused (os error 111)")
        self.assertEqual((view.kind, view.action), ("error", "connect"))
        self.assertIn("not accepting connections", view.text)
        view = backend.overview(prof, "not-registered", failure="Failed to add: Insufficient privileges")
        self.assertIn("administrator's password", view.text)
        private = "Error: Connection activation failed: The 'pqpn' plugin doesn't support private connections."
        self.assertIn("Restart", backend.overview(prof, "inactive", failure=private).text)
        # A connection made elsewhere after a failure counts; so does a running task.
        self.assertEqual(backend.overview(prof, "active", failure="x").kind, "on")
        self.assertEqual(backend.overview(prof, "active", busy="Disconnecting…").title, "Disconnecting…")
        view = backend.overview(prof, "active", reconnecting=True)
        self.assertEqual((view.kind, view.title, view.action), ("busy", "Reconnecting…", "disconnect"))

    def test_peer_fingerprint_matches_the_cli(self) -> None:
        for peer, short in (
            ("ea5a04a32b9f49d733eafe02a69d8c2423ff38d0b0b4eaf5dddf2103717aa572", "X9D0-98SB-KX4X"),
            ("94b672b5ced9431d6ad94ba6cad1fb3843b849fc32ea52b7d9d1afa5cd399756", "JJV7-5DEE-V51H"),
        ):
            self.assertEqual(backend.peer_fingerprint(peer), short)
        self.assertEqual(backend.peer_fingerprint("ea5a"), "")

    def test_connect_registers_only_when_missing_and_stops_on_failure(self) -> None:
        prof = ClientProfile.new_default("work", self.cfg_dir)
        with patch.object(backend, "nm_sync_profile", return_value=(False, "denied")) as sync, \
             patch.object(backend, "nm_connection_status", return_value="not-registered") as status, \
             patch.object(backend, "nm_plugin_installed", return_value=False) as plugin, \
             patch.object(backend, "nm_set_active", return_value=(True, "")) as up:
            self.assertIn("not installed", backend.nm_connect(prof)[1])
            sync.assert_not_called()
            plugin.return_value = True
            self.assertEqual(backend.nm_connect(prof), (False, "denied"))
            up.assert_not_called()
            status.return_value = "inactive"
            self.assertTrue(backend.nm_connect(prof)[0])
            sync.assert_called_once()
            up.assert_called_once_with("pqpn-work", True)

    def _protectable(self) -> ClientProfile:
        prof = ClientProfile.new_default("work", self.cfg_dir)
        prof.server, prof.server_peer_id = "work.example:443", "a" * 64
        prof.save()
        (self.cfg_dir / "work").mkdir(exist_ok=True)
        (self.cfg_dir / "work" / "identity.json").write_text("{}")
        return prof

    def test_protection_is_offered_only_where_it_can_work(self) -> None:
        prof = self._protectable()
        realm = self.cfg_dir / "realm.json"
        with patch.object(backend, "_KUIPA_REALM", realm), \
             patch.object(backend.shutil, "which", return_value="/usr/bin/kuipa") as which:
            self.assertFalse(backend.can_offer_protection(prof))  # not enrolled
            realm.write_text("{}")
            self.assertTrue(backend.can_offer_protection(prof))
            which.return_value = None
            self.assertFalse(backend.can_offer_protection(prof))
            which.return_value = "/usr/bin/kuipa"
            prof.identity = "work/identity.json.sealed"
            self.assertFalse(backend.can_offer_protection(prof))
            self.assertTrue(backend.is_protected(prof))

    def test_check_protection_explains_problems_and_lists_choices(self) -> None:
        prof = self._protectable()
        answer = {"protected": False, "problem": None, "device": None, "tpm": True, "seals": ["a"], "seal": "pqpn"}

        def check(**change: object) -> tuple:
            text = json.dumps({**answer, **change}) + "\n2026 WARN the certificate does not verify"
            with patch.object(backend, "_run", return_value=(True, text)):
                return backend.check_protection(prof)

        found = check()[2]
        self.assertEqual((found.problem, found.seal, found.seals), ("", "pqpn", ["a"]))
        self.assertEqual(found.choices(), ["tpm", "security-key", "passphrase"])
        self.assertEqual(check(tpm=False)[2].choices(), ["security-key", "passphrase"])
        self.assertEqual(check(device="security-key")[2].choices(), ["security-key"])
        problem = check(problem={"code": "no-ticket", "text": "gss_acquire_cred"})[2].problem
        self.assertIn("Sign in", problem)
        self.assertIn("gss_acquire_cred", problem)
        self.assertEqual(check(problem={"code": "new", "text": "odd"})[2].problem, "odd")
        with patch.object(backend, "_run", return_value=(False, "WARN certificate\nerror: no such file")):
            self.assertEqual(backend.check_protection(prof), (False, "no such file", None))

    def test_protect_keeps_the_secret_off_the_command_line_and_updates_inline_connections(self) -> None:
        prof = self._protectable()
        key = prof.resolved_identity()
        inline = f"gateway = work.example:443, identity = {key}, suite = 768"
        config = f"config = {prof.path}"
        for data, synced, modified in (
            (inline, True, False), (config, False, True), (f"{config}, kuipa-passphrase-flags = 2", False, False),
        ):
            with patch.object(backend, "_run", side_effect=[(True, ""), (True, data), (True, "")]) as run, \
                 patch.object(backend, "nm_sync_profile", return_value=(True, "")) as sync:
                self.assertEqual(backend.protect_key(prof, "passphrase", "pqpn", "hush"), (True, ""))
            self.assertNotIn("hush", " ".join(run.call_args_list[0].args[0]))
            self.assertEqual(run.call_args_list[0].kwargs["input_text"], "hush\n")
            self.assertEqual(sync.called, synced)
            self.assertEqual("modify" in run.call_args.args[0], modified)
        with patch.object(backend, "_run", return_value=(False, "WARN certificate\nerror: wrong passphrase")) as run:
            self.assertEqual(backend.protect_key(prof, "token", "pqpn", "x"), (False, "wrong passphrase"))
            run.assert_called_once()
            self.assertNotIn("--with", run.call_args.args[0])  # the existing device key decides

    def test_qt_protect_asks_for_the_passphrase_twice_and_loads_the_new_profile(self) -> None:
        app, win = self._qt_window("a")
        found = backend.Protection(seals=["pqpn"])

        def protect(prof: ClientProfile, *_args: str) -> tuple[bool, str]:
            changed = ClientProfile.load(prof.path)
            changed.identity += ".sealed"
            changed.save()
            return True, ""

        with patch.object(backend, "check_protection", return_value=(True, "", found)), \
             patch.object(backend, "protect_key", side_effect=[(False, "no touch")]) as run:
            win._on_protect()
            dlg = win._protect_dialog
            pump_qt(app, lambda: not win._tasks.busy)
            self.assertEqual(list(dlg.choice_buttons), ["security-key", "passphrase"])
            self.assertTrue(dlg.protect_btn.isEnabled())  # a security key may have no PIN
            dlg.secret_edit.setText("1234")
            dlg.choice_buttons["passphrase"].click()
            self.assertEqual(dlg.secret_edit.text(), "")
            dlg.secret_edit.setText("x")
            dlg.again_edit.setText("y")
            self.assertFalse(dlg.protect_btn.isEnabled())
            dlg.again_edit.setText("x")
            dlg.protect_btn.click()
            dlg.reject()
            self.assertTrue(dlg.is_open)  # not while the key is being replaced
            pump_qt(app, lambda: not win._tasks.busy)
            self.assertIn("no touch", dlg.step.message.text())
            run.side_effect = protect
            dlg.protect_btn.click()
            pump_qt(app, lambda: not win._tasks.busy)
            self.assertEqual(run.call_args.args[1:], ("passphrase", "pqpn", "x"))
            self.assertEqual(win._identity.text(), "a/identity.json.sealed")
            dlg.step.buttons["Close"].click()
            self.assertFalse(dlg.is_open)
        win.close()
        app.processEvents()

    def test_active_connections_are_vpns_with_unescaped_names(self) -> None:
        out = "vpn:activated:pqpn-work\nvpn:activating:pqpn-b\n802-3-ethernet:activated:eth\nvpn:activated:a\\:b"
        with patch.object(backend, "_run", return_value=(True, out)):
            self.assertEqual(backend.nm_active_connections(), {"pqpn-work", "a:b"})

    def test_check_invite_reports_gateway_and_scope_without_the_token(self) -> None:
        uri = "pqpn://join?server=vpn.example:443&token=secret"
        preview = '{"server":"vpn.example:443","server_peer_id":"' + "a" * 64 + '","routing_scope":null}'
        scope = '{"routes":["10.0.0.0/8"],"dns_servers":[],"default_route":false,"scope_id":"s"}'
        with patch.object(backend, "_run", side_effect=[(True, preview), (True, scope)]):
            ok, _, check = backend.check_invite(uri)
            self.assertTrue(ok)
            self.assertEqual((check.server, check.routes, check.scope_id), ("vpn.example:443", ["10.0.0.0/8"], "s"))
        with patch.object(backend, "_run", side_effect=[(True, preview), (False, f"refused {uri}")]):
            ok, error, check = backend.check_invite(uri)
            self.assertEqual((ok, check), (False, None))
            self.assertNotIn("secret", error)

    def test_invite_from_image_and_free_name(self) -> None:
        with patch.object(backend, "_run", return_value=(True, "https://x\npqpn://join?a=1\n")):
            self.assertEqual(backend.invite_from_image(Path("/x.png")), (True, "pqpn://join?a=1"))
        for result in ((True, "https://x"), (False, "pqpn://no")):
            with patch.object(backend, "_run", return_value=result):
                self.assertFalse(backend.invite_from_image(Path("/x.png"))[0])
        self.assertEqual(backend.free_profile_name(self.cfg_dir / "new"), "client")
        for name in ("client", "client-2"):
            ClientProfile.new_default(name, self.cfg_dir / "new").save()
        self.assertEqual(backend.free_profile_name(self.cfg_dir / "new"), "client-3")

    def test_qt_overview_tracks_selected_connection(self) -> None:
        os.environ["QT_QPA_PLATFORM"] = "offscreen"
        from PyQt6.QtWidgets import QApplication, QMessageBox
        from pqpn_gui.qt_editor import PqpnQtWindow

        app = QApplication.instance() or QApplication([])
        profiles = [
            ClientProfile.new_default("work", self.cfg_dir),
            ClientProfile.new_default("home", self.cfg_dir),
        ]
        with patch.object(backend, "list_profiles", return_value=profiles), \
             patch.object(backend, "NmStatusPoller") as poller_class, \
             patch.object(backend, "nm_set_active", return_value=(True, "")) as toggle:
            win = PqpnQtWindow()
            poller = poller_class.return_value
            main = win._overview
            self.assertIs(win._pages.currentWidget(), main)
            self.assertTrue(main.button.isHidden())  # nothing to press while checking
            win._apply_nm_status("pqpn-work", "inactive", backend.NOT_CONNECTED)
            self.assertEqual((main.title_label.text(), main.button.text()), ("Not Set Up", "Edit Connection"))
            main.button.click()
            self.assertIs(win._pages.currentWidget(), win._edit_page)
            win._server.setText("changed.example:8444")
            with patch.object(QMessageBox, "question", return_value=QMessageBox.StandardButton.Cancel):
                win._go_back()
            self.assertIs(win._pages.currentWidget(), win._edit_page)
            with patch.object(QMessageBox, "question", return_value=QMessageBox.StandardButton.Discard):
                win._go_back()
            self.assertIs(win._pages.currentWidget(), main)
            self.assertEqual(win._server.text(), "")

            profiles[1].server, profiles[1].server_peer_id = "home.example:443", "a" * 64
            win._list.setCurrentRow(1)
            poller.request.assert_called_with("pqpn-home")
            self.assertEqual(main.title_label.text(), "Checking…")
            with patch.object(backend, "nm_connect", return_value=(False, "Connection refused")):
                win._apply_nm_status("pqpn-home", "not-registered", backend.NOT_CONNECTED)
                main.button.click()
                pump_qt(app, lambda: not win._tasks.busy)
            win._apply_nm_status("pqpn-home", "inactive", backend.NOT_CONNECTED)
            self.assertEqual((main.title_label.text(), main.button.text()), ("Could Not Connect", "Try Again"))
            self.assertIn("refused", main.cards["error"].rows[0].detail)

            scope = backend.Scope(routes4=["10.0.0.0/8"], conflicts=["<b>LAN</b>"], address="10.0.0.2")
            win._apply_nm_status("pqpn-home", "active", scope)
            self.assertEqual((main.title_label.text(), main.button.text()), ("Connected", "Disconnect"))
            self.assertEqual(
                [(r.title, r.detail) for r in main.cards["reach"].rows],
                [("Private network", "10.0.0.0/8"),
                 ("Everything else", "Uses your normal internet connection"),
                 ("Address Conflict", "<b>LAN</b>")],
            )
            self.assertTrue(main.cards["error"].isHidden() and main.details.isHidden())
            main.details_button.click()
            order, widget = [], main.button
            while (widget := widget.nextInFocusChain()) is not main.button:
                order.append(widget)
            self.assertLess(order.index(main.more.buttons[("Manage Gateway", "Manage\u2026")]),
                            order.index(main.details_button))
            self.assertIn(("Address", "10.0.0.2"), [(r.title, r.detail) for r in main.details.rows])
            self.assertIn("\nConnected", win._list.item(1).text())
            self.assertIn("Not connected", win._list.item(0).text())
            main.button.click()
            pump_qt(app, lambda: not win._tasks.busy)
            toggle.assert_called_once_with("pqpn-home", False)
            win._apply_nm_status("pqpn-home", "active", backend.Scope(routes4=["10.0.0.0/8"], reconnecting=True))
            self.assertEqual((main.title_label.text(), main.button.text()), ("Reconnecting…", "Disconnect"))
            self.assertTrue(main.cards["reach"].isHidden())
            win._apply_nm_status("pqpn-home", "transitioning", backend.NOT_CONNECTED)
            self.assertTrue(main.button.isHidden() and main.cards["reach"].isHidden())
            win.close()
            poller.close.assert_called_once()
            app.processEvents()

    def test_qt_welcomes_without_connections_and_leaves_it_after_a_join(self) -> None:
        app, win = self._qt_window()
        self.assertEqual(win._root.currentIndex(), 0)
        win._refresh_nm_status()  # nothing selected: must not fail
        win._go_back()
        prof = ClientProfile.new_default("office", self.cfg_dir)
        prof.save()
        win._reload_profiles(select_name="office")
        self.assertEqual((win._root.currentIndex(), win._current.name), (1, "office"))
        prof.path.unlink()
        win._reload_profiles()
        self.assertEqual((win._root.currentIndex(), win._current), (0, None))
        win.close()
        app.processEvents()

    def test_qt6_window_offscreen(self) -> None:
        app, win = self._qt_window("client")
        self.assertEqual(
            [win._configure.tabText(i) for i in range(5)],
            ["Connection", "Routing && Mode", "FreeIPA && kuipa", "NetworkManager", "Routing Preview"],
        )
        win._routes.setText("10.0.0.0/8, fd00::/8")
        win._exclude.setText("10.1.0.0/16")
        win._preview_lans.setText("10.2.0.0/16")
        self.assertIn("10.1.0.0/16", win._preview_ipv4.text())
        self.assertIn("fd00::/8", win._preview_ipv6.text())
        self.assertIn("10.2.0.0/16", win._preview_overlaps.text())
        win._server.setText("127.0.0.1:8444")
        win._peer_id.setText("a" * 64)
        win._identity.setText("client/identity.json.sealed")
        win._client_cert.setText("/etc/pqpn/host.crt")
        win._shards.setValue(4)
        win._tun.setChecked(True)
        win._kuipa_bin.setText("/usr/bin/kuipa")
        win._kuipa_pw.setText("/run/user/1000/pqpn.pw")
        win._kuipa_pin.setText("/run/user/1000/fido.pin")
        win._kuipa_req.setText("req-42")
        win._kuipa_enroll_file.setText("/root/enroll.txt")
        win._kuipa_enroll_srv.setText("master1.ipa.test")
        win._kuipa_enroll_host.setText("client2.ipa.test")
        win._kuipa_voucher.setText("/root/voucher.txt")
        self.assertTrue(win._on_save())
        saved = ClientProfile.load(self.cfg_dir / "client.toml")
        self.assertEqual(saved.server, "127.0.0.1:8444")
        self.assertEqual(saved.client_cert, "/etc/pqpn/host.crt")
        self.assertEqual(saved.shards, 4)
        self.assertTrue(saved.tun)
        self.assertEqual(saved.kuipa_bin, "/usr/bin/kuipa")
        self.assertEqual(saved.kuipa_passphrase_file, "/run/user/1000/pqpn.pw")
        self.assertEqual(saved.kuipa_passkey_pin_file, "/run/user/1000/fido.pin")
        self.assertEqual(saved.kuipa_request, "req-42")
        self.assertEqual(saved.kuipa_enrollment_file, "/root/enroll.txt")
        self.assertEqual(saved.kuipa_enroll_server, "master1.ipa.test")
        self.assertEqual(saved.kuipa_enroll_hostname, "client2.ipa.test")
        self.assertEqual(saved.kuipa_voucher_file, "/root/voucher.txt")
        win.close()
        app.processEvents()

    def test_gtk4_module_imports_cleanly(self) -> None:
        from pqpn_gui import gtk_admin, gtk_editor, gtk_join, gtk_overview, gtk_protect

        self.assertTrue(hasattr(gtk_editor, "PqpnGtkWindow"))
        self.assertTrue(hasattr(gtk_editor, "PqpnGtkApp"))
        self.assertTrue(hasattr(gtk_admin, "GtkAdminPane"))
        self.assertTrue(hasattr(gtk_join, "JoinDialog"))
        self.assertTrue(hasattr(gtk_protect, "ProtectDialog"))
        self.assertTrue(hasattr(gtk_overview, "OverviewPage"))
        self.assertTrue(hasattr(gtk_admin, "GtkTrafficChart"))

    def test_mgmt_client_stats_history_and_formatters(self) -> None:
        self.assertEqual(mgmt_client.format_bytes(512), "512 B")
        self.assertEqual(mgmt_client.format_bytes(2048), "2.0 KiB")
        self.assertEqual(mgmt_client.format_rate(1536), "1.5 KiB/s")
        self.assertEqual(mgmt_client.format_uptime(3661), "1h 1m 1s")

        hist = StatsHistory(maxlen=3)
        s1, r1 = hist.record(
            {
                "active_sessions": 1,
                "active_leases": 1,
                "pool_capacity": 253,
                "rx_bytes": 1000,
                "tx_bytes": 2000,
                "dropped_packets": 0,
            },
            [{"session_id": "aa" * 16, "rx_bytes": 500, "tx_bytes": 1000}],
            now=10.0,
        )
        self.assertEqual(s1.rx_bps, 0.0)
        self.assertEqual(r1["aa" * 16], (0.0, 0.0))

        s2, r2 = hist.record(
            {
                "active_sessions": 1,
                "active_leases": 1,
                "pool_capacity": 253,
                "rx_bytes": 3000,
                "tx_bytes": 6000,
                "dropped_packets": 1,
            },
            [{"session_id": "aa" * 16, "rx_bytes": 1500, "tx_bytes": 3000}],
            now=12.0,
        )
        self.assertAlmostEqual(s2.rx_bps, 1000.0)
        self.assertAlmostEqual(s2.tx_bps, 2000.0)
        self.assertAlmostEqual(r2["aa" * 16][0], 500.0)
        self.assertAlmostEqual(r2["aa" * 16][1], 1000.0)

        # Counter reset (new gateway process) should clamp negative delta to 0.
        s3, _ = hist.record(
            {"rx_bytes": 100, "tx_bytes": 200, "active_sessions": 1, "active_leases": 1, "pool_capacity": 253},
            [],
            now=14.0,
        )
        self.assertEqual(s3.rx_bps, 0.0)
        self.assertEqual(s3.tx_bps, 0.0)

        # Ring buffer cap
        hist.record({"rx_bytes": 200, "tx_bytes": 400}, [], now=16.0)
        self.assertEqual(len(hist.samples), 3)

    def test_mgmt_bridge_persistent_stdio_mock(self) -> None:
        mock_script = (
            "import json, sys\n"
            "for line in sys.stdin:\n"
            "    req = json.loads(line)\n"
            "    if req['method'] == 'gateway.info':\n"
            "        res = {'id': req['id'], 'ok': True, 'result': {'role': 'admin', 'peer_id': 'a'*64}}\n"
            "    elif req['method'] == 'fail':\n"
            "        res = {'id': req['id'], 'ok': False, 'error': 'forbidden'}\n"
            "    else:\n"
            "        res = {'id': req['id'], 'ok': True, 'result': {}}\n"
            "    print(json.dumps(res), flush=True)\n"
        )
        prof = ClientProfile.new_default("mock", self.cfg_dir)
        bridge = MgmtBridge(prof, command_override=[sys.executable, "-c", mock_script])
        bridge.connect()
        try:
            self.assertTrue(bridge.is_connected)
            info = bridge.rpc("gateway.info")
            self.assertEqual(info["role"], "admin")
            with self.assertRaises(MgmtError):
                bridge.rpc("fail")
            snap = bridge.poll_snapshot()
            self.assertEqual(snap["info"]["role"], "admin")
        finally:
            bridge.close()
        self.assertFalse(bridge.is_connected)

    def test_mgmt_bridge_asks_for_what_opens_a_protected_key(self) -> None:
        mock_script = (
            "import json, sys\n"
            "first = sys.stdin.readline()\n"
            "print(json.dumps({'prompt': 'Passphrase'}), flush=True)\n"
            "answer = json.loads(sys.stdin.readline() or 'null')\n"
            "print(json.dumps({'id': 1, 'ok': True, 'result': answer}), flush=True)\n"
        )
        prof = ClientProfile.new_default("mock", self.cfg_dir)
        asked = []
        for secret in ("opensesame", None):
            bridge = MgmtBridge(prof, command_override=[sys.executable, "-c", mock_script],
                                prompter=lambda text, secret=secret: asked.append(text) or secret)
            bridge.connect()
            try:
                if secret:
                    self.assertEqual(bridge.rpc("gateway.info"), {"answer": secret})
                else:
                    with self.assertRaises(MgmtCancelled):
                        bridge.rpc("gateway.info")
                    self.assertFalse(bridge.is_connected)
            finally:
                bridge.close()
        self.assertEqual(asked, ["Passphrase", "Passphrase"])
        self.assertIn("--prompt", MgmtBridge(prof, prompter=lambda _t: None)._build_cmd())

    def test_member_snapshot_requests_only_gateway_info(self) -> None:
        mock_script = (
            "import json, sys\n"
            "for line in sys.stdin:\n"
            "    req = json.loads(line)\n"
            "    if req['method'] == 'gateway.info':\n"
            "        res = {'id': req['id'], 'ok': True, 'result': {'role': 'member'}}\n"
            "    else:\n"
            "        res = {'id': req['id'], 'ok': False, 'error': 'forbidden: member role may only create invites'}\n"
            "    print(json.dumps(res), flush=True)\n"
        )
        prof = ClientProfile.new_default("mock", self.cfg_dir)
        bridge = MgmtBridge(prof, command_override=[sys.executable, "-c", mock_script])
        bridge.connect()
        try:
            snap = bridge.poll_snapshot()
        finally:
            bridge.close()
        self.assertEqual(snap["info"]["role"], "member")
        self.assertTrue(snap["invites"]["enabled"])

    def test_qt6_member_sees_only_the_invite_tab(self) -> None:
        app, win = self._qt_window("client")
        pane = win._admin_pane
        pane.apply_snapshot(
            {
                "info": {"peer_id": "b" * 64, "role": "member"},
                "invites": {"enabled": True, "count": 0, "invites": []},
            }
        )
        self.assertEqual(pane._role_pill.text(), "Member (invites only)")
        self.assertEqual([pane._tabs.isTabVisible(i) for i in range(5)], [False] * 4 + [True])
        self.assertTrue(pane._create_invite_btn.isEnabled())
        self.assertEqual(pane._invite_ttl_spin.maximum(), 1440)
        pane._disconnect()
        self.assertTrue(all(pane._tabs.isTabVisible(i) for i in range(5)))
        self.assertEqual(pane._invite_ttl_spin.maximum(), 43200)
        win.close()
        app.processEvents()

    def test_qt6_admin_pane_offscreen(self) -> None:
        app, win = self._qt_window("client")
        win._show_page(win._admin_pane)
        snap1 = {
            "info": {
                "peer_id": "b" * 64,
                "role": "admin",
                "version": "0.1.0",
                "uptime_secs": 3665,
                "mtu": 1400,
                "subnet": "10.42.0.0/24",
                "ipv6_subnet": "fd42::/64",
                "pushed_routes": ["10.99.0.0/16"],
                "dns_servers": ["10.42.0.1"],
                "dead_peer_timeout_secs": 90,
                "proxy_protocol": False,
                "browser_proxy_enabled": True,
                "kuipa_relay_enabled": True,
                "join_enabled": False,
                "active_sessions": 1,
            },
            "stats": {
                "uptime_secs": 3665,
                "active_sessions": 1,
                "active_tcp_streams": 3,
                "active_leases": 1,
                "pool_capacity": 253,
                "rx_bytes": 1024,
                "tx_bytes": 2048,
                "rx_packets": 10,
                "tx_packets": 20,
                "dropped_packets": 0,
                "handshakes_ok": 4,
                "handshakes_failed": 1,
                "rekeys": 2,
            },
            "router": {"subnet": "10.42.0.0/24", "ipv6_subnet": "fd42::/64", "active_leases": 1, "pool_capacity": 253},
            "sessions": [
                {
                    "session_id": "11" * 16,
                    "peer_id": "22" * 32,
                    "assigned_ipv4": "10.42.0.2",
                    "assigned_ipv6": "fd42::a2a:2",
                    "epoch": 2,
                    "connected_secs": 120,
                    "rx_bytes": 1024,
                    "tx_bytes": 2048,
                }
            ],
            "peers": {"mode": "dynamic", "peers": ["22" * 32], "unverifiable_peers": [], "peer_routes": {}},
            "tokens": {"enabled": True, "count": 1, "digests": ["cc" * 32], "tokens": [{"digest": "cc" * 32, "label": "CI", "expired": False, "last_used": 1}]},
            "invites": {
                "enabled": True,
                "count": 1,
                "invites": [{"hash": "dd" * 32, "expiry_unix": 9999999999, "expires_in_secs": 3600, "label": "laptop", "created_by": "ab" * 32}],
            },
            "enrollments": {"enrollments": [{"peer_id": "ee" * 32, "requested_unix": 1, "label": "phone"}]},
            "history": {"events": [{"unix": 1, "event": "pending", "label": "phone", "peer_id": "ee" * 32}]},
        }
        win._admin_pane.apply_snapshot(snap1)
        snap2 = dict(snap1)
        snap2["stats"] = dict(snap1["stats"], rx_bytes=8192, tx_bytes=16384)
        win._admin_pane.apply_snapshot(snap2)

        self.assertEqual(win._admin_pane._role_pill.text(), "Admin")
        pane = win._admin_pane
        self.assertIn("10.42.0.2 / fd42::a2a:2", pane._sessions_card.rows[0].detail)
        self.assertEqual([b[0] for b in pane._sessions_card.rows[0].buttons], ["Suspend", "Kick"])
        self.assertEqual([b[0] for b in pane._peers_card.rows[0].buttons], ["Suspend", "Revoke"])
        self.assertEqual(pane._tokens_card.rows[0].title, "CI")
        self.assertIn("no expiry", pane._tokens_card.rows[0].detail)
        self.assertIn("abab", pane._invites_card.rows[0].detail)
        self.assertEqual(pane._tabs.tabText(4), "Invites (1 waiting)")
        self.assertEqual(pane._pending_card.rows[0].title, "phone")
        self.assertEqual(pane._history_card.rows[0].title, "Device asked to join: phone")
        kick = pane._sessions_card.buttons[("11" * 16, "Kick")]
        with patch.object(pane, "_confirm", return_value=True), patch.object(pane, "_run_admin_rpc") as rpc:
            kick.click()
        self.assertEqual(rpc.call_args.args[:2], ("sessions.kick", {"session_id": "11" * 16}))
        older = dict(snap2["sessions"][0], connected_secs=180)
        pane.apply_snapshot(dict(snap2, sessions=[older], enrollments={}, history={}))
        self.assertIs(pane._sessions_card.buttons[("11" * 16, "Kick")], kick)  # keeps the focus
        self.assertIn("Age 3m", pane._sessions_card._labels[0][1].text())
        self.assertTrue(pane._pending_card.isHidden() and pane._history_card.isHidden())
        self.assertEqual(pane._tabs.tabText(4), "Invites")
        # The buttons are inside the window, also when it is narrow.
        win.resize(760, 560)
        win.show()
        for name, card in (("Sessions", pane._sessions_card), ("Peers", pane._peers_card)):
            pane._tabs.setCurrentIndex(1 if name == "Sessions" else 2)
            app.processEvents()
            for row, (_title, detail, _note) in zip(card.rows, card._labels):
                if name == "Peers":  # whole IDs, also with the wider fonts of other styles
                    self.assertTrue(row.detail.replace("\n", "").startswith(row.key))
                    widest = max(detail.fontMetrics().horizontalAdvance(t) for t in row.detail.split("\n"))
                    self.assertLess(widest, detail.width())
            for button in card.buttons.values():
                right = button.mapTo(win, button.rect().topRight()).x()
                self.assertTrue(button.isVisible() and right < win.width(), (name, right, win.width()))
        pixmap = win._admin_pane._chart.grab()
        self.assertFalse(pixmap.isNull())
        win.close()
        app.processEvents()

    def test_build_invite_uri_formats_sni_and_ca(self) -> None:
        ca_path = self.cfg_dir / "ca.pem"
        ca_path.write_text(
            "-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n",
            encoding="utf-8",
        )
        prof = ClientProfile(
            name="demo",
            path=self.cfg_dir / "demo.toml",
            server="127.0.0.1:8444",
            sni="localhost",
            server_peer_id="a" * 64,
            identity="demo/identity.json",
            ca_cert=str(ca_path),
        )
        uri = mgmt_client.build_invite_uri(prof, "deadbeef")
        self.assertEqual(
            uri,
            f"pqpn://join?server=127.0.0.1:8444&peer={'a' * 64}&token=deadbeef&sni=localhost&ca=AQID",
        )
        ca_path.write_text(
            "-----BEGIN CERTIFICATE-----\n" + "AQID" * 300 + "\n-----END CERTIFICATE-----\n",
            encoding="utf-8",
        )
        import hashlib
        uri = mgmt_client.build_invite_uri(prof, "deadbeef")
        self.assertIn("&ca_sha256=" + hashlib.sha256(b"\x01\x02\x03" * 300).hexdigest(), uri)
        self.assertNotIn("&ca=", uri)

    def test_exit_node_round_trip_and_join_invite_validation(self) -> None:
        prof = backend.ClientProfile.new_default("exit", self.cfg_dir)
        prof.server = "vpn.example.com:443"
        prof.server_peer_id = "b" * 64
        prof.tun = True
        prof.exit_node = True
        prof.save()

        reloaded = backend.ClientProfile.load(prof.path)
        self.assertTrue(reloaded.exit_node)
        self.assertTrue(reloaded.tun)

        self.assertTrue(backend.is_invite_uri("pqpn://join?server=x"))
        self.assertFalse(backend.is_invite_uri("https://example.com"))
        ok, msg = backend.join_invite("https://bad", "home")
        self.assertFalse(ok)
        self.assertIn("pqpn://", msg)
        ok, msg = backend.join_invite("pqpn://join?a=1", "bad/name")
        self.assertFalse(ok)
        self.assertIn("Invalid", msg)

    def test_screenshare_rows_and_launch(self) -> None:
        host_pid = "ab" * 32
        viewer_pid = "cd" * 32
        state = {
            "enabled": True,
            "hosts": [
                {
                    "peer_id": host_pid,
                    "name": "sandbox-gw",
                    "os": "linux",
                    "arch": "x86_64",
                    "max_sessions": 4,
                    "active_sessions": 1,
                    "connected_unix": 900,
                    "backends": ["rdp"],
                    "profiles": [
                        {"name": "desktop", "mode": "sandbox", "backend": "rdp", "persistent": False},
                        {"name": "app:firefox", "mode": "sandbox", "backend": "rdp", "persistent": False},
                    ],
                }
            ],
            "sessions": [
                {
                    "session_id": "ss-0123456789abcdef0123",
                    "host_peer_id": host_pid,
                    "host_name": "sandbox-gw",
                    "viewer_peer_id": viewer_pid,
                    "viewer_name": "alice-laptop",
                    "profile": "desktop",
                    "backend": "rdp",
                    "persistent": True,
                    "state": "active",
                    "created_unix": 940,
                    "expires_unix": 9999,
                    "capabilities": {"view_only": False, "clipboard": "bidirectional", "audio": True},
                }
            ],
        }
        hosts = mgmt_client.screenshare_host_rows(state, now=1000)
        self.assertEqual(len(hosts), 1)
        self.assertEqual(hosts[0]["selector"], "sandbox-gw")
        self.assertEqual(hosts[0]["profiles"], ["desktop", "app:firefox"])
        self.assertIn("1/4 sessions", hosts[0]["detail"])
        self.assertIn("profiles: desktop, app:firefox", hosts[0]["detail"])
        self.assertIn("up 1m 40s", hosts[0]["detail"])

        sessions = mgmt_client.screenshare_session_rows(state, now=1000)
        self.assertEqual(len(sessions), 1)
        self.assertEqual(sessions[0]["title"], "sandbox-gw / desktop")
        self.assertIn("viewer alice-laptop", sessions[0]["detail"])
        self.assertIn("persistent", sessions[0]["detail"])
        self.assertIn("clipboard:bidirectional, audio", sessions[0]["detail"])
        self.assertIn("age 1m 0s", sessions[0]["detail"])

        unsaved = ClientProfile.new_default("unsaved", self.cfg_dir)
        self.assertFalse(backend.launch_screenshare(unsaved, host="sandbox-gw")[0])

        prof = ClientProfile.new_default("work", self.cfg_dir)
        prof.server, prof.server_peer_id = "vpn.example:443", "a" * 64
        prof.save()
        # Non-profile TOML files (screenshare_seals.toml, host.toml, server.toml) must not appear as VPN profiles.
        (self.cfg_dir / "screenshare_seals.toml").write_text("[[seals]]\nname = 'corp'\n", encoding="utf-8")
        (self.cfg_dir / "host.toml").write_text("audio = true\n", encoding="utf-8")
        self.assertEqual([p.name for p in backend.list_profiles(self.cfg_dir)], ["work"])

        # Unprivileged CLI sessions must be detected even when NetworkManager is unavailable.
        callbacks = []
        update = Mock()
        poller = backend.NmStatusPoller(callbacks.append, update)
        fake_session = {"pid": 4242, "profile": str(prof.path), "mode": "proxy", "gateway_routes": ["10.100.0.0/16"]}
        with patch.object(backend.threading, "Thread"), \
             patch.object(backend, "nm_connection_status", return_value="unavailable"), \
             patch.object(backend, "cli_session_for", return_value=fake_session):
            poller.request("pqpn-work")
            poller._run()
        callbacks[0]()
        self.assertEqual(update.call_args.args[1], "cli:pqpn connect (PID 4242)")
        with patch.object(backend.subprocess, "Popen") as popen:
            ok, msg = backend.launch_screenshare(prof, host="sandbox-gw", session_profile="app:firefox")
            self.assertTrue(ok, msg)
            cmd = popen.call_args.args[0]
            self.assertEqual(
                cmd[1:],
                ["screenshare", "connect", "--session-profile", "app:firefox", "--config", str(prof.path), "--", "sandbox-gw"],
            )
            ok, msg = backend.launch_screenshare(prof, host="sandbox-gw", session_profile="desktop", audio=False)
            self.assertTrue(ok, msg)
            cmd = popen.call_args.args[0]
            self.assertEqual(
                cmd[1:],
                ["screenshare", "connect", "--session-profile", "desktop", "--config", str(prof.path), "--no-audio", "--", "sandbox-gw"],
            )
            ok, msg = backend.launch_screenshare(prof, session_id="ss-1234", takeover=True)
            self.assertTrue(ok, msg)
            cmd = popen.call_args.args[0]
            self.assertEqual(
                cmd[1:],
                ["screenshare", "attach", "--config", str(prof.path), "--takeover", "--", "ss-1234"],
            )

    def test_qt6_admin_pane_screenshare_tab(self) -> None:
        app, win = self._qt_window("client")
        pane = win._admin_pane
        host_pid = "11" * 32
        viewer_pid = "22" * 32
        snap = {
            "info": {"peer_id": "b" * 64, "role": "admin", "version": "0.1.0", "uptime_secs": 10},
            "stats": {},
            "router": {},
            "sessions": [],
            "peers": {"mode": "static", "peers": []},
            "tokens": {"enabled": False, "count": 0, "digests": []},
            "invites": {"enabled": False, "count": 0, "invites": []},
            "screenshare": {
                "enabled": True,
                "hosts": [
                    {
                        "peer_id": host_pid,
                        "name": "sandbox-gw",
                        "os": "linux",
                        "arch": "x86_64",
                        "max_sessions": 4,
                        "active_sessions": 1,
                        "backends": ["rdp"],
                        "profiles": [{"name": "desktop", "mode": "sandbox", "backend": "rdp", "persistent": False}],
                    }
                ],
                "sessions": [
                    {
                        "session_id": "ss-abcdef0123456789",
                        "host_peer_id": host_pid,
                        "host_name": "sandbox-gw",
                        "viewer_peer_id": viewer_pid,
                        "viewer_name": "alice",
                        "profile": "desktop",
                        "backend": "rdp",
                        "persistent": False,
                        "state": "active",
                        "created_unix": 0,
                        "expires_unix": 0,
                        "capabilities": {"view_only": False, "clipboard": "disabled", "audio": False},
                    }
                ],
            },
        }
        pane.apply_snapshot(snap)
        self.assertEqual(pane._tabs.tabText(5), "Screenshare")
        self.assertIn("enabled (1 host(s), 1 session(s))", pane._screenshare_status_lbl.text())
        self.assertIn("Screenshare: on", pane._cfg_labels["flags"].text())
        self.assertEqual(len(pane._screenshare_hosts_card.rows), 1)
        self.assertEqual(len(pane._screenshare_sessions_card.rows), 1)

        with patch("pqpn_gui.qt_viewer.QtScreenshareWindow") as viewer_cls:
            pane._screenshare_hosts_card.buttons[(host_pid, "Connect")].click()
            cmd = viewer_cls.call_args.kwargs["cmd"]
            self.assertIn("connect", cmd)
            self.assertIn("sandbox-gw", cmd)
            self.assertIn("--session-profile", cmd)
            self.assertIn("desktop", cmd)
            self.assertIn("pipe", cmd)
            pane._screenshare_sessions_card.buttons[("ss-abcdef0123456789", "Attach")].click()
            cmd = viewer_cls.call_args.kwargs["cmd"]
            self.assertIn("attach", cmd)
            self.assertIn("ss-abcdef0123456789", cmd)
            self.assertIn("--takeover", cmd)
            self.assertIn("pipe", cmd)

        with patch.object(pane, "_confirm", return_value=True), patch.object(pane, "_run_admin_rpc") as rpc:
            pane._screenshare_sessions_card.buttons[("ss-abcdef0123456789", "Kick")].click()
        self.assertEqual(rpc.call_args.args[:2], ("screenshare.kick", {"session_id": "ss-abcdef0123456789"}))

        pane.apply_snapshot({"info": {"peer_id": "b" * 64, "role": "member"}, "invites": {"enabled": True, "count": 0, "invites": []}})
        self.assertFalse(pane._tabs.isTabVisible(5))
        win.close()
        app.processEvents()

    def test_qt6_overview_remote_graphics_rows(self) -> None:
        app, win = self._qt_window("client")
        prof = ClientProfile.new_default("work", self.cfg_dir)
        prof.server, prof.server_peer_id = "vpn.example:443", "a" * 64
        prof.save()
        host_pid = "33" * 32
        scope = backend.Scope(
            routes4=["10.100.0.0/24"],
            screenshare_hosts=[
                {
                    "peer_id": host_pid,
                    "name": "client2-gnome",
                    "active_sessions": 0,
                    "max_sessions": 4,
                    "profiles": [{"name": "gnome"}, {"name": "desktop"}],
                }
            ],
            screenshare_sessions=[
                {
                    "session_id": "ss-778899aabbcc",
                    "host_name": "client2-gnome",
                    "profile": "gnome",
                    "state": "detached",
                    "view_only": False,
                }
            ],
        )
        win._overview.show_details(prof, "11" * 32, scope, "")
        card = win._overview.cards["screenshare"]
        self.assertEqual(len(card.rows), 2)
        with patch("pqpn_gui.qt_viewer.QtScreenshareWindow") as viewer_cls:
            card.buttons[(f"host:{host_pid}", "Connect")].click()
            cmd = viewer_cls.call_args.kwargs["cmd"]
            self.assertIn("connect", cmd)
            self.assertIn("client2-gnome", cmd)
            self.assertIn("gnome", cmd)
            self.assertIn("pipe", cmd)
            self.assertNotIn("--no-audio", cmd)
            win._overview._sound_check.setChecked(False)
            card.buttons[(f"host:{host_pid}", "Connect")].click()
            cmd = viewer_cls.call_args.kwargs["cmd"]
            self.assertIn("--no-audio", cmd)
            card.buttons[("sess:ss-778899aabbcc", "Reattach")].click()
            cmd = viewer_cls.call_args.kwargs["cmd"]
            self.assertIn("attach", cmd)
            self.assertIn("ss-778899aabbcc", cmd)
            self.assertNotIn("--takeover", cmd)
        win.close()
        app.processEvents()


if __name__ == "__main__":
    unittest.main()
