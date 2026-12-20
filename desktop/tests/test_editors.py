"""Automated tests for the PQPN desktop backend, Qt6 UI (offscreen), and GTK4 module."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "desktop"))

from pqpn_gui import backend, mgmt_client  # noqa: E402
from pqpn_gui.backend import ClientProfile  # noqa: E402
from pqpn_gui.mgmt_client import MgmtBridge, MgmtError, StatsHistory  # noqa: E402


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

    def test_qt6_window_offscreen(self) -> None:
        os.environ["QT_QPA_PLATFORM"] = "offscreen"
        from PyQt6.QtWidgets import QApplication
        from pqpn_gui.qt_editor import PqpnQtWindow

        app = QApplication.instance() or QApplication([])
        win = PqpnQtWindow()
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
        from pqpn_gui import gtk_admin, gtk_editor

        self.assertTrue(hasattr(gtk_editor, "PqpnGtkWindow"))
        self.assertTrue(hasattr(gtk_editor, "PqpnGtkApp"))
        self.assertTrue(hasattr(gtk_admin, "GtkAdminPane"))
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

    def test_qt6_admin_pane_offscreen(self) -> None:
        os.environ["QT_QPA_PLATFORM"] = "offscreen"
        from PyQt6.QtWidgets import QApplication
        from pqpn_gui.qt_editor import PqpnQtWindow

        app = QApplication.instance() or QApplication([])
        win = PqpnQtWindow()
        win._tabs.setCurrentWidget(win._admin_pane)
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
            "tokens": {"enabled": True, "count": 1, "digests": ["cc" * 32]},
            "invites": {
                "enabled": True,
                "count": 1,
                "invites": [{"hash": "dd" * 32, "expiry_unix": 9999999999, "expires_in_secs": 3600, "label": "laptop"}],
            },
        }
        win._admin_pane.apply_snapshot(snap1)
        snap2 = dict(snap1)
        snap2["stats"] = dict(snap1["stats"], rx_bytes=8192, tx_bytes=16384)
        win._admin_pane.apply_snapshot(snap2)

        self.assertEqual(win._admin_pane._role_pill.text(), "Admin")
        self.assertEqual(win._admin_pane._sessions_table.rowCount(), 1)
        self.assertEqual(win._admin_pane._peers_table.rowCount(), 1)
        self.assertEqual(win._admin_pane._tokens_table.rowCount(), 1)
        self.assertEqual(win._admin_pane._invites_table.rowCount(), 1)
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


if __name__ == "__main__":
    unittest.main()
