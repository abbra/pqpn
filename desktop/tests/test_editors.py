"""Automated tests for the PQPN desktop backend, Qt6 UI (offscreen), and GTK4 module."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "desktop"))

from pqpn_gui import backend  # noqa: E402
from pqpn_gui.backend import ClientProfile  # noqa: E402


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
        from pqpn_gui import gtk_editor

        self.assertTrue(hasattr(gtk_editor, "PqpnGtkWindow"))
        self.assertTrue(hasattr(gtk_editor, "PqpnGtkApp"))


if __name__ == "__main__":
    unittest.main()
