"""Automated verification of the compiled libnm PQPN VPN editor plugin."""

from __future__ import annotations

import os
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

import gi

gi.require_version("NM", "1.0")
from gi.repository import NM  # noqa: E402

BUILD_DIR = Path(__file__).resolve().parent / "build"
PLUGIN_SO = BUILD_DIR / "libnm-vpn-plugin-pqpn.so"


class NmPluginTests(unittest.TestCase):
    def setUp(self) -> None:
        self.assertTrue(PLUGIN_SO.is_file(), f"Build nm-plugin first: missing {PLUGIN_SO}")
        self.plugin = NM.VpnEditorPlugin.load(
            str(PLUGIN_SO), "org.freedesktop.NetworkManager.pqpn"
        )
        self.assertIsNotNone(self.plugin)

    def test_metadata_and_capabilities(self) -> None:
        self.assertEqual(self.plugin.get_property("name"), "PQPN")
        self.assertEqual(
            self.plugin.get_property("service"), "org.freedesktop.NetworkManager.pqpn"
        )
        caps = self.plugin.get_capabilities()
        self.assertTrue(caps & NM.VpnEditorPluginCapability.IMPORT)
        self.assertTrue(caps & NM.VpnEditorPluginCapability.EXPORT)

    def test_import_and_export_toml_roundtrip(self) -> None:
        peer_id = "ab" * 32
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            src = tmp_dir / "office.toml"
            src.write_text(
                f"""# PQPN client profile
server = "vpn.example.test:8443"
sni = "vpn.example.test"
server_peer_id = "{peer_id}"
identity = "office/identity.json"
ca_cert = "ca.pem"
suite = 1024
shards = 4
routes = ["10.100.0.0/16", "192.168.50.0/24"]
""",
                encoding="utf-8",
            )

            con = self.plugin.import_(str(src))
            self.assertIsNotNone(con)
            self.assertEqual(con.get_id(), "pqpn-office")

            s_vpn = con.get_setting_vpn()
            self.assertIsNotNone(s_vpn)
            self.assertEqual(
                s_vpn.get_service_type(), "org.freedesktop.NetworkManager.pqpn"
            )
            self.assertEqual(s_vpn.get_data_item("gateway"), "vpn.example.test:8443")
            self.assertEqual(s_vpn.get_data_item("sni"), "vpn.example.test")
            self.assertEqual(s_vpn.get_data_item("server-peer-id"), peer_id)
            self.assertEqual(
                s_vpn.get_data_item("identity"), str(tmp_dir / "office/identity.json")
            )
            self.assertEqual(s_vpn.get_data_item("ca-cert"), str(tmp_dir / "ca.pem"))
            self.assertEqual(s_vpn.get_data_item("suite"), "1024")
            self.assertEqual(s_vpn.get_data_item("shards"), "4")
            self.assertEqual(
                s_vpn.get_data_item("routes"), "10.100.0.0/16,192.168.50.0/24"
            )

            # Export back to TOML and parse with stdlib tomllib.
            dst = tmp_dir / "exported.toml"
            self.assertTrue(self.plugin.export(str(dst), con))
            parsed = tomllib.loads(dst.read_text(encoding="utf-8"))
            self.assertEqual(parsed["server"], "vpn.example.test:8443")
            self.assertEqual(parsed["server_peer_id"], peer_id)
            self.assertEqual(parsed["suite"], 1024)
            self.assertEqual(parsed["shards"], 4)
            self.assertEqual(parsed["routes"], ["10.100.0.0/16", "192.168.50.0/24"])

            # Suggested filename matches connection id.
            self.assertEqual(self.plugin.get_suggested_filename(con), "pqpn-office.toml")

    def test_import_rejects_incomplete_profile(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "incomplete.toml"
            bad.write_text('server = "vpn.example.test:8443"\n', encoding="utf-8")
            with self.assertRaises(Exception):
                self.plugin.import_(str(bad))


def test_editor_widget_gtk(version: str) -> None:
    """Instantiate the real GTK4 or GTK3 NMVpnEditor widget and update a connection."""
    gi.require_version("Gtk", version)
    from gi.repository import Gtk

    if version == "4.0":
        if not Gtk.init_check():
            print(f"SKIP GTK {version} widget test (no display)")
            return
    else:
        ok, _ = Gtk.init_check(sys.argv)
        if not ok:
            print(f"SKIP GTK {version} widget test (no display)")
            return

    plugin = NM.VpnEditorPlugin.load(
        str(PLUGIN_SO), "org.freedesktop.NetworkManager.pqpn"
    )
    con = NM.SimpleConnection.new()
    s_con = NM.SettingConnection.new()
    s_con.set_property("id", "pqpn-test")
    s_con.set_property("type", "vpn")
    con.add_setting(s_con)

    s_vpn = NM.SettingVpn.new()
    s_vpn.set_property("service-type", "org.freedesktop.NetworkManager.pqpn")
    s_vpn.add_data_item("gateway", "vpn.example.test:8443")
    s_vpn.add_data_item("server-peer-id", "cd" * 32)
    s_vpn.add_data_item("identity", "/tmp/identity.json")
    s_vpn.add_data_item("shards", "4")
    s_vpn.add_data_item("suite", "1024")
    con.add_setting(s_vpn)

    editor = plugin.get_editor(con)
    assert editor is not None
    widget = editor.get_widget()
    assert isinstance(widget, Gtk.Widget)

    # Update into a fresh connection and verify all fields round-tripped through the UI!
    out_con = NM.SimpleConnection.new()
    assert editor.update_connection(out_con)
    out_vpn = out_con.get_setting_vpn()
    assert out_vpn.get_data_item("gateway") == "vpn.example.test:8443"
    assert out_vpn.get_data_item("server-peer-id") == "cd" * 32
    assert out_vpn.get_data_item("identity") == "/tmp/identity.json"
    assert out_vpn.get_data_item("shards") == "4"
    assert out_vpn.get_data_item("suite") == "1024"
    print(f"GTK {version} NMVpnEditor widget + update_connection OK")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--widget":
        test_editor_widget_gtk(sys.argv[2])
    else:
        unittest.main()
