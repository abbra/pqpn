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
server = "vpn.example.test:8444"
sni = "vpn.example.test"
server_peer_id = "{peer_id}"
identity = "office/identity.json"
client_cert = "office/client.pem"
ca_cert = "ca.pem"
suite = 1024
shards = 4
routes = ["10.100.0.0/16", "192.168.50.0/24"]
exit_node = true
kuipa_bin = "/usr/bin/kuipa"
kuipa_passphrase_file = "office/pass.txt"
kuipa_passkey_pin_file = "office/pin.txt"
kuipa_request = "pqpn:vpn.example.test"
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
            self.assertEqual(s_vpn.get_data_item("gateway"), "vpn.example.test:8444")
            self.assertEqual(s_vpn.get_data_item("sni"), "vpn.example.test")
            self.assertEqual(s_vpn.get_data_item("server-peer-id"), peer_id)
            self.assertEqual(
                s_vpn.get_data_item("identity"), str(tmp_dir / "office/identity.json")
            )
            self.assertEqual(
                s_vpn.get_data_item("client-cert"), str(tmp_dir / "office/client.pem")
            )
            self.assertEqual(s_vpn.get_data_item("ca-cert"), str(tmp_dir / "ca.pem"))
            self.assertEqual(s_vpn.get_data_item("suite"), "1024")
            self.assertEqual(s_vpn.get_data_item("shards"), "4")
            self.assertEqual(
                s_vpn.get_data_item("routes"), "10.100.0.0/16,192.168.50.0/24"
            )
            self.assertEqual(s_vpn.get_data_item("exit-node"), "yes")
            self.assertEqual(s_vpn.get_data_item("kuipa-bin"), "/usr/bin/kuipa")
            self.assertEqual(
                s_vpn.get_data_item("kuipa-passphrase-file"),
                str(tmp_dir / "office/pass.txt"),
            )
            self.assertEqual(
                s_vpn.get_data_item("kuipa-passkey-pin-file"),
                str(tmp_dir / "office/pin.txt"),
            )
            self.assertEqual(
                s_vpn.get_data_item("kuipa-request"), "pqpn:vpn.example.test"
            )

            # Export back to TOML and parse with stdlib tomllib.
            dst = tmp_dir / "exported.toml"
            self.assertTrue(self.plugin.export(str(dst), con))
            parsed = tomllib.loads(dst.read_text(encoding="utf-8"))
            self.assertEqual(parsed["server"], "vpn.example.test:8444")
            self.assertEqual(parsed["server_peer_id"], peer_id)
            self.assertEqual(parsed["client_cert"], str(tmp_dir / "office/client.pem"))
            self.assertEqual(parsed["suite"], 1024)
            self.assertEqual(parsed["shards"], 4)
            self.assertEqual(parsed["routes"], ["10.100.0.0/16", "192.168.50.0/24"])
            self.assertIs(parsed["exit_node"], True)
            self.assertEqual(parsed["kuipa_bin"], "/usr/bin/kuipa")
            self.assertEqual(
                parsed["kuipa_passphrase_file"], str(tmp_dir / "office/pass.txt")
            )
            self.assertEqual(
                parsed["kuipa_passkey_pin_file"], str(tmp_dir / "office/pin.txt")
            )
            self.assertEqual(parsed["kuipa_request"], "pqpn:vpn.example.test")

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
    gi.require_version("Gdk", version)
    from gi.repository import Gdk, Gtk

    if version == "4.0":
        if not Gtk.init_check() or Gdk.Display.get_default() is None:
            print(f"SKIP GTK {version} widget test (no display)")
            return
    else:
        ok, _ = Gtk.init_check(sys.argv)
        if not ok or Gdk.Display.get_default() is None:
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
    s_vpn.add_data_item("gateway", "vpn.example.test:8444")
    s_vpn.add_data_item("server-peer-id", "cd" * 32)
    s_vpn.add_data_item("identity", "/tmp/identity.json")
    s_vpn.add_data_item("client-cert", "/tmp/client.pem")
    s_vpn.add_data_item("shards", "4")
    s_vpn.add_data_item("exit-node", "no")
    s_vpn.add_data_item("kuipa-host-keytab", "/tmp/host.keytab")
    s_vpn.add_secret("kuipa-passphrase", "secret")
    s_vpn.add_data_item("suite", "1024")
    s_vpn.add_data_item("kuipa-bin", "/usr/bin/kuipa")
    s_vpn.add_data_item("kuipa-passphrase-file", "/tmp/pass.txt")
    s_vpn.add_data_item("kuipa-passkey-pin-file", "/tmp/pin.txt")
    s_vpn.add_data_item("kuipa-request", "pqpn:test")
    s_vpn.add_data_item("kuipa-ask-passphrase", "yes")
    s_vpn.add_data_item("kuipa-ask-passkey-pin", "yes")
    con.add_setting(s_vpn)

    editor = plugin.get_editor(con)
    assert editor is not None
    widget = editor.get_widget()
    assert isinstance(widget, Gtk.Widget)

    # Update into a fresh connection and verify all fields round-tripped through the UI!
    out_con = NM.SimpleConnection.new()
    assert editor.update_connection(out_con)
    out_vpn = out_con.get_setting_vpn()
    assert out_vpn.get_data_item("gateway") == "vpn.example.test:8444"
    assert out_vpn.get_data_item("server-peer-id") == "cd" * 32
    assert out_vpn.get_data_item("identity") == "/tmp/identity.json"
    assert out_vpn.get_data_item("client-cert") == "/tmp/client.pem"
    assert out_vpn.get_data_item("shards") == "4"
    assert out_vpn.get_data_item("exit-node") == "no"

    # Updating the original preserves unedited VPN data and secrets.
    assert editor.update_connection(con)
    assert con.get_setting_vpn().get_data_item("kuipa-host-keytab") == "/tmp/host.keytab"
    assert con.get_setting_vpn().get_secret("kuipa-passphrase") == "secret"
    assert out_vpn.get_data_item("suite") == "1024"
    assert out_vpn.get_data_item("kuipa-bin") == "/usr/bin/kuipa"
    assert out_vpn.get_data_item("kuipa-passphrase-file") == "/tmp/pass.txt"
    assert out_vpn.get_data_item("kuipa-passkey-pin-file") == "/tmp/pin.txt"
    assert out_vpn.get_data_item("kuipa-request") == "pqpn:test"
    assert out_vpn.get_data_item("kuipa-ask-passphrase") == "yes"
    assert out_vpn.get_data_item("kuipa-ask-passkey-pin") == "yes"
    print(f"GTK {version} NMVpnEditor widget + update_connection OK")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--widget":
        test_editor_widget_gtk(sys.argv[2])
    else:
        unittest.main()
