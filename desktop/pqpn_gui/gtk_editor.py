"""Standalone GTK4 / Libadwaita configuration editor for PQPN."""

from __future__ import annotations

import sys
from dataclasses import replace
from pathlib import Path
from typing import Callable

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gdk, Gio, GLib, Gtk  # noqa: E402

from . import backend  # noqa: E402
from .backend import ClientProfile  # noqa: E402
from .gtk_admin import GtkAdminPane  # noqa: E402


class PqpnGtkWindow(Adw.ApplicationWindow):
    def __init__(self, app: Adw.Application) -> None:
        super().__init__(application=app, title="PQPN VPN Editor")
        self.set_default_size(920, 680)

        self._profiles: list[ClientProfile] = []
        self._current: ClientProfile | None = None
        self._clean: ClientProfile | None = None  # form values as loaded; None: nothing to lose
        self._loading = False
        self._nm_active = False
        self._cli_active = False

        self._toast_overlay = Adw.ToastOverlay()
        self.set_content(self._toast_overlay)

        self._split = Adw.NavigationSplitView()
        self._toast_overlay.set_child(self._split)

        # ── Sidebar: profile list ────────────────────────────────────────
        sidebar_toolbar = Adw.ToolbarView()
        sidebar_header = Adw.HeaderBar()
        add_btn = Gtk.Button(icon_name="list-add-symbolic", tooltip_text="New profile")
        add_btn.connect("clicked", self._on_new_profile)
        sidebar_header.pack_start(add_btn)

        join_btn = Gtk.Button(label="Join…", tooltip_text="Join via pqpn:// invite")
        join_btn.connect("clicked", lambda *_: self._on_join_invite())
        sidebar_header.pack_start(join_btn)

        del_btn = Gtk.Button(icon_name="user-trash-symbolic", tooltip_text="Delete profile")
        del_btn.connect("clicked", self._on_delete_profile)
        sidebar_header.pack_end(del_btn)
        sidebar_toolbar.add_top_bar(sidebar_header)

        self._list_box = Gtk.ListBox()
        self._list_box.add_css_class("navigation-sidebar")
        self._list_box.set_selection_mode(Gtk.SelectionMode.SINGLE)
        self._list_box.connect("row-selected", self._on_row_selected)

        list_scroll = Gtk.ScrolledWindow(vexpand=True)
        list_scroll.set_child(self._list_box)
        sidebar_toolbar.set_content(list_scroll)

        self._split.set_sidebar(Adw.NavigationPage.new(sidebar_toolbar, "Profiles"))

        # ── Content: preferences form ────────────────────────────────────
        content_toolbar = Adw.ToolbarView()
        content_header = Adw.HeaderBar()

        self._save_btn = Gtk.Button(label="Save")
        self._save_btn.add_css_class("suggested-action")
        self._save_btn.connect("clicked", self._on_save)
        content_header.pack_end(self._save_btn)

        self._check_btn = Gtk.Button(
            label="Check", tooltip_text="Save, then validate with `pqpn connect --check`"
        )
        self._check_btn.connect("clicked", self._on_check)
        content_header.pack_end(self._check_btn)

        content_toolbar.add_top_bar(content_header)

        self._view_stack = Adw.ViewStack()
        overview = Adw.PreferencesPage()
        overview_group = Adw.PreferencesGroup(
            title="Connection",
            description="Uses the saved profile; unsaved changes do not apply.",
        )
        self._overview_status = Adw.ActionRow(title="Status", subtitle="Checking…")
        self._overview_toggle = Gtk.Button(label="Connect", valign=Gtk.Align.CENTER)
        self._overview_toggle.connect("clicked", self._on_nm_toggle)
        self._overview_status.add_suffix(self._overview_toggle)
        overview_group.add(self._overview_status)
        self._overview_scope = Adw.ActionRow(title="Routes and DNS", visible=False)
        overview_group.add(self._overview_scope)
        self._overview_elapsed = Adw.ActionRow(title="Connected for", visible=False)
        overview_group.add(self._overview_elapsed)
        self._overview_traffic = Adw.ActionRow(title="Traffic", visible=False)
        overview_group.add(self._overview_traffic)
        overview.add(overview_group)
        self._view_stack.add_titled_with_icon(
            overview, "overview", "Overview", "network-vpn-symbolic"
        )
        prefs = Adw.PreferencesPage()
        self._view_stack.add_titled_with_icon(
            prefs, "config", "Configure", "preferences-system-symbolic"
        )
        self._admin_pane = GtkAdminPane(toast_cb=self._toast)
        self._view_stack.add_titled_with_icon(
            self._admin_pane, "admin", "Gateway Admin", "network-server-symbolic"
        )

        view_switcher = Adw.ViewSwitcher()
        view_switcher.set_stack(self._view_stack)
        view_switcher.set_policy(Adw.ViewSwitcherPolicy.WIDE)
        content_header.set_title_widget(view_switcher)

        content_toolbar.set_content(self._view_stack)
        self._view_stack.connect("notify::visible-child-name", lambda *_: self._update_edit_buttons())
        self.connect("close-request", self._on_close)

        # Group 1: Gateway
        gw_group = Adw.PreferencesGroup(
            title="Gateway",
            description="HTTPS/2 post-quantum VPN gateway endpoint and identity pin.",
        )
        self._server_row = Adw.EntryRow(title="Gateway (host:port)")
        self._peer_id_row = Adw.EntryRow(title="Gateway Peer ID (64-hex SHA-256)")
        self._sni_row = Adw.EntryRow(title="TLS SNI (optional, defaults to gateway host)")
        self._ca_row = Adw.EntryRow(title="CA Certificate PEM (optional)")
        ca_browse = Gtk.Button(icon_name="document-open-symbolic", valign=Gtk.Align.CENTER)
        ca_browse.add_css_class("flat")
        ca_browse.set_tooltip_text("Browse CA bundle")
        ca_browse.connect("clicked", lambda *_: self._pick_file("Select CA Certificate", self._ca_row))
        self._ca_row.add_suffix(ca_browse)

        for r in (self._server_row, self._peer_id_row, self._sni_row, self._ca_row):
            gw_group.add(r)
        prefs.add(gw_group)

        # Group 2: Client Identity & Crypto
        id_group = Adw.PreferencesGroup(
            title="Client Identity",
            description="Post-quantum ML-DSA identity key used to authenticate to the gateway.",
        )
        self._suite_row = Adw.ComboRow(title="Post-Quantum Cipher Suite")
        self._suite_row.set_model(
            Gtk.StringList.new(
                [
                    "768 — ML-KEM-768 / ML-DSA-65 / AES-256-GCM",
                    "1024 — ML-KEM-1024 / ML-DSA-87 / AES-256-GCM",
                ]
            )
        )
        self._identity_row = Adw.EntryRow(title="Identity Key (identity.json / PKCS#8 PEM / .sealed)")
        self._identity_row.connect("changed", lambda *_: self._refresh_client_peer_id())

        id_browse = Gtk.Button(icon_name="document-open-symbolic", valign=Gtk.Align.CENTER)
        id_browse.add_css_class("flat")
        id_browse.set_tooltip_text("Browse identity key")
        id_browse.connect(
            "clicked", lambda *_: self._pick_file("Select identity key", self._identity_row)
        )
        id_gen = Gtk.Button(label="Generate", valign=Gtk.Align.CENTER)
        id_gen.set_tooltip_text("Generate new post-quantum keys for this profile")
        id_gen.connect("clicked", self._on_generate_keys)
        self._identity_row.add_suffix(id_browse)
        self._identity_row.add_suffix(id_gen)

        self._client_cert_row = Adw.EntryRow(title="Client Certificate Chain (PEM, optional)")
        cert_browse = Gtk.Button(icon_name="document-open-symbolic", valign=Gtk.Align.CENTER)
        cert_browse.add_css_class("flat")
        cert_browse.set_tooltip_text("Browse ML-DSA client certificate PEM")
        cert_browse.connect(
            "clicked",
            lambda *_: self._pick_file("Select client certificate PEM", self._client_cert_row),
        )
        self._client_cert_row.add_suffix(cert_browse)

        self._client_peer_row = Adw.ActionRow(
            title="Client Peer ID",
            subtitle="Generate or select identity.json to view",
        )
        self._client_peer_row.set_subtitle_selectable(True)
        copy_btn = Gtk.Button(icon_name="edit-copy-symbolic", valign=Gtk.Align.CENTER)
        copy_btn.add_css_class("flat")
        copy_btn.set_tooltip_text("Copy `pqpn authorize` command")
        copy_btn.connect("clicked", self._on_copy_authorize)
        self._client_peer_row.add_suffix(copy_btn)

        for r in (
            self._suite_row,
            self._identity_row,
            self._client_cert_row,
            self._client_peer_row,
        ):
            id_group.add(r)
        prefs.add(id_group)

        # Group 3: Tunnel & Routing
        route_group = Adw.PreferencesGroup(
            title="Tunnel &amp; Routing",
            description="CIDR routes, parallel sharding, and rootless namespace / proxy options.",
        )
        self._routes_row = Adw.EntryRow(title="Extra Tunneled Routes (comma-separated CIDRs)")
        self._exclude_row = Adw.EntryRow(title="Excluded Routes (proxy mode, comma-separated)")
        self._shards_row = Adw.SpinRow.new_with_range(1, 16, 1)
        self._shards_row.set_title("Parallel Tunnel Shards")
        self._shards_row.set_subtitle("Parallel connections for multi-flow L3 throughput (1–16)")
        self._netns_row = Adw.SwitchRow(
            title="Rootless L3 Namespace Mode (--netns)",
            subtitle="Default for CLI `pqpn connect`; NetworkManager always uses a host TUN",
        )
        self._tun_row = Adw.SwitchRow(
            title="Host-wide L3 TUN Mode (--tun)",
            subtitle="Install pqpn0 and routes in the host network namespace (requires root)",
        )
        self._exit_node_row = Adw.SwitchRow(
            title="Use as Exit Node (--exit-node)",
            subtitle="Route all IPv4 internet traffic via the gateway (pins /32 bypass in --tun mode)",
        )
        self._ifname_row = Adw.EntryRow(title="TUN Interface Name (--netns / --tun)")
        self._proxy_row = Adw.EntryRow(title="Local SOCKS5 / CONNECT Proxy Address")

        for r in (
            self._routes_row,
            self._exclude_row,
            self._shards_row,
            self._netns_row,
            self._tun_row,
            self._exit_node_row,
            self._ifname_row,
            self._proxy_row,
        ):
            route_group.add(r)
        prefs.add(route_group)

        preview = Adw.PreferencesPage()
        preview_group = Adw.PreferencesGroup(
            title="Routing preview",
            description="Unsaved form values, not active routes. Gateway routes, system routing and authorization are unknown. Proxy exclusions do not apply to NetworkManager.",
        )
        self._preview_lans = Adw.EntryRow(title="Local LAN CIDRs (manual, comma-separated)")
        self._preview_ipv4 = Adw.ActionRow(title="IPv4")
        self._preview_ipv6 = Adw.ActionRow(title="IPv6")
        self._preview_overlaps = Adw.ActionRow(title="Overlap warnings")
        for row in (self._preview_ipv4, self._preview_ipv6, self._preview_overlaps):
            row.set_subtitle_lines(0)
        for row in (self._preview_lans, self._preview_ipv4, self._preview_ipv6, self._preview_overlaps):
            preview_group.add(row)
        preview.add(preview_group)
        self._view_stack.add_titled_with_icon(
            preview, "routing-preview", "Routing Preview", "network-workgroup-symbolic"
        )
        for row in (self._routes_row, self._exclude_row, self._preview_lans):
            row.connect("changed", self._refresh_routing_preview)
        self._exit_node_row.connect("notify::active", self._refresh_routing_preview)

        # Group 3b: FreeIPA & kuipa integration
        kuipa_group = Adw.PreferencesGroup(
            title="FreeIPA &amp; kuipa",
            description="Sealed identity unlock (`kuipa seal`) and unenrolled host bootstrap (`kuipa enroll`).",
        )
        self._kuipa_bin_row = Adw.EntryRow(title="kuipa Binary (optional, default: kuipa)")
        self._kuipa_pw_row = Adw.EntryRow(title="kuipa Passphrase File (optional)")
        self._add_browse(self._kuipa_pw_row, "Select kuipa passphrase file")
        self._kuipa_pin_row = Adw.EntryRow(title="kuipa Passkey PIN File (optional)")
        self._add_browse(self._kuipa_pin_row, "Select kuipa passkey PIN file")
        self._kuipa_req_row = Adw.EntryRow(title="kuipa Approval Request ID (optional)")
        self._kuipa_enroll_file_row = Adw.EntryRow(title="Enrollment String File (ipa-ku1 / ipa-ku2)")
        self._add_browse(self._kuipa_enroll_file_row, "Select kuipa enrollment string file")
        self._kuipa_enroll_srv_row = Adw.EntryRow(title="Enrollment IPA Server (optional, auto-discovered)")
        self._kuipa_enroll_host_row = Adw.EntryRow(title="Enrollment Hostname Override (optional)")
        self._kuipa_voucher_row = Adw.EntryRow(title="Enrollment Voucher File (optional)")
        self._add_browse(self._kuipa_voucher_row, "Select kuipa enrollment voucher file")
        for r in (
            self._kuipa_bin_row,
            self._kuipa_pw_row,
            self._kuipa_pin_row,
            self._kuipa_req_row,
            self._kuipa_enroll_file_row,
            self._kuipa_enroll_srv_row,
            self._kuipa_enroll_host_row,
            self._kuipa_voucher_row,
        ):
            kuipa_group.add(r)
        prefs.add(kuipa_group)

        # Group 4: NetworkManager integration
        nm_group = Adw.PreferencesGroup(
            title="NetworkManager",
            description="Manage this profile as a native Linux desktop VPN connection.",
        )
        self._nm_status_row = Adw.ActionRow(title="Connection Status", subtitle="Checking…")
        self._nm_toggle_btn = Gtk.Button(label="Connect", valign=Gtk.Align.CENTER)
        self._nm_toggle_btn.connect("clicked", self._on_nm_toggle)
        self._nm_status_row.add_suffix(self._nm_toggle_btn)

        self._nm_inline_row = Adw.SwitchRow(
            title="Store settings inline in NetworkManager",
            subtitle="Copy values into vpn.data instead of referencing the .toml file",
        )
        nm_actions = Adw.ActionRow(
            title="Synchronize &amp; Export",
            subtitle="Register with NetworkManager or export a .nmconnection keyfile",
        )
        sync_btn = Gtk.Button(label="Sync to NM", valign=Gtk.Align.CENTER)
        sync_btn.connect("clicked", self._on_nm_sync)
        export_btn = Gtk.Button(label="Export Keyfile…", valign=Gtk.Align.CENTER)
        export_btn.connect("clicked", self._on_nm_export)
        nm_actions.add_suffix(sync_btn)
        nm_actions.add_suffix(export_btn)

        for r in (self._nm_status_row, self._nm_inline_row, nm_actions):
            nm_group.add(r)
        prefs.add(nm_group)

        self._content_page = Adw.NavigationPage.new(content_toolbar, "Profile")
        self._split.set_content(self._content_page)

        self._status_name = ""
        self._detected_lans = ([], "LAN detection pending (NetworkManager).")
        self._lan_poller = backend.LanPoller(GLib.idle_add, self._apply_local_lans)
        self._lan_poller.request()
        self._status_poller = backend.NmStatusPoller(GLib.idle_add, self._apply_nm_status)
        self._tasks = backend.TaskRunner(GLib.idle_add, self._on_busy_changed)
        self._reload_profiles()
        self._status_timer = GLib.timeout_add_seconds(5, self._poll_nm_status)

    def _poll_nm_status(self) -> bool:
        self._detected_lans = ([], "LAN detection refreshing (NetworkManager).")
        self._refresh_routing_preview()
        self._lan_poller.request()
        self._refresh_nm_status()
        return GLib.SOURCE_CONTINUE

    def _on_close(self, *_args: object) -> bool:
        if self._is_dirty():
            # close() is ignored while the prompt is still on screen, so destroy instead.
            self._resolve_unsaved(lambda: (self._shutdown(), self.destroy()))
            return True
        self._shutdown()
        return False

    def _shutdown(self) -> None:
        GLib.source_remove(self._status_timer)
        self._status_poller.close()
        self._tasks.close()
        self._lan_poller.close()
        self._admin_pane.shutdown()

    def _toast(self, message: str) -> None:
        self._toast_overlay.add_toast(Adw.Toast.new(message))

    def _show_failure(self, heading: str, output: str) -> None:
        self._show_message(heading, backend.failure_text(output))

    def _show_message(self, heading: str, body: str) -> None:
        dlg = Adw.AlertDialog(heading=heading, body=body)
        dlg.add_response("ok", "Close")
        dlg.present(self)

    def _is_dirty(self) -> bool:
        if self._clean is None or self._current is None:
            return False
        return self._read_from_form(replace(self._current)) != self._clean

    def _update_edit_buttons(self) -> None:
        """Offer Save and Check while editing: on Configure, or with edits left unsaved."""
        editing = self._view_stack.get_visible_child_name() == "config" or self._is_dirty()
        self._save_btn.set_visible(editing)
        self._check_btn.set_visible(editing)

    def _resolve_unsaved(self, then: Callable[[], object]) -> None:
        """Run ``then`` once unsaved edits are saved or discarded; never if cancelled."""
        if not self._is_dirty():
            then()
            return
        assert self._current is not None
        dlg = Adw.AlertDialog(
            heading="Save Changes?",
            body=f"Profile \u201c{self._current.name}\u201d has unsaved changes.",
        )
        dlg.add_response("cancel", "Cancel")
        dlg.add_response("discard", "Discard")
        dlg.add_response("save", "Save")
        dlg.set_response_appearance("discard", Adw.ResponseAppearance.DESTRUCTIVE)
        dlg.set_response_appearance("save", Adw.ResponseAppearance.SUGGESTED)
        dlg.set_default_response("save")
        dlg.set_close_response("cancel")

        def on_resp(_d: Adw.AlertDialog, resp: str) -> None:
            if resp == "discard":
                self._revert_form()
                then()
            elif resp == "save" and self._on_save(None):
                then()

        dlg.connect("response", on_resp)
        dlg.present(self)

    def _revert_form(self) -> None:
        """Drop unsaved edits, including those already copied into the profile object."""
        assert self._current is not None and self._clean is not None
        vars(self._current).update(vars(self._clean))
        self._load_into_form(self._current)

    def _on_busy_changed(self) -> None:
        busy = self._tasks.busy
        if busy:
            for button in (self._nm_toggle_btn, self._overview_toggle):
                button.set_sensitive(False)
            for row in (self._overview_status, self._nm_status_row):
                row.set_subtitle(self._tasks.label)
        else:
            self._refresh_nm_status()

    def _set_editable(self, editable: bool) -> None:
        """Lock the form and profile list; the window itself stays responsive."""
        self._view_stack.set_sensitive(editable)
        self._list_box.set_sensitive(editable)

    def _reload_profiles(self, select_name: str | None = None) -> None:
        self._clean = self._current = None
        self._profiles = backend.list_profiles()
        if not self._profiles:
            self._profiles = [ClientProfile.new_default("client")]

        while (child := self._list_box.get_first_child()) is not None:
            self._list_box.remove(child)

        target_row = None
        for prof in self._profiles:
            row = Gtk.ListBoxRow()
            box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
            box.set_margin_top(8)
            box.set_margin_bottom(8)
            box.set_margin_start(8)
            box.set_margin_end(8)
            title = Gtk.Label(label=prof.name, xalign=0)
            title.add_css_class("heading")
            sub = Gtk.Label(label=prof.server or "(unconfigured)", xalign=0)
            sub.add_css_class("dim-label")
            sub.add_css_class("caption")
            box.append(title)
            box.append(sub)
            row.set_child(box)
            self._list_box.append(row)
            if select_name is None or prof.name == select_name:
                if target_row is None:
                    target_row = row

        if target_row is None:
            target_row = self._list_box.get_row_at_index(0)
        if target_row is not None:
            self._list_box.select_row(target_row)

    def _on_row_selected(self, _box: Gtk.ListBox, row: Gtk.ListBoxRow | None) -> None:
        if row is None:
            return
        idx = row.get_index()
        if not 0 <= idx < len(self._profiles):
            return
        prof = self._profiles[idx]
        if prof is self._current:
            return
        if self._is_dirty():
            self._select_profile(self._current.name)
            self._resolve_unsaved(lambda: self._select_profile(prof.name))
            return
        self._load_into_form(prof)

    def _select_profile(self, name: str) -> None:
        for idx, prof in enumerate(self._profiles):
            if prof.name == name:
                self._list_box.select_row(self._list_box.get_row_at_index(idx))

    def _load_into_form(self, prof: ClientProfile) -> None:
        self._loading = True
        self._current = prof
        self._content_page.set_title(f"Profile: {prof.name}")
        self._server_row.set_text(prof.server)
        self._peer_id_row.set_text(prof.server_peer_id)
        self._sni_row.set_text(prof.sni)
        self._ca_row.set_text(prof.ca_cert)
        self._suite_row.set_selected(1 if prof.suite == "1024" else 0)
        self._identity_row.set_text(prof.identity)
        self._client_cert_row.set_text(prof.client_cert)
        self._routes_row.set_text(", ".join(prof.routes))
        self._exclude_row.set_text(", ".join(prof.exclude_routes))
        self._shards_row.set_value(max(1, min(16, prof.shards)))
        self._netns_row.set_active(prof.netns)
        self._tun_row.set_active(prof.tun)
        self._exit_node_row.set_active(prof.exit_node)
        self._ifname_row.set_text(prof.ifname or "pqpn0")
        self._proxy_row.set_text(prof.proxy_listen or "127.0.0.1:1080")
        self._kuipa_bin_row.set_text(prof.kuipa_bin)
        self._kuipa_pw_row.set_text(prof.kuipa_passphrase_file)
        self._kuipa_pin_row.set_text(prof.kuipa_passkey_pin_file)
        self._kuipa_req_row.set_text(prof.kuipa_request)
        self._kuipa_enroll_file_row.set_text(prof.kuipa_enrollment_file)
        self._kuipa_enroll_srv_row.set_text(prof.kuipa_enroll_server)
        self._kuipa_enroll_host_row.set_text(prof.kuipa_enroll_hostname)
        self._kuipa_voucher_row.set_text(prof.kuipa_voucher_file)
        self._loading = False
        self._clean = self._read_from_form(replace(prof))
        self._update_edit_buttons()
        self._refresh_client_peer_id()
        self._refresh_nm_status()
        self._refresh_routing_preview()
        self._admin_pane.set_profile(prof)

    def _apply_local_lans(self, result: tuple[list[str], str]) -> None:
        self._detected_lans = result
        self._refresh_routing_preview()

    def _refresh_routing_preview(self, *_args: object) -> None:
        if self._loading:
            return
        ipv4, ipv6, overlaps = backend.routing_preview(
            backend.parse_csv(self._routes_row.get_text()),
            backend.parse_csv(self._exclude_row.get_text()),
            self._exit_node_row.get_active(),
            backend.parse_csv(self._preview_lans.get_text()),
            self._detected_lans,
            backend.active_gateway_routes(getattr(self._current, "path", None)),
        )
        self._preview_ipv4.set_subtitle(ipv4)
        self._preview_ipv6.set_subtitle(ipv6)
        self._preview_overlaps.set_subtitle(overlaps)

    def _read_from_form(self, prof: ClientProfile | None = None) -> ClientProfile | None:
        """Write the form values into ``prof`` (default: the current profile)."""
        prof = prof or self._current
        if prof is None:
            return None
        prof.server = self._server_row.get_text().strip()
        prof.server_peer_id = self._peer_id_row.get_text().strip()
        prof.sni = self._sni_row.get_text().strip()
        prof.ca_cert = self._ca_row.get_text().strip()
        prof.suite = "1024" if self._suite_row.get_selected() == 1 else "768"
        prof.identity = self._identity_row.get_text().strip()
        prof.client_cert = self._client_cert_row.get_text().strip()
        prof.routes = backend.parse_csv(self._routes_row.get_text())
        prof.exclude_routes = backend.parse_csv(self._exclude_row.get_text())
        prof.shards = int(self._shards_row.get_value())
        prof.netns = self._netns_row.get_active()
        prof.tun = self._tun_row.get_active()
        prof.exit_node = self._exit_node_row.get_active()
        prof.ifname = self._ifname_row.get_text().strip() or "pqpn0"
        prof.proxy_listen = self._proxy_row.get_text().strip() or "127.0.0.1:1080"
        prof.kuipa_bin = self._kuipa_bin_row.get_text().strip()
        prof.kuipa_passphrase_file = self._kuipa_pw_row.get_text().strip()
        prof.kuipa_passkey_pin_file = self._kuipa_pin_row.get_text().strip()
        prof.kuipa_request = self._kuipa_req_row.get_text().strip()
        prof.kuipa_enrollment_file = self._kuipa_enroll_file_row.get_text().strip()
        prof.kuipa_enroll_server = self._kuipa_enroll_srv_row.get_text().strip()
        prof.kuipa_enroll_hostname = self._kuipa_enroll_host_row.get_text().strip()
        prof.kuipa_voucher_file = self._kuipa_voucher_row.get_text().strip()
        return prof

    def _refresh_client_peer_id(self) -> None:
        if self._loading or self._current is None:
            return
        self._current.identity = self._identity_row.get_text().strip()
        resolved = self._current.resolved_identity()
        if resolved is None:
            self._client_peer_row.set_subtitle("No identity key configured")
            return
        ok, out = backend.read_peer_id(resolved)
        self._client_peer_row.set_subtitle(out if ok else f"Unavailable ({out})")

    def _refresh_nm_status(self) -> None:
        if self._current is None:
            return
        con = self._current.nm_connection_name()
        if con != self._status_name:
            self._status_name = con
            self._nm_active = False
            self._nm_status_row.set_subtitle(f"{con}: Checking…")
            self._overview_status.set_subtitle("Checking…")
            for row in (self._overview_scope, self._overview_elapsed, self._overview_traffic):
                row.set_visible(False)
            for button in (self._nm_toggle_btn, self._overview_toggle):
                button.set_sensitive(False)
        self._status_poller.request(con)

    def _apply_nm_status(self, con: str, status: str, scope: str, since: int | None = None,
                         traffic: tuple[int, int] | None = None) -> None:
        if self._tasks.busy:
            return  # the running task owns the status line and refreshes it when done
        self._nm_active = status == "active"
        self._cli_active = status.startswith("cli:")
        label = backend.status_text(status)
        self._nm_status_row.set_subtitle(f"{con}: {label}")
        self._overview_status.set_subtitle(label)
        self._overview_scope.set_subtitle(scope)
        self._overview_elapsed.set_subtitle(backend.elapsed_text(since))
        self._overview_traffic.set_subtitle(backend.traffic_text(traffic))
        connected = self._nm_active or self._cli_active
        self._overview_scope.set_visible(connected)
        self._overview_elapsed.set_visible(connected and since is not None)
        self._overview_traffic.set_visible(connected and traffic is not None)
        for button in (self._nm_toggle_btn, self._overview_toggle):
            button.set_label("Disconnect" if self._nm_active or self._cli_active else "Connect")
            button.set_sensitive(status in ("active", "inactive") or self._cli_active)

    def _add_browse(self, row: Adw.EntryRow, title: str) -> None:
        btn = Gtk.Button(icon_name="document-open-symbolic", valign=Gtk.Align.CENTER)
        btn.add_css_class("flat")
        btn.set_tooltip_text(title)
        btn.connect("clicked", lambda *_: self._pick_file(title, row))
        row.add_suffix(btn)

    def _pick_file(self, title: str, row: Adw.EntryRow) -> None:
        dialog = Gtk.FileDialog(title=title)

        def on_done(dlg: Gtk.FileDialog, res: Gio.AsyncResult) -> None:
            try:
                f = dlg.open_finish(res)
            except Exception:
                return
            if f and f.get_path():
                row.set_text(f.get_path())

        dialog.open(self, None, on_done)

    def _on_join_invite(self, prefill_uri: str = "") -> None:
        self._resolve_unsaved(lambda: self._show_join_dialog(prefill_uri))

    def _show_join_dialog(self, prefill_uri: str) -> None:
        dlg = Adw.AlertDialog(
            heading="Join PQPN Gateway",
            body="Redeem a single-use pqpn:// invite URL:",
        )
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        name_entry = Gtk.Entry(placeholder_text="Profile name (e.g. home)")
        name_entry.set_text("client")
        uri_entry = Gtk.Entry(placeholder_text="pqpn://join?...")
        if prefill_uri:
            uri_entry.set_text(prefill_uri)
        nm_check = Gtk.CheckButton(
            label="Register in NetworkManager", active=backend.nm_plugin_installed()
        )
        box.append(name_entry)
        box.append(uri_entry)
        box.append(nm_check)
        dlg.set_extra_child(box)
        dlg.add_response("cancel", "Cancel")
        dlg.add_response("join", "Join")
        dlg.set_response_appearance("join", Adw.ResponseAppearance.SUGGESTED)

        def on_resp(_d: Adw.AlertDialog, resp: str) -> None:
            if resp != "join":
                return
            name = name_entry.get_text().strip()
            uri = uri_entry.get_text().strip()
            nm = nm_check.get_active()
            ok, preview = backend.preview_invite(uri)
            if not ok:
                self._show_failure("Invite Not Usable", preview)
                return
            confirm = Adw.AlertDialog(heading="Confirm Gateway", body=preview)
            confirm.add_response("cancel", "Cancel")
            confirm.add_response("join", "Join")
            confirm.set_default_response("cancel")
            confirm.set_close_response("cancel")

            def on_confirm(_dialog: Adw.AlertDialog, response: str) -> None:
                if response != "join":
                    return
                # The gateway now proves the invited identity and states its routes.
                if not self._tasks.run(
                    "Asking the gateway to prove its identity…",
                    lambda: backend.preview_scope(uri), on_scope_ready,
                ):
                    self._toast("Another operation is still running")
                    return
                self._set_editable(False)
                self._toast("Asking the gateway to prove its identity…")

            def on_scope_ready(s_ok: bool, scope: str, default: bool, scope_id: str) -> None:
                self._set_editable(True)
                if not s_ok:
                    self._show_failure("Could Not Join", scope)
                    return
                scope_dlg = Adw.AlertDialog(heading="Confirm Routing Scope", body=scope)
                scope_dlg.add_response("cancel", "Cancel")
                scope_dlg.add_response("join", "Route all traffic and join" if default else "Join")
                if default:
                    scope_dlg.set_response_appearance("join", Adw.ResponseAppearance.DESTRUCTIVE)
                scope_dlg.set_default_response("cancel")
                scope_dlg.set_close_response("cancel")

                def on_scope(_d: Adw.AlertDialog, resp: str) -> None:
                    if resp != "join":
                        return
                    if not self._tasks.run(
                        f"Joining {name}…",
                        lambda: backend.join_invite(
                            uri, name, nm=nm, approved=True, accept_default_route=default,
                            scope_id=scope_id),
                        on_joined,
                    ):
                        self._toast("Another operation is still running")
                        return
                    self._set_editable(False)
                    self._toast(f"Joining {name}…")

                def on_joined(joined: bool, out: str) -> None:
                    self._set_editable(True)
                    if joined:
                        self._reload_profiles(select_name=name)
                        warning = backend.join_warning(out)
                        if warning:
                            self._show_message("Joined, Not Yet Set Up", warning)
                        else:
                            self._toast(f"Joined {name}")
                    else:
                        self._show_failure("Could Not Join", out)

                scope_dlg.connect("response", on_scope)
                scope_dlg.present(self)

            confirm.connect("response", on_confirm)
            confirm.present(self)

        dlg.connect("response", on_resp)
        dlg.present(self)

    def _on_new_profile(self, _btn: Gtk.Button) -> None:
        self._resolve_unsaved(self._show_new_profile_dialog)

    def _show_new_profile_dialog(self) -> None:
        dlg = Adw.AlertDialog(
            heading="New Client Profile",
            body="Enter a short name (saved under ~/.config/pqpn/<name>.toml):",
        )
        entry = Gtk.Entry(placeholder_text="work")
        dlg.set_extra_child(entry)
        dlg.add_response("cancel", "Cancel")
        dlg.add_response("create", "Create")
        dlg.set_response_appearance("create", Adw.ResponseAppearance.SUGGESTED)
        dlg.set_default_response("create")

        def on_resp(_d: Adw.AlertDialog, resp: str) -> None:
            if resp != "create":
                return
            name = entry.get_text().strip()
            if not name or "/" in name:
                self._toast("Invalid profile name")
                return
            prof = ClientProfile.new_default(name)
            if not prof.path.exists():
                prof.save()
            self._reload_profiles(select_name=name)
            self._toast(f"Created profile `{name}`")

        dlg.connect("response", on_resp)
        dlg.present(self)

    def _on_delete_profile(self, _btn: Gtk.Button) -> None:
        if self._current is None:
            return
        prof = self._current
        dlg = Adw.AlertDialog(
            heading=f"Delete \u201c{prof.name}\u201d?", body=backend.delete_profile_text(prof)
        )
        dlg.add_response("cancel", "Cancel")
        dlg.add_response("delete", "Delete")
        dlg.set_response_appearance("delete", Adw.ResponseAppearance.DESTRUCTIVE)
        dlg.set_default_response("cancel")
        dlg.set_close_response("cancel")

        def on_resp(_d: Adw.AlertDialog, resp: str) -> None:
            if resp != "delete":
                return
            if prof.path.exists():
                prof.path.unlink()
                self._toast(f"Deleted {prof.path.name}")
            self._reload_profiles()

        dlg.connect("response", on_resp)
        dlg.present(self)

    def _on_save(self, _btn: Gtk.Button | None) -> bool:
        prof = self._read_from_form()
        if prof is None:
            return False
        errs = prof.validate()
        if errs:
            self._toast(errs[0])
            return False
        prof.save()
        self._admin_pane.set_profile(prof)
        self._reload_profiles(select_name=prof.name)
        self._toast(f"Saved {prof.path}")
        return True

    def _on_check(self, _btn: Gtk.Button) -> None:
        if not self._on_save(_btn):
            return
        assert self._current is not None
        ok, out = backend.check_profile(self._current)
        dlg = Adw.AlertDialog(
            heading="Configuration OK" if ok else "Configuration Error",
            body=out or ("Valid" if ok else "Validation failed"),
        )
        dlg.add_response("ok", "Close")
        dlg.present(self)

    def _on_generate_keys(self, _btn: Gtk.Button) -> None:
        prof = self._read_from_form()
        if prof is None:
            return
        key_dir = prof.path.parent / prof.name
        if (key_dir / "identity.json").exists():
            self._toast(f"Keys already exist in {key_dir}")
            return
        ok, out = backend.generate_keys(key_dir, suite=prof.suite)
        if ok:
            self._identity_row.set_text(f"{prof.name}/identity.json")
            self._refresh_client_peer_id()
            self._toast(f"Generated post-quantum keys in {key_dir}")
        else:
            self._toast(f"Keygen failed: {out}")

    def _on_copy_authorize(self, _btn: Gtk.Button) -> None:
        if self._current is None:
            return
        resolved = self._current.resolved_identity()
        if resolved is None:
            self._toast("No identity key configured")
            return
        ok, pid = backend.read_peer_id(resolved)
        if not ok:
            self._toast(pid)
            return
        cmd = f"pqpn authorize {pid.strip()} --name {self._current.name}"
        display = Gdk.Display.get_default()
        if display is not None:
            display.get_clipboard().set(cmd)
        self._toast("Copied `pqpn authorize` command to clipboard")

    def _on_nm_sync(self, _btn: Gtk.Button) -> None:
        if not self._on_save(_btn):
            return
        assert self._current is not None
        ok, out = backend.nm_sync_profile(self._current, inline=self._nm_inline_row.get_active())
        self._refresh_nm_status()
        self._toast(
            f"Synced {self._current.nm_connection_name()} to NetworkManager"
            if ok
            else f"NetworkManager sync failed: {out.splitlines()[0] if out else 'error'}"
        )

    def _on_nm_toggle(self, _btn: Gtk.Button) -> None:
        if self._current is None:
            return
        con = self._current.nm_connection_name()
        if self._cli_active:
            name = self._current.name
            self._tasks.run(
                "Disconnecting…",
                lambda: backend.cli_down(name),
                lambda ok, out: (
                    self._toast(f"Stopped the `pqpn connect` session of {name}")
                    if ok
                    else self._show_failure("Could Not Disconnect", out)
                ),
            )
            return
        active = not self._nm_active
        self._tasks.run(
            "Connecting…" if active else "Disconnecting…",
            lambda: backend.nm_set_active(con, active),
            lambda ok, out: (
                self._toast("Connected" if active else "Disconnected")
                if ok
                else self._show_failure(f"Could Not {'Connect' if active else 'Disconnect'}", out)
            ),
        )

    def _on_nm_export(self, _btn: Gtk.Button) -> None:
        if not self._on_save(_btn):
            return
        assert self._current is not None
        prof = self._current
        dialog = Gtk.FileDialog(
            title="Export NetworkManager Keyfile",
            initial_name=f"{prof.nm_connection_name()}.nmconnection",
        )

        def on_done(dlg: Gtk.FileDialog, res: Gio.AsyncResult) -> None:
            try:
                f = dlg.save_finish(res)
            except Exception:
                return
            if not f or not f.get_path():
                return
            ok, out = backend.nm_export_keyfile(
                prof, Path(f.get_path()), inline=self._nm_inline_row.get_active()
            )
            self._toast(f"Exported {f.get_path()}" if ok else f"Export failed: {out}")

        dialog.save(self, None, on_done)


class PqpnGtkApp(Adw.Application):
    def __init__(self, join_uri: str = "") -> None:
        super().__init__(application_id="org.pqpn.Editor")
        Gtk.Window.set_default_icon_name("org.pqpn.Editor")
        self._join_uri = join_uri
        # A pqpn:// link clicked while the editor is already open starts a second
        # process that hands the URI to this one through this action.
        action = Gio.SimpleAction.new("join-invite", GLib.VariantType.new("s"))
        action.connect("activate", lambda _a, v: self._join_in_window(v.get_string()))
        self.add_action(action)

    def _join_in_window(self, uri: str) -> None:
        win = self.props.active_window or PqpnGtkWindow(self)
        win.present()
        win._on_join_invite(uri)

    def do_activate(self) -> None:
        win = self.props.active_window
        if not win:
            win = PqpnGtkWindow(self)
        win.present()
        if self._join_uri:
            uri = self._join_uri
            self._join_uri = ""
            win._on_join_invite(uri)


def main(argv: list[str] | None = None) -> int:
    raw = list(argv if argv is not None else sys.argv)
    join_uri = ""
    cleaned: list[str] = [raw[0]] if raw else ["pqpn-editor"]
    i = 1
    while i < len(raw):
        if raw[i] == "--join-uri" and i + 1 < len(raw):
            join_uri = raw[i + 1]
            i += 2
        else:
            cleaned.append(raw[i])
            i += 1
    app = PqpnGtkApp(join_uri=join_uri)
    if join_uri:
        app.register(None)
        if app.get_is_remote():
            app.activate_action("join-invite", GLib.Variant.new_string(join_uri))
            app.get_dbus_connection().flush_sync(None)
            return 0
    return int(app.run(cleaned))


if __name__ == "__main__":
    raise SystemExit(main())
