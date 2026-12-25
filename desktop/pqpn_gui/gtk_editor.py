"""Standalone GTK4 / Libadwaita configuration editor for PQPN."""

from __future__ import annotations

import shlex
import sys
from dataclasses import replace
from pathlib import Path
from typing import Callable

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gio, GLib, Gtk, Pango  # noqa: E402

from . import backend  # noqa: E402
from .backend import ClientProfile  # noqa: E402
from .gtk_admin import GtkAdminPane  # noqa: E402
from .gtk_join import JoinDialog  # noqa: E402
from .gtk_outage import OutageWatch  # noqa: E402
from .gtk_overview import OverviewPage  # noqa: E402
from .gtk_protect import ProtectDialog  # noqa: E402
from .gtk_util import copy_text, install_css, pill_button  # noqa: E402

_PAGE_TITLES = {
    "config": "Edit Connection",
    "routing-preview": "Routing Preview",
    "admin": "Manage Gateway",
}

# (heading, ((title, keys, action), …)), for the actions and the Keyboard Shortcuts window.
_SHORTCUTS = (
    ("Connections", (
        ("Join with an invite", "<Control>n", "win.join"),
        ("New blank connection", "<Control><Shift>n", "win.new"),
        ("Connect or disconnect", "<Control>Return", "win.toggle"),
        ("Edit connection", "<Control>e", "win.edit"),
        ("Manage gateway", "<Control>g", "win.manage"),
    )),
    ("Editing", (
        ("Save", "<Control>s", "win.save"),
        ("Back to the connection", "<Alt>Left", "win.back"),
    )),
    ("General", (
        ("Keyboard shortcuts", "<Control>question", "win.show-help-overlay"),
        ("Close the window", "<Control>w", "window.close"),
        ("Quit", "<Control>q", "app.quit"),
    )),
)


def _shortcuts_window() -> Gtk.ShortcutsWindow:
    section = Gtk.ShortcutsSection(section_name="shortcuts", visible=True)
    for heading, shortcuts in _SHORTCUTS:
        group = Gtk.ShortcutsGroup(title=heading)
        for title, keys, _action in shortcuts:
            group.add_shortcut(Gtk.ShortcutsShortcut(title=title, accelerator=keys))
        section.add_group(group)
    window = Gtk.ShortcutsWindow(modal=True)
    window.add_section(section)
    return window


class PqpnGtkWindow(Adw.ApplicationWindow):
    def __init__(self, app: Adw.Application) -> None:
        super().__init__(application=app, title="PQPN")
        self.set_default_size(960, 690)
        self.set_size_request(340, 400)
        install_css()

        self._profiles: list[ClientProfile] = []
        self._current: ClientProfile | None = None
        self._clean: ClientProfile | None = None  # form values as loaded; None: nothing to lose
        self._quitting = False
        self._loading = False
        self._nm_active = False
        self._cli_active = False
        # The last poller result for the current connection: status, scope, start time, traffic.
        self._state: tuple = ("checking", backend.NOT_CONNECTED, None, None)
        self._failures: dict[str, str] = {}  # connection name: output of its failed connect
        self._connecting = ""  # name of the connection a running task connects or disconnects
        self._active_names: set[str] = set()
        self._row_marks: dict[str, tuple[Gtk.Widget, Gtk.Label]] = {}
        self._device_id = ""
        self._join_dialog: JoinDialog | None = None
        self._add_actions()
        self.set_help_overlay(_shortcuts_window())

        self._toast_overlay = Adw.ToastOverlay()
        self.set_content(self._toast_overlay)

        self._split = Adw.NavigationSplitView(min_sidebar_width=210, max_sidebar_width=250, show_content=True)
        self._root_stack = Gtk.Stack()
        self._root_stack.add_named(self._build_welcome(), "welcome")
        self._root_stack.add_named(self._split, "connections")
        self._toast_overlay.set_child(self._root_stack)
        narrow = Adw.Breakpoint.new(Adw.BreakpointCondition.parse("max-width: 560sp"))
        narrow.add_setter(self._split, "collapsed", True)
        self.add_breakpoint(narrow)

        # ── Sidebar: connections ─────────────────────────────────────────
        sidebar_toolbar = Adw.ToolbarView()
        sidebar_header = Adw.HeaderBar()
        add_menu = Gio.Menu()
        add_menu.append("Join with an Invite…", "win.join")
        add_menu.append("New Blank Connection…", "win.new")
        sidebar_header.pack_start(
            Gtk.MenuButton(icon_name="list-add-symbolic", tooltip_text="Add a connection", menu_model=add_menu)
        )
        main_menu = Gio.Menu()
        main_menu.append("Notify When Closed", "win.background")
        main_menu.append("Keyboard Shortcuts", "win.show-help-overlay")
        main_menu.append("About PQPN", "win.about")
        sidebar_header.pack_end(
            Gtk.MenuButton(icon_name="open-menu-symbolic", tooltip_text="Main menu", menu_model=main_menu)
        )
        sidebar_toolbar.add_top_bar(sidebar_header)

        self._list_box = Gtk.ListBox()
        self._list_box.add_css_class("navigation-sidebar")
        self._list_box.set_selection_mode(Gtk.SelectionMode.SINGLE)
        self._list_box.connect("row-selected", self._on_row_selected)
        self._list_box.connect("row-activated", lambda *_: self._split.set_show_content(True))

        list_scroll = Gtk.ScrolledWindow(vexpand=True)
        list_scroll.set_child(self._list_box)
        sidebar_toolbar.set_content(list_scroll)

        self._split.set_sidebar(Adw.NavigationPage.new(sidebar_toolbar, "PQPN"))

        # ── Content: preferences form ────────────────────────────────────
        content_toolbar = Adw.ToolbarView()
        self._content_header = content_header = Adw.HeaderBar()
        self._back_btn = Gtk.Button(icon_name="go-previous-symbolic", tooltip_text="Back")
        self._back_btn.connect("clicked", lambda *_: self._go_back())
        content_header.pack_start(self._back_btn)
        self._menu_btn = Gtk.MenuButton(
            icon_name="view-more-symbolic", tooltip_text="Connection menu",
            menu_model=self._connection_menu(),
        )
        content_header.pack_end(self._menu_btn)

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

        self._view_stack = Adw.ViewStack(hhomogeneous=False)
        self._overview = OverviewPage(
            self._on_overview_action, lambda: self._show_page("admin"), self._on_protect, self._toast
        )
        self._view_stack.add_named(self._overview, "overview")
        prefs = Adw.PreferencesPage()
        self._view_stack.add_named(prefs, "config")
        self._admin_pane = GtkAdminPane(toast_cb=self._toast)
        # Its tables are wider than a narrow window.
        admin_scroll = Gtk.ScrolledWindow(vscrollbar_policy=Gtk.PolicyType.NEVER, child=self._admin_pane)
        self._view_stack.add_named(admin_scroll, "admin")
        content_toolbar.set_content(self._view_stack)
        self._view_stack.connect("notify::visible-child-name", lambda *_: self._on_page_changed())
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
        self._view_stack.add_named(preview, "routing-preview")
        preview_row = Adw.ActionRow(
            title="Routing Preview", subtitle="Check these routes against your local networks", activatable=True
        )
        preview_row.add_suffix(Gtk.Image(icon_name="go-next-symbolic"))
        preview_row.connect("activated", lambda *_: self._show_page("routing-preview"))
        route_group.add(preview_row)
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
        self._active_poller = backend.LanPoller(
            GLib.idle_add, self._apply_active_names, backend.nm_active_connections
        )
        self._outage_watch = OutageWatch(self._profile_of_connection, self._notify_outage)
        self._tasks = backend.TaskRunner(GLib.idle_add, self._on_busy_changed)
        self._on_page_changed()
        self._reload_profiles()
        self._status_timer = GLib.timeout_add_seconds(5, self._poll_nm_status)

    # ── Pages and menus ──────────────────────────────────────────────────

    def _add_actions(self) -> None:
        for name, run in (
            ("join", self._on_join_invite),
            ("new", self._on_new_profile),
            ("about", self._on_about),
            ("edit", lambda: self._show_page("config")),
            ("manage", lambda: self._show_page("admin")),
            ("copy-command", self._on_copy_command),
            ("open-file", self._on_open_file),
            ("export", self._on_nm_export),
            ("delete", self._on_delete_profile),
            ("toggle", self._on_toggle_key),
            ("save", lambda: self._save_btn.get_visible() and self._on_save(None)),
            ("back", lambda: self._back_btn.get_visible() and self._go_back()),
        ):
            action = Gio.SimpleAction.new(name, None)
            action.connect("activate", lambda _a, _v, run=run: run())
            self.add_action(action)

        background = Gio.SimpleAction.new_stateful(
            "background", None, GLib.Variant.new_boolean(backend.autostart_enabled())
        )
        background.connect("activate", self._on_toggle_background)
        self.add_action(background)

    def _on_toggle_background(self, action: Gio.SimpleAction, _value: object) -> None:
        """Keep running without a window, also after login, to tell about lost connections."""
        wanted = not action.get_state().get_boolean()
        ok, message = backend.set_autostart(wanted, "gtk")
        if ok:
            action.set_state(GLib.Variant.new_boolean(wanted))
            self._toast("PQPN will keep running when you close it, and start when you log in."
                        if wanted else "PQPN will stop when you close it.")
        else:
            self._show_message("Could Not Change This Setting", message)

    def _on_toggle_key(self) -> None:
        button = self._overview.button
        if self._view_stack.get_visible_child_name() == "overview" and button.is_sensitive():
            self._on_overview_action(self._overview.action)

    def _profile_of_connection(self, name: str) -> str | None:
        # Read again: `pqpn join` may have added one while the window was closed.
        return next((p.name for p in backend.list_profiles() if p.nm_connection_name() == name), None)

    def _notify_outage(self, name: str, text: str, offer_reconnect: bool) -> None:
        note = Gio.Notification.new(name)
        note.set_body(text)
        target = GLib.Variant.new_string(name)
        if offer_reconnect:
            note.add_button_with_target("Reconnect", "app.reconnect", target)
        # The same ID: "connected again" replaces the report of the loss.
        self.get_application().send_notification(f"outage-{name}", note)

    def reconnect(self, name: str) -> None:
        """Connect ``name``, asked for in a notification."""
        def connect() -> None:
            self._select_profile(name)
            if self._current is None or self._current.name != name:
                return  # deleted meanwhile
            self._show_page("overview")
            self._split.set_show_content(True)
            if not (self._nm_active or self._cli_active):
                self._connect()

        self._resolve_unsaved(connect)

    @staticmethod
    def _connection_menu() -> Gio.Menu:
        menu = Gio.Menu()
        for section in (
            (("Edit Connection…", "win.edit"), ("Manage Gateway…", "win.manage")),
            (("Copy pqpn Command", "win.copy-command"), ("Open Profile File", "win.open-file"),
             ("Export Keyfile…", "win.export")),
            (("Delete Connection…", "win.delete"),),
        ):
            part = Gio.Menu()
            for label, action in section:
                part.append(label, action)
            menu.append_section(None, part)
        return menu

    def _build_welcome(self) -> Gtk.Widget:
        buttons = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12, halign=Gtk.Align.CENTER)
        buttons.append(pill_button("Join with an Invite", self._on_join_invite, "suggested-action"))
        buttons.append(pill_button("Set Up by Hand", self._on_new_profile))
        view = Adw.ToolbarView()
        view.add_top_bar(Adw.HeaderBar())
        view.set_content(Adw.StatusPage(
            icon_name="org.pqpn.Editor", title="Connect to a Private Network",
            description="Ask your administrator for an invite link or QR code.", child=buttons,
        ))
        return view

    def _show_page(self, name: str) -> None:
        self._view_stack.set_visible_child_name(name)

    def _go_back(self) -> None:
        page = self._view_stack.get_visible_child_name()
        if page == "routing-preview":  # still editing
            self._show_page("config")
        else:
            self._resolve_unsaved(lambda: self._show_page("overview"))

    def _on_page_changed(self) -> None:
        page = self._view_stack.get_visible_child_name()
        main = page == "overview"
        name = self._current.name if self._current else "PQPN"
        self._content_header.set_title_widget(
            None if main else Adw.WindowTitle(title=_PAGE_TITLES[page], subtitle=name)
        )
        self._content_header.set_show_back_button(main)
        self._back_btn.set_visible(not main)
        self._menu_btn.set_visible(main)
        self._update_edit_buttons()

    def _on_overview_action(self, action: str) -> None:
        if action == "edit":
            self._show_page("config")
        elif action:
            self._on_nm_toggle()

    def _refresh_overview(self) -> None:
        prof = self._current
        if prof is None:
            return
        status, scope, since, traffic = self._state
        failure = self._failures.get(prof.name)
        view = backend.overview(
            prof, status, since=since, traffic=traffic, failure=failure,
            busy=self._tasks.label if self._connecting == prof.name else "",
            reconnecting=scope.reconnecting,
        )
        self._overview.show_state(view)
        self._overview.button.set_sensitive(not self._tasks.busy)
        self._overview.show_details(
            prof, self._device_id, scope if view.kind == "on" else None,
            failure if view.kind == "error" else "",
        )

    def _apply_active_names(self, names: set[str]) -> None:
        self._active_names = names
        self._refresh_marks()

    def _refresh_marks(self) -> None:
        """Show in the sidebar which connections are up."""
        for prof in self._profiles:
            mark = self._row_marks.get(prof.name)
            if mark is None:
                continue
            if prof is self._current and self._state[0] != "checking":
                on = self._nm_active or self._cli_active
            else:
                on = prof.nm_connection_name() in self._active_names
            dot, label = mark
            (dot.add_css_class if on else dot.remove_css_class)("on")
            label.set_label("Connected" if on else "Not connected")

    def _on_about(self) -> None:
        Adw.AboutDialog(
            application_name="PQPN", application_icon="org.pqpn.Editor",
            comments="Post-quantum private network", license_type=Gtk.License.GPL_3_0,
        ).present(self)

    def _on_copy_command(self) -> None:
        if self._current is not None:
            copy_text(f"pqpn connect {shlex.quote(self._current.name)}")
            self._toast("Copied the `pqpn connect` command")

    def _on_open_file(self) -> None:
        if self._current is not None:
            Gtk.FileLauncher.new(Gio.File.new_for_path(str(self._current.path))).launch(self, None, None)

    def _poll_nm_status(self) -> bool:
        if not self.get_visible():
            return GLib.SOURCE_CONTINUE  # in the background, only the outage watch runs
        self._detected_lans = ([], "LAN detection refreshing (NetworkManager).")
        self._refresh_routing_preview()
        self._lan_poller.request()
        self._refresh_nm_status()
        self._active_poller.request()
        return GLib.SOURCE_CONTINUE

    def quit(self) -> None:
        self._quitting = True
        self.close()

    def _hide(self) -> None:
        self._show_page("overview")  # the gateway page would keep querying
        self.set_visible(False)

    def show_again(self) -> None:
        if not self.get_visible():
            self._status_name = ""  # not queried while hidden: forget the old state
            self._reload_profiles(self._current.name if self._current else None)
        self.present()

    def _on_close(self, *_args: object) -> bool:
        quitting, self._quitting = self._quitting, False
        if not quitting and self.lookup_action("background").get_state().get_boolean():
            self._resolve_unsaved(self._hide)
            return True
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
        self._active_poller.close()
        self._outage_watch.close()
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
        """Offer Save and Check while editing, or with edits left unsaved."""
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
            body=f"\u201c{self._current.name}\u201d has unsaved changes.",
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
        if not self._tasks.busy:
            if self._connecting:
                self._connecting = ""
                self._state = ("checking", backend.NOT_CONNECTED, None, None)
            self._refresh_nm_status()
            self._active_poller.request()
        self._refresh_overview()

    def _reload_profiles(self, select_name: str | None = None) -> None:
        self._clean = self._current = None
        self._profiles = backend.list_profiles()
        self._root_stack.set_visible_child_name("connections" if self._profiles else "welcome")
        self._row_marks.clear()
        if not self._profiles:
            self._admin_pane.set_profile(None)

        while (child := self._list_box.get_first_child()) is not None:
            self._list_box.remove(child)

        target_row = None
        for prof in self._profiles:
            row = Gtk.ListBoxRow()
            box = Gtk.Box(spacing=12, margin_top=8, margin_bottom=8, margin_start=6, margin_end=6)
            dot = Gtk.Box(valign=Gtk.Align.CENTER)
            dot.add_css_class("pqpn-dot")
            texts = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
            title = Gtk.Label(label=prof.name, xalign=0, ellipsize=Pango.EllipsizeMode.END)
            sub = Gtk.Label(xalign=0)
            sub.add_css_class("dim-label")
            sub.add_css_class("caption")
            texts.append(title)
            texts.append(sub)
            box.append(dot)
            box.append(texts)
            row.set_child(box)
            self._row_marks[prof.name] = (dot, sub)
            self._list_box.append(row)
            if select_name is None or prof.name == select_name:
                if target_row is None:
                    target_row = row

        if target_row is None:
            target_row = self._list_box.get_row_at_index(0)
        if target_row is not None:
            self._list_box.select_row(target_row)
        self._refresh_marks()
        self._active_poller.request()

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
            self._select_profile(self._current.name)  # until the prompt is answered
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
        self._content_page.set_title(prof.name)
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
        self._on_page_changed()
        self._refresh_client_peer_id()
        self._overview.show_protection(prof)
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
            self._device_id = ""
            self._client_peer_row.set_subtitle("No identity key configured")
            return
        ok, out = backend.read_peer_id(resolved)
        self._device_id = out.strip() if ok else ""
        self._client_peer_row.set_subtitle(out if ok else f"Unavailable ({out})")

    def _refresh_nm_status(self) -> None:
        if self._current is None:
            return
        con = self._current.nm_connection_name()
        if con != self._status_name:
            self._status_name = con
            self._nm_active = self._cli_active = False
            self._state = ("checking", backend.NOT_CONNECTED, None, None)
            self._nm_status_row.set_subtitle(f"{con}: Checking…")
        self._refresh_overview()
        self._status_poller.request(con)

    def _apply_nm_status(self, con: str, status: str, scope: backend.Scope, since: int | None = None,
                         traffic: tuple[int, int] | None = None) -> None:
        if self._current is None or con != self._current.nm_connection_name():
            return
        if self._connecting == self._current.name:
            return  # the running task owns the state and refreshes it when done
        self._state = (status, scope, since, traffic)
        self._nm_active = status == "active"
        self._cli_active = status.startswith("cli:")
        if self._nm_active or self._cli_active:
            self._failures.pop(self._current.name, None)
        label = "Not added yet. Sync it below, or press Connect on the main page."
        self._nm_status_row.set_subtitle(
            f"{con}: {label if status == 'not-registered' else backend.status_text(status)}"
        )
        self._refresh_overview()
        self._refresh_marks()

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
        if self._join_dialog is not None and self._join_dialog.is_open:
            if prefill_uri:
                self._join_dialog.prefill(prefill_uri)
            return
        self._join_dialog = JoinDialog(
            self._tasks, self._on_joined,
            lambda output: self._show_failure("Could Not Join", output), prefill_uri,
            self._protect_new,
        )
        self._join_dialog.present(self)

    def _on_joined(self, name: str, connect: bool) -> None:
        def show() -> None:
            self._reload_profiles(select_name=name)
            self._show_page("overview")
            self._split.set_show_content(True)

        if not connect:
            # The dialog may be closed by now, and something else being edited.
            self._resolve_unsaved(show)
        elif self._current is not None and self._current.name == name:
            self._connect()

    def _protect_new(self, name: str) -> None:
        if self._current is not None and self._current.name == name:
            self._on_protect()

    def _on_protect(self) -> None:
        self._resolve_unsaved(self._show_protect_dialog)

    def _show_protect_dialog(self) -> None:
        prof = self._current
        assert prof is not None

        # Its file changes: load it again, or the next Save would bring the old key's name back.
        ProtectDialog(self._tasks, prof, lambda: self._reload_profiles(select_name=prof.name)).present(self)

    def _on_new_profile(self) -> None:
        self._resolve_unsaved(self._show_new_profile_dialog)

    def _show_new_profile_dialog(self) -> None:
        dlg = Adw.AlertDialog(
            heading="New Connection",
            body="Enter a short name for it.",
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
                self._toast("This name cannot be used")
                return
            prof = ClientProfile.new_default(name)
            if prof.path.exists():
                self._toast(f"You already have a connection called \u201c{name}\u201d")
                return
            prof.save()
            self._reload_profiles(select_name=name)
            self._split.set_show_content(True)
            self._show_page("config")

        dlg.connect("response", on_resp)
        dlg.present(self)

    def _on_delete_profile(self) -> None:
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
            self._failures.pop(prof.name, None)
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
        try:
            prof.save()
        except (OSError, ValueError) as exc:
            self._toast(f"Not saved: {exc}")
            return False
        self._failures.pop(prof.name, None)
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
        copy_text(f"pqpn authorize {pid.strip()} --name {self._current.name}")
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

    def _connect(self) -> None:
        prof = self._current
        assert prof is not None

        def done(ok: bool, output: str) -> None:
            if ok:
                self._failures.pop(prof.name, None)
            else:
                self._failures[prof.name] = output
            self._refresh_overview()

        self._run_for(prof.name, "Connecting…", lambda: backend.nm_connect(prof), done)

    def _on_nm_toggle(self) -> None:
        prof = self._current
        if prof is None:
            return
        if not (self._nm_active or self._cli_active):
            self._connect()
            return
        con, cli = prof.nm_connection_name(), self._cli_active
        self._run_for(
            prof.name, "Disconnecting…",
            lambda: backend.cli_down(prof.name) if cli else backend.nm_set_active(con, False),
            lambda ok, out: None if ok else self._show_failure("Could Not Disconnect", out),
        )

    def _run_for(self, name: str, label: str, work: Callable[[], tuple], done: Callable[..., None]) -> None:
        """Run a task that changes the state of connection ``name``."""
        if self._tasks.busy:
            self._toast("Another operation is still running")
            return
        self._connecting = name
        self._tasks.run(label, work, done)

    def _on_nm_export(self, _btn: Gtk.Button | None = None) -> None:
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
    def __init__(self, join_uri: str = "", background: bool = False) -> None:
        super().__init__(application_id="org.pqpn.Editor")
        Gtk.Window.set_default_icon_name("org.pqpn.Editor")
        self._join_uri = join_uri
        self._background = background
        # A pqpn:// link clicked while the editor is already open starts a second
        # process that hands the URI to this one through this action.
        action = Gio.SimpleAction.new("join-invite", GLib.VariantType.new("s"))
        action.connect("activate", lambda _a, v: self._join_in_window(v.get_string()))
        self.add_action(action)
        action = Gio.SimpleAction.new("reconnect", GLib.VariantType.new("s"))
        action.connect("activate", lambda _a, v: self._reconnect_in_window(v.get_string()))
        self.add_action(action)
        action = Gio.SimpleAction.new("quit", None)
        action.connect("activate", lambda *_: self.props.active_window and self.props.active_window.quit())
        self.add_action(action)
        for _heading, shortcuts in _SHORTCUTS:
            for _title, keys, name in shortcuts:
                self.set_accels_for_action(name, [keys])

    def _reconnect_in_window(self, name: str) -> None:
        win = self.props.active_window or PqpnGtkWindow(self)
        win.show_again()
        win.reconnect(name)

    def _join_in_window(self, uri: str) -> None:
        win = self.props.active_window or PqpnGtkWindow(self)
        win.show_again()
        win._on_join_invite(uri)

    def do_activate(self) -> None:
        win = self.props.active_window
        if not win:
            win = PqpnGtkWindow(self)
            if self._background:
                self._background = False
                return  # started at login: stay hidden until asked for
        win.show_again()
        if self._join_uri:
            uri = self._join_uri
            self._join_uri = ""
            win._on_join_invite(uri)


def main(argv: list[str] | None = None) -> int:
    raw = list(argv if argv is not None else sys.argv)
    join_uri = ""
    background = False
    cleaned: list[str] = [raw[0]] if raw else ["pqpn-editor"]
    i = 1
    while i < len(raw):
        if raw[i] == "--join-uri" and i + 1 < len(raw):
            join_uri = raw[i + 1]
            i += 2
        elif raw[i] == "--background":
            background = True
            i += 1
        else:
            cleaned.append(raw[i])
            i += 1
    app = PqpnGtkApp(join_uri=join_uri, background=background)
    if background:
        app.register(None)
        if app.get_is_remote():
            return 0  # already running
    if join_uri:
        app.register(None)
        if app.get_is_remote():
            app.activate_action("join-invite", GLib.Variant.new_string(join_uri))
            app.get_dbus_connection().flush_sync(None)
            return 0
    return int(app.run(cleaned))


if __name__ == "__main__":
    raise SystemExit(main())
