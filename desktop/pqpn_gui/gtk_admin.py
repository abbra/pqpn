"""GTK4 / Libadwaita Gateway Administration & Live Statistics pane."""

from __future__ import annotations

import queue
import threading
from typing import Any, Callable

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gdk, GdkPixbuf, GLib, Gtk  # noqa: E402

from .backend import ClientProfile, failure_advice, launch_screenshare, screenshare_cmd  # noqa: E402
from .mgmt_client import (  # noqa: E402
    CONFIRM_DENY,
    CONFIRM_KICK,
    CONFIRM_KICK_SCREENSHARE,
    CONFIRM_REVOKE_PEER,
    CONFIRM_REVOKE_INVITE,
    CONFIRM_REVOKE_TOKEN,
    CONFIRM_SUSPEND,
    MgmtBridge,
    MgmtCancelled,
    MgmtError,
    StatsHistory,
    build_invite_uri,
    confirm_approve,
    enrollment_rows,
    format_bytes,
    format_rate,
    format_uptime,
    history_rows,
    invite_qr_svg,
    token_mint_params,
    invite_detail,
    peer_rows,
    screenshare_host_rows,
    screenshare_session_rows,
    token_rows,
    short_hex,
    revoke_result,
    session_rows,
    suspend_result,
)

_POLL_INTERVALS: list[tuple[str, int | None]] = [
    ("1s", 1),
    ("2s", 2),
    ("5s", 5),
    ("Paused", None),
]

_CSS = b"""
.pqpn-role-pill {
    padding: 4px 10px;
    border-radius: 999px;
    font-weight: 700;
    font-size: 12px;
}
.pqpn-role-admin {
    background-color: alpha(#2ec27e, 0.20);
    color: #26a269;
}
.pqpn-role-observer {
    background-color: alpha(#e5a50a, 0.22);
    color: #c64600;
}
.pqpn-role-disconnected {
    background-color: alpha(@window_fg_color, 0.10);
    color: alpha(@window_fg_color, 0.70);
}
.pqpn-stat-card {
    padding: 10px 12px;
    border-radius: 10px;
    background-color: @card_bg_color;
    border: 1px solid alpha(@window_fg_color, 0.10);
}
.pqpn-stat-value {
    font-size: 18px;
    font-weight: 700;
}
.pqpn-mono {
    font-family: monospace;
}
"""


def _ensure_css() -> None:
    display = Gdk.Display.get_default()
    if display is None:
        return
    if getattr(display, "_pqpn_admin_css_installed", False):
        return
    provider = Gtk.CssProvider()
    provider.load_from_data(_CSS)
    Gtk.StyleContext.add_provider_for_display(
        display, provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
    )
    setattr(display, "_pqpn_admin_css_installed", True)


class GtkTrafficChart(Gtk.DrawingArea):
    """Cairo rolling dual-series RX/TX throughput chart."""

    def __init__(self) -> None:
        super().__init__()
        self._history: StatsHistory | None = None
        self.set_content_height(190)
        self.set_hexpand(True)
        self.set_draw_func(self._on_draw)

    def set_history(self, history: StatsHistory) -> None:
        self._history = history
        self.queue_draw()

    def _on_draw(
        self,
        _area: Gtk.DrawingArea,
        cr: Any,
        width: int,
        height: int,
    ) -> None:
        if width <= 16 or height <= 16:
            return
        samples = list(self._history.samples) if self._history is not None else []
        pad_left = 10.0
        pad_right = 10.0
        pad_top = 30.0
        pad_bottom = 12.0
        plot_w = max(10.0, width - pad_left - pad_right)
        plot_h = max(10.0, height - pad_top - pad_bottom)

        # Subtle background frame
        cr.set_source_rgba(0.5, 0.5, 0.5, 0.08)
        cr.rectangle(0, 0, width, height)
        cr.fill()

        # Horizontal gridlines
        cr.set_line_width(1.0)
        for i in range(5):
            y = pad_top + (plot_h * i) / 4.0
            cr.set_source_rgba(0.5, 0.5, 0.5, 0.20)
            cr.move_to(pad_left, y)
            cr.line_to(pad_left + plot_w, y)
            cr.stroke()

        peak = max(
            [1024.0, *(max(s.rx_bps, s.tx_bps) for s in samples)],
        )
        last_rx = samples[-1].rx_bps if samples else 0.0
        last_tx = samples[-1].tx_bps if samples else 0.0

        # Legend
        cr.select_font_face("sans-serif", 0, 0)
        cr.set_font_size(11.5)
        cr.set_source_rgba(0.18, 0.58, 0.90, 1.0)
        cr.move_to(pad_left + 2, 18)
        cr.show_text(f"RX {format_rate(last_rx)}")

        cr.set_source_rgba(0.92, 0.48, 0.14, 1.0)
        cr.move_to(pad_left + 135, 18)
        cr.show_text(f"TX {format_rate(last_tx)}")

        cr.set_source_rgba(0.55, 0.55, 0.55, 0.95)
        peak_text = f"Peak: {format_rate(peak)}"
        ext = cr.text_extents(peak_text)
        cr.move_to(max(pad_left + 270, width - pad_right - ext.width), 18)
        cr.show_text(peak_text)

        if len(samples) < 2:
            cr.set_source_rgba(0.55, 0.55, 0.55, 0.85)
            cr.move_to(pad_left + 4, pad_top + plot_h * 0.52)
            cr.show_text(
                "Waiting for samples…" if not samples else "Collecting second sample for rate…"
            )
            return

        n = len(samples)

        def draw_series(vals: list[float], r: float, g: float, b: float) -> None:
            pts = [
                (
                    pad_left + (plot_w * idx) / (n - 1),
                    pad_top + plot_h * (1.0 - min(1.0, max(0.0, v / peak))),
                )
                for idx, v in enumerate(vals)
            ]
            # Fill
            cr.move_to(pts[0][0], pad_top + plot_h)
            for x, y in pts:
                cr.line_to(x, y)
            cr.line_to(pts[-1][0], pad_top + plot_h)
            cr.close_path()
            cr.set_source_rgba(r, g, b, 0.16)
            cr.fill()

            # Stroke
            cr.move_to(pts[0][0], pts[0][1])
            for x, y in pts[1:]:
                cr.line_to(x, y)
            cr.set_source_rgba(r, g, b, 0.95)
            cr.set_line_width(2.0)
            cr.stroke()

        draw_series([s.rx_bps for s in samples], 0.18, 0.58, 0.90)
        draw_series([s.tx_bps for s in samples], 0.92, 0.48, 0.14)


class GtkAdminPane(Gtk.Box):
    """Live gateway administration and observability pane for `pqpn-editor`."""

    def __init__(self, toast_cb: Callable[[str], None] | None = None) -> None:
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        _ensure_css()
        self._toast_cb = toast_cb or (lambda _msg: None)
        self._profile: ClientProfile | None = None
        self._bridge: MgmtBridge | None = None
        self._history = StatsHistory(maxlen=60)
        self._poll_source: int | None = None
        self._busy = False
        self._conn_gen = 0
        self._role: str | None = None
        self._snapshot: dict[str, Any] = {}
        self._session_rates: dict[str, tuple[float, float]] = {}

        # ── Top control bar ──────────────────────────────────────────────
        ctrl = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        ctrl.set_margin_top(10)
        ctrl.set_margin_bottom(8)
        ctrl.set_margin_start(12)
        ctrl.set_margin_end(12)

        self._connect_btn = Gtk.Button(label="Connect")
        self._connect_btn.add_css_class("suggested-action")
        self._connect_btn.connect("clicked", self._on_toggle_connect)
        ctrl.append(self._connect_btn)

        self._refresh_btn = Gtk.Button(icon_name="view-refresh-symbolic", tooltip_text="Refresh now")
        self._refresh_btn.set_sensitive(False)
        self._refresh_btn.connect("clicked", lambda *_: self._trigger_poll())
        ctrl.append(self._refresh_btn)

        self._interval_drop = Gtk.DropDown.new_from_strings([label for label, _ in _POLL_INTERVALS])
        self._interval_drop.set_selected(1)  # 2s default
        self._interval_drop.set_tooltip_text("Auto-refresh interval")
        self._interval_drop.connect("notify::selected", self._on_interval_changed)
        ctrl.append(self._interval_drop)

        self._gw_label = Gtk.Label(label="No profile selected", xalign=0)
        self._gw_label.set_hexpand(True)
        self._gw_label.add_css_class("dim-label")
        self._gw_label.add_css_class("pqpn-mono")
        ctrl.append(self._gw_label)

        self._role_pill = Gtk.Label(label="Disconnected")
        self._role_pill.add_css_class("pqpn-role-pill")
        self._role_pill.add_css_class("pqpn-role-disconnected")
        ctrl.append(self._role_pill)
        self.append(ctrl)

        # ── Error banner ─────────────────────────────────────────────────
        self._banner = Adw.Banner()
        self._banner.set_revealed(False)
        self.append(self._banner)

        # ── Sub-navigation ───────────────────────────────────────────────
        self._stack = Gtk.Stack()
        self._stack.set_transition_type(Gtk.StackTransitionType.CROSSFADE)
        self._stack.set_vexpand(True)

        switcher = Gtk.StackSwitcher()
        switcher.set_stack(self._stack)
        switcher.set_halign(Gtk.Align.CENTER)
        switcher.set_margin_bottom(6)
        self.append(switcher)
        self.append(self._stack)

        self._stack.add_titled(self._build_overview_page(), "overview", "Overview & Stats")
        self._stack.add_titled(self._build_sessions_page(), "sessions", "Sessions")
        self._stack.add_titled(self._build_peers_page(), "peers", "Peers & Routes")
        self._stack.add_titled(self._build_tokens_page(), "tokens", "Browser Tokens")
        self._stack.add_titled(self._build_invites_page(), "invites", "Invites")
        self._stack.add_titled(self._build_screenshare_page(), "screenshare", "Screenshare")

    def _build_overview_page(self) -> Gtk.Widget:
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        box.set_margin_top(8)
        box.set_margin_bottom(12)
        box.set_margin_start(12)
        box.set_margin_end(12)

        grid = Gtk.Grid(column_spacing=10, row_spacing=10, column_homogeneous=True)
        self._stat_labels: dict[str, tuple[Gtk.Label, Gtk.Label]] = {}
        cards = [
            ("sessions", "Active Sessions"),
            ("leases", "IP Pool Leases"),
            ("uptime", "Uptime"),
            ("rate", "Live RX / TX"),
            ("totals", "Total RX / TX"),
            ("health", "Drops / Handshakes"),
        ]
        for idx, (key, title) in enumerate(cards):
            card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
            card.add_css_class("pqpn-stat-card")
            t_lbl = Gtk.Label(label=title, xalign=0)
            t_lbl.add_css_class("dim-label")
            t_lbl.add_css_class("caption")
            v_lbl = Gtk.Label(label="—", xalign=0)
            v_lbl.add_css_class("pqpn-stat-value")
            sub_lbl = Gtk.Label(label="", xalign=0)
            sub_lbl.add_css_class("dim-label")
            sub_lbl.add_css_class("caption")
            card.append(t_lbl)
            card.append(v_lbl)
            card.append(sub_lbl)
            grid.attach(card, idx % 3, idx // 3, 1, 1)
            self._stat_labels[key] = (v_lbl, sub_lbl)
        box.append(grid)

        chart_frame = Gtk.Frame(label="Gateway Throughput")
        self._chart = GtkTrafficChart()
        chart_frame.set_child(self._chart)
        box.append(chart_frame)

        self._cfg_group = Adw.PreferencesGroup(title="Gateway Configuration")
        self._cfg_rows: dict[str, Adw.ActionRow] = {}
        for key, title in (
            ("peer_id", "Gateway PeerId"),
            ("version", "Version"),
            ("mtu", "MTU"),
            ("subnet", "IPv4 Subnet"),
            ("ipv6_subnet", "IPv6 Prefix"),
            ("pushed_routes", "Pushed Routes"),
            ("dns_servers", "DNS Servers"),
            ("dead_peer_timeout_secs", "Dead Peer Timeout"),
            ("flags", "Features"),
        ):
            row = Adw.ActionRow(title=title, subtitle="—")
            row.set_subtitle_selectable(True)
            self._cfg_group.add(row)
            self._cfg_rows[key] = row
        box.append(self._cfg_group)

        scroll = Gtk.ScrolledWindow(vexpand=True)
        scroll.set_child(box)
        return scroll

    def _build_sessions_page(self) -> Gtk.Widget:
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        box.set_margin_top(8)
        box.set_margin_bottom(12)
        box.set_margin_start(12)
        box.set_margin_end(12)

        self._session_filter = Gtk.SearchEntry(placeholder_text="Filter by Session ID, PeerId, or IP…")
        self._session_filter.connect("search-changed", lambda *_: self._render_sessions())
        box.append(self._session_filter)

        self._sessions_list = Gtk.ListBox()
        self._sessions_list.set_selection_mode(Gtk.SelectionMode.NONE)
        self._sessions_list.add_css_class("boxed-list")
        scroll = Gtk.ScrolledWindow(vexpand=True)
        scroll.set_child(self._sessions_list)
        box.append(scroll)
        return box

    def _build_peers_page(self) -> Gtk.Widget:
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        box.set_margin_top(8)
        box.set_margin_bottom(12)
        box.set_margin_start(12)
        box.set_margin_end(12)

        self._peers_mode_row = Adw.ActionRow(title="Allowlist Mode", subtitle="—")
        mode_group = Adw.PreferencesGroup()
        mode_group.add(self._peers_mode_row)
        box.append(mode_group)

        add_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self._add_peer_entry = Gtk.Entry(placeholder_text="64-hex PeerId to authorize…")
        self._add_peer_entry.set_hexpand(True)
        self._add_peer_btn = Gtk.Button(label="Add Peer")
        self._add_peer_btn.add_css_class("suggested-action")
        self._add_peer_btn.set_sensitive(False)
        self._add_peer_btn.connect("clicked", self._on_add_peer)
        add_box.append(self._add_peer_entry)
        add_box.append(self._add_peer_btn)
        box.append(add_box)

        self._peers_list = Gtk.ListBox()
        self._peers_list.set_selection_mode(Gtk.SelectionMode.NONE)
        self._peers_list.add_css_class("boxed-list")
        scroll = Gtk.ScrolledWindow(vexpand=True)
        scroll.set_child(self._peers_list)
        box.append(scroll)
        return box

    def _build_tokens_page(self) -> Gtk.Widget:
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        box.set_margin_top(8)
        box.set_margin_bottom(12)
        box.set_margin_start(12)
        box.set_margin_end(12)

        top = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self._tokens_status_lbl = Gtk.Label(label="Browser proxy: —", xalign=0)
        self._tokens_status_lbl.set_hexpand(True)
        self._mint_token_btn = Gtk.Button(label="Mint Token")
        self._mint_token_btn.add_css_class("suggested-action")
        self._mint_token_btn.set_sensitive(False)
        self._mint_token_btn.connect("clicked", self._on_mint_token)
        top.append(self._tokens_status_lbl)
        top.append(self._mint_token_btn)
        box.append(top)

        mint_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self._token_label_entry = Gtk.Entry(placeholder_text="Label (e.g. CI runner)")
        self._token_label_entry.set_hexpand(True)
        self._token_ttl_spin = Gtk.SpinButton.new_with_range(0, 525600, 60)
        self._token_ttl_spin.set_tooltip_text("Token lifetime in minutes; 0 never expires")
        mint_row.append(self._token_label_entry)
        mint_row.append(Gtk.Label(label="Expires after (min, 0 = never):"))
        mint_row.append(self._token_ttl_spin)
        box.append(mint_row)

        self._tokens_list = Gtk.ListBox()
        self._tokens_list.set_selection_mode(Gtk.SelectionMode.NONE)
        self._tokens_list.add_css_class("boxed-list")
        scroll = Gtk.ScrolledWindow(vexpand=True)
        scroll.set_child(self._tokens_list)
        box.append(scroll)
        return box

    def _build_invites_page(self) -> Gtk.Widget:
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        box.set_margin_top(8)
        box.set_margin_bottom(12)
        box.set_margin_start(12)
        box.set_margin_end(12)

        self._invites_status_lbl = Gtk.Label(label="Invites: —", xalign=0)
        box.append(self._invites_status_lbl)

        create_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self._invite_label_entry = Gtk.Entry(placeholder_text="Device label (e.g. laptop)")
        self._invite_label_entry.set_text("device")
        self._invite_label_entry.set_hexpand(True)
        self._invite_ttl_spin = Gtk.SpinButton.new_with_range(1, 43200, 10)
        self._invite_ttl_spin.set_value(60)
        self._invite_ttl_spin.set_tooltip_text("Invite TTL in minutes")
        self._create_invite_btn = Gtk.Button(label="Create Invite")
        self._create_invite_btn.add_css_class("suggested-action")
        self._create_invite_btn.set_sensitive(False)
        self._create_invite_btn.connect("clicked", self._on_create_invite)
        create_row.append(self._invite_label_entry)
        create_row.append(Gtk.Label(label="TTL (min):"))
        create_row.append(self._invite_ttl_spin)
        create_row.append(self._create_invite_btn)
        box.append(create_row)

        lists = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        self._pending_box, self._pending_list = self._headed_list("Waiting for Approval")
        invites_box, self._invites_list = self._headed_list("Pending Invites")
        self._history_box, self._history_list = self._headed_list("History")
        for part in (self._pending_box, invites_box, self._history_box):
            lists.append(part)
        self._history_shown: list[dict[str, str]] | None = None
        scroll = Gtk.ScrolledWindow(vexpand=True)
        scroll.set_child(lists)
        box.append(scroll)
        return box

    def _build_screenshare_page(self) -> Gtk.Widget:
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        box.set_margin_top(8)
        box.set_margin_bottom(12)
        box.set_margin_start(12)
        box.set_margin_end(12)

        self._screenshare_status_lbl = Gtk.Label(label="Screenshare: —", xalign=0)
        box.append(self._screenshare_status_lbl)

        lists = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        hosts_box, self._screenshare_hosts_list = self._headed_list("Registered Hosts")
        sessions_box, self._screenshare_sessions_list = self._headed_list("Active & Detached Sessions")
        lists.append(hosts_box)
        lists.append(sessions_box)
        scroll = Gtk.ScrolledWindow(vexpand=True)
        scroll.set_child(lists)
        box.append(scroll)
        return box

    @staticmethod
    def _headed_list(title: str) -> tuple[Gtk.Box, Gtk.ListBox]:
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        heading = Gtk.Label(label=title, xalign=0)
        heading.add_css_class("heading")
        rows = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE)
        rows.add_css_class("boxed-list")
        box.append(heading)
        box.append(rows)
        return box, rows

    def set_profile(self, profile: ClientProfile | None) -> None:
        """Bind the pane to `profile`, disconnecting any previous gateway session."""
        if self._profile is not None and profile is not None and self._profile.path == profile.path:
            self._profile = profile
            self._gw_label.set_text(
                f"{profile.name} ({profile.server or 'unconfigured'})"
            )
            return
        self._disconnect()
        self._set_error("")
        self._profile = profile
        if profile is None:
            self._gw_label.set_text("No profile selected")
        else:
            self._gw_label.set_text(
                f"{profile.name} ({profile.server or 'unconfigured'})"
            )

    def shutdown(self) -> None:
        """Stop timers and close any open management bridge."""
        self._disconnect()

    def _set_role(self, role: str | None) -> None:
        self._role = role
        for cls in ("pqpn-role-admin", "pqpn-role-observer", "pqpn-role-disconnected"):
            self._role_pill.remove_css_class(cls)
        if role == "admin":
            self._role_pill.set_text("Admin")
            self._role_pill.add_css_class("pqpn-role-admin")
        elif role == "member":
            self._role_pill.set_text("Member (invites only)")
            self._role_pill.add_css_class("pqpn-role-observer")
        elif role == "observer":
            self._role_pill.set_text("Observer (read-only)")
            self._role_pill.add_css_class("pqpn-role-observer")
        else:
            self._role_pill.set_text("Disconnected")
            self._role_pill.add_css_class("pqpn-role-disconnected")

    def _apply_member_view(self) -> None:
        """A member sees only the invite page, with the 24-hour lifetime cap."""
        member = self._role == "member"
        for name in ("overview", "sessions", "peers", "tokens", "screenshare"):
            self._stack.get_page(self._stack.get_child_by_name(name)).set_visible(not member)
        if member:
            self._stack.set_visible_child_name("invites")
        self._invite_ttl_spin.set_range(1, 1440 if member else 43200)

    def _set_error(self, msg: str) -> None:
        if msg:
            self._banner.set_title(msg)
            self._banner.set_revealed(True)
        else:
            self._banner.set_revealed(False)

    def _on_toggle_connect(self, _btn: Gtk.Button) -> None:
        if self._bridge is not None and self._bridge.is_connected:
            self._disconnect()
            return
        if self._profile is None:
            self._set_error("Select a saved client profile first.")
            return
        if not self._profile.path.is_file():
            self._set_error("Save the profile before connecting to its gateway.")
            return
        self._set_error("")
        self._history.reset()
        self._conn_gen += 1
        gen = self._conn_gen
        self._connect_btn.set_sensitive(False)
        self._connect_btn.set_label("Connecting…")
        profile = self._profile

        def worker() -> None:
            bridge = MgmtBridge(profile, prompter=self._ask_secret)
            try:
                bridge.connect()
                snap = bridge.poll_snapshot()
            except Exception as exc:
                bridge.close()
                err = "" if isinstance(exc, MgmtCancelled) else failure_advice(str(exc)) or str(exc)
                GLib.idle_add(self._on_connect_failed, gen, err)
                return
            GLib.idle_add(self._on_connected, gen, bridge, snap)

        threading.Thread(target=worker, daemon=True).start()

    def _ask_secret(self, prompt: str) -> str | None:
        """Ask for what opens a protected key; called in a worker thread."""
        answer: queue.Queue[str | None] = queue.Queue()
        GLib.idle_add(self._show_secret_dialog, prompt, answer)
        return answer.get()

    def _show_secret_dialog(self, prompt: str, answer: queue.Queue[str | None]) -> bool:
        name = self._profile.name if self._profile else "This connection"
        dlg = Adw.AlertDialog(
            heading="Open the Key", body=f"\u201c{name}\u201d uses a protected key. Enter what opens it."
        )
        entry = Gtk.PasswordEntry(show_peek_icon=True, activates_default=True)
        entry.set_property("placeholder-text", prompt)
        dlg.set_extra_child(entry)
        dlg.add_response("cancel", "Cancel")
        dlg.add_response("open", "Open")
        dlg.set_response_appearance("open", Adw.ResponseAppearance.SUGGESTED)
        dlg.set_response_enabled("open", False)
        dlg.set_default_response("open")
        dlg.set_close_response("cancel")
        dlg.set_focus(entry)
        entry.connect("changed", lambda e: dlg.set_response_enabled("open", bool(e.get_text())))
        dlg.connect("response", lambda _d, resp: answer.put(entry.get_text() if resp == "open" else None))
        dlg.present(self.get_root())
        return False

    def _on_connect_failed(self, gen: int, err: str) -> bool:
        if gen != self._conn_gen:
            return False
        self._connect_btn.set_sensitive(True)
        self._connect_btn.set_label("Connect")
        self._set_role(None)
        self._set_error(err)
        return False

    def _on_connected(self, gen: int, bridge: MgmtBridge, snap: dict[str, Any]) -> bool:
        if gen != self._conn_gen:
            bridge.close()
            return False
        self._bridge = bridge
        self._connect_btn.set_sensitive(True)
        self._connect_btn.set_label("Disconnect")
        self._connect_btn.remove_css_class("suggested-action")
        self._connect_btn.add_css_class("destructive-action")
        self._refresh_btn.set_sensitive(True)
        self.apply_snapshot(snap)
        self._reschedule_timer()
        return False

    def _disconnect(self) -> None:
        self._conn_gen += 1
        self._busy = False
        if self._poll_source is not None:
            GLib.source_remove(self._poll_source)
            self._poll_source = None
        if self._bridge is not None:
            self._bridge.close()
            self._bridge = None
        self._history.reset()
        self._snapshot = {}
        self._session_rates = {}
        self._set_role(None)
        self._apply_member_view()
        self._connect_btn.set_sensitive(True)
        self._connect_btn.set_label("Connect")
        self._connect_btn.remove_css_class("destructive-action")
        self._connect_btn.add_css_class("suggested-action")
        self._refresh_btn.set_sensitive(False)
        self._add_peer_btn.set_sensitive(False)
        self._mint_token_btn.set_sensitive(False)
        self._create_invite_btn.set_sensitive(False)
        for v_lbl, s_lbl in self._stat_labels.values():
            v_lbl.set_text("—")
            s_lbl.set_text("")
        for row in self._cfg_rows.values():
            row.set_subtitle("—")
        self._render_sessions()
        self._render_peers()
        self._render_tokens()
        self._render_invites()
        self._render_screenshare()
        self._chart.set_history(self._history)

    def _on_interval_changed(self, _drop: Gtk.DropDown, _pspec: Any) -> None:
        if self._bridge is not None and self._bridge.is_connected:
            self._reschedule_timer()

    def _reschedule_timer(self) -> None:
        if self._poll_source is not None:
            GLib.source_remove(self._poll_source)
            self._poll_source = None
        idx = self._interval_drop.get_selected()
        if 0 <= idx < len(_POLL_INTERVALS):
            secs = _POLL_INTERVALS[idx][1]
            if secs is not None:
                self._poll_source = GLib.timeout_add_seconds(secs, self._on_poll_timer)

    def _on_poll_timer(self) -> bool:
        self._trigger_poll()
        return True

    def _trigger_poll(self) -> None:
        if self._busy or self._bridge is None or not self._bridge.is_connected:
            return
        self._busy = True
        bridge = self._bridge
        gen = self._conn_gen

        def worker() -> None:
            try:
                snap = bridge.poll_snapshot()
            except Exception as exc:
                GLib.idle_add(self._on_poll_error, gen, str(exc))
                return
            GLib.idle_add(self._on_poll_ok, gen, snap)

        threading.Thread(target=worker, daemon=True).start()

    def _on_poll_ok(self, gen: int, snap: dict[str, Any]) -> bool:
        if gen != self._conn_gen:
            return False
        self._busy = False
        self._set_error("")
        self.apply_snapshot(snap)
        return False

    def _on_poll_error(self, gen: int, err: str) -> bool:
        if gen != self._conn_gen:
            return False
        self._busy = False
        self._set_error(err)
        if self._bridge is None or not self._bridge.is_connected:
            self._disconnect()
        return False

    def apply_snapshot(self, snap: dict[str, Any]) -> None:
        """Update all widgets and charts from a `poll_snapshot()` dictionary."""
        self._snapshot = snap
        info = snap.get("info") or {}
        stats = snap.get("stats") or {}
        router = snap.get("router") or {}
        sessions = snap.get("sessions") or []

        sample, rates = self._history.record(stats, sessions)
        self._session_rates = rates
        self._set_role(info.get("role"))
        self._apply_member_view()
        self._chart.set_history(self._history)

        cap = sample.pool_capacity
        pct = f" ({(sample.active_leases * 100) // cap}%)" if cap > 0 else ""
        self._stat_labels["sessions"][0].set_text(str(sample.active_sessions))
        self._stat_labels["sessions"][1].set_text(
            f"{int(stats.get('active_tcp_streams', 0) or 0)} TCP streams"
        )
        self._stat_labels["leases"][0].set_text(
            f"{sample.active_leases} / {cap}" if cap > 0 else str(sample.active_leases)
        )
        self._stat_labels["leases"][1].set_text(f"Pool usage{pct}" if cap > 0 else "Active leases")
        self._stat_labels["uptime"][0].set_text(format_uptime(int(info.get("uptime_secs", 0) or 0)))
        self._stat_labels["uptime"][1].set_text(f"v{info.get('version', '-')}")
        self._stat_labels["rate"][0].set_text(f"↓ {format_rate(sample.rx_bps)}")
        self._stat_labels["rate"][1].set_text(f"↑ {format_rate(sample.tx_bps)}")
        self._stat_labels["totals"][0].set_text(f"↓ {format_bytes(sample.rx_bytes)}")
        self._stat_labels["totals"][1].set_text(f"↑ {format_bytes(sample.tx_bytes)}")
        self._stat_labels["health"][0].set_text(f"{sample.dropped_packets} drops")
        self._stat_labels["health"][1].set_text(
            f"{int(stats.get('handshakes_ok', 0) or 0)} ok / "
            f"{int(stats.get('handshakes_failed', 0) or 0)} fail"
        )

        self._cfg_rows["peer_id"].set_subtitle(str(info.get("peer_id", "—")))
        self._cfg_rows["version"].set_subtitle(str(info.get("version", "—")))
        self._cfg_rows["mtu"].set_subtitle(str(info.get("mtu", "—")))
        self._cfg_rows["subnet"].set_subtitle(str(router.get("subnet") or info.get("subnet") or "—"))
        self._cfg_rows["ipv6_subnet"].set_subtitle(
            str(router.get("ipv6_subnet") or info.get("ipv6_subnet") or "disabled")
        )
        self._cfg_rows["pushed_routes"].set_subtitle(
            ", ".join(info.get("pushed_routes") or []) or "none"
        )
        self._cfg_rows["dns_servers"].set_subtitle(
            ", ".join(info.get("dns_servers") or []) or "none"
        )
        self._cfg_rows["dead_peer_timeout_secs"].set_subtitle(
            f"{info.get('dead_peer_timeout_secs', '—')}s"
        )
        ss_state = snap.get("screenshare") or {}
        flags = [
            f"Browser Proxy: {'on' if info.get('browser_proxy_enabled') else 'off'}",
            f"PROXY Protocol: {'on' if info.get('proxy_protocol') else 'off'}",
            f"kuipa Relay: {'on' if info.get('kuipa_relay_enabled') else 'off'}",
            f"Join: {'on' if info.get('join_enabled') else 'off'}",
            f"Screenshare: {'on' if ss_state.get('enabled') else 'off'}",
        ]
        self._cfg_rows["flags"].set_subtitle(" · ".join(flags))

        self._render_sessions()
        self._render_peers()
        self._render_tokens()
        self._render_invites()
        self._render_screenshare()

    @staticmethod
    def _clear_list_box(lb: Gtk.ListBox) -> None:
        while (child := lb.get_first_child()) is not None:
            lb.remove(child)

    def _render_sessions(self) -> None:
        self._clear_list_box(self._sessions_list)
        rows = session_rows(
            self._snapshot.get("sessions") or [], self._session_filter.get_text(), self._session_rates
        )
        if not rows:
            self._sessions_list.append(Adw.ActionRow(title="No matching active sessions"))
            return

        for item in rows:
            row = Adw.ActionRow(
                title=GLib.markup_escape_text(item["title"]),
                subtitle=GLib.markup_escape_text(item["detail"]),
            )
            row.set_subtitle_selectable(True)
            if self._role == "admin":
                row.add_suffix(self._suspend_button(item["peer_id"], suspended=False))
                kick_btn = Gtk.Button(label="Kick", valign=Gtk.Align.CENTER)
                kick_btn.add_css_class("destructive-action")
                kick_btn.connect("clicked", lambda _b, sid=item["session_id"]: self._on_kick(sid))
                row.add_suffix(kick_btn)
            self._sessions_list.append(row)

    def _render_peers(self) -> None:
        self._clear_list_box(self._peers_list)
        p = self._snapshot.get("peers") or {}
        mode = str(p.get("mode", "—"))
        self._peers_mode_row.set_subtitle(mode)
        is_admin = self._role == "admin"
        self._add_peer_btn.set_sensitive(is_admin and mode == "dynamic")

        peers = peer_rows(p)
        if not peers:
            self._peers_list.append(Adw.ActionRow(title="No peers in allowlist"))
            return

        for peer in peers:
            peer_id = peer["peer_id"]
            row = Adw.ActionRow(
                title=GLib.markup_escape_text(peer["title"] or peer_id),
                subtitle=GLib.markup_escape_text(
                    f"{peer_id}\n{peer['detail']}" if peer["title"] else peer["detail"]
                ),
            )
            row.set_title_selectable(True)
            row.set_subtitle_selectable(True)
            if is_admin and not peer["revoked"]:
                row.add_suffix(self._suspend_button(peer_id, peer["suspended"]))
                rm_btn = Gtk.Button(label="Revoke", valign=Gtk.Align.CENTER)
                rm_btn.add_css_class("destructive-action")
                rm_btn.connect("clicked", lambda _b, pid=peer_id: self._on_revoke_peer(pid))
                row.add_suffix(rm_btn)
            self._peers_list.append(row)

    def _render_tokens(self) -> None:
        self._clear_list_box(self._tokens_list)
        t = self._snapshot.get("tokens") or {}
        enabled = bool(t.get("enabled", False))
        count = int(t.get("count", 0) or 0)
        self._tokens_status_lbl.set_text(
            f"Browser proxy: {'enabled' if enabled else 'disabled'} ({count} token(s))"
        )
        self._mint_token_btn.set_sensitive(self._role == "admin" and enabled)
        rows = token_rows(t)
        if not rows:
            self._tokens_list.append(Adw.ActionRow(title="No browser-proxy tokens registered"))
            return
        for tok in rows:
            digest = tok["digest"]
            row = Adw.ActionRow(
                title=GLib.markup_escape_text(tok["title"]), subtitle=GLib.markup_escape_text(tok["detail"])
            )
            row.set_subtitle_selectable(True)
            if self._role == "admin":
                rev_btn = Gtk.Button(label="Revoke", valign=Gtk.Align.CENTER)
                rev_btn.add_css_class("destructive-action")
                rev_btn.connect("clicked", lambda _b, d=digest: self._on_revoke_token(d))
                row.add_suffix(rev_btn)
            self._tokens_list.append(row)

    def _run_admin_rpc(
        self,
        method: str,
        params: dict[str, str] | None = None,
        on_result: Callable[[Any], None] | None = None,
    ) -> None:
        if self._bridge is None or not self._bridge.is_connected:
            return
        bridge = self._bridge
        gen = self._conn_gen

        def worker() -> None:
            try:
                res = bridge.rpc(method, params)
                snap = bridge.poll_snapshot()
            except Exception as exc:
                GLib.idle_add(self._set_error_idle, gen, str(exc))
                return
            GLib.idle_add(self._after_admin_rpc, gen, snap, res, on_result)

        threading.Thread(target=worker, daemon=True).start()

    def _set_error_idle(self, gen: int, msg: str) -> bool:
        if gen == self._conn_gen:
            self._set_error(msg)
        return False

    def _after_admin_rpc(
        self,
        gen: int,
        snap: dict[str, Any],
        res: Any,
        on_result: Callable[[Any], None] | None,
    ) -> bool:
        if gen != self._conn_gen:
            return False
        self._set_error("")
        self.apply_snapshot(snap)
        if on_result is not None:
            on_result(res)
        return False

    def _confirm(
        self,
        text: tuple[str, str, str],
        action: Callable[[], object],
        appearance: Adw.ResponseAppearance = Adw.ResponseAppearance.DESTRUCTIVE,
    ) -> None:
        heading, body, label = text
        dlg = Adw.AlertDialog(heading=heading, body=body)
        dlg.add_response("cancel", "Cancel")
        dlg.add_response("go", label)
        dlg.set_response_appearance("go", appearance)
        dlg.set_default_response("cancel")
        dlg.set_close_response("cancel")
        dlg.connect("response", lambda _d, resp: action() if resp == "go" else None)
        dlg.present(self)

    def _on_kick(self, session_id: str) -> None:
        self._confirm(CONFIRM_KICK, lambda: self._run_admin_rpc(
            "sessions.kick",
            {"session_id": session_id},
            lambda res: self._toast_cb(f"Kicked {res.get('kicked', 0)} session(s)"),
        ))

    def _on_add_peer(self, _btn: Gtk.Button) -> None:
        peer_id = self._add_peer_entry.get_text().strip()
        if not peer_id:
            return
        self._run_admin_rpc(
            "peers.add",
            {"peer_id": peer_id},
            lambda _res: (
                self._add_peer_entry.set_text(""),
                self._toast_cb(f"Added peer {short_hex(peer_id)}"),
            ),
        )

    def _on_revoke_peer(self, peer_id: str) -> None:
        self._confirm(CONFIRM_REVOKE_PEER, lambda: self._run_admin_rpc(
            "peers.revoke",
            {"peer_id": peer_id},
            lambda res: self._toast_cb(revoke_result(res)),
        ))

    def _suspend_button(self, peer_id: str, suspended: bool) -> Gtk.Button:
        button = Gtk.Button(label="Resume" if suspended else "Suspend", valign=Gtk.Align.CENTER)
        button.connect("clicked", lambda _b: self._on_suspend(peer_id, not suspended))
        return button

    def _on_suspend(self, peer_id: str, suspend: bool) -> None:
        def run() -> None:
            self._run_admin_rpc(
                "peers.suspend" if suspend else "peers.resume",
                {"peer_id": peer_id},
                lambda res: self._toast_cb(suspend_result(res)),
            )

        if suspend:
            self._confirm(CONFIRM_SUSPEND, run)
        else:
            run()

    def _on_mint_token(self, _btn: Gtk.Button) -> None:
        params = token_mint_params(
            self._token_label_entry.get_text(), int(self._token_ttl_spin.get_value())
        )
        self._run_admin_rpc("browser_tokens.create", params, self._show_minted_token)

    def _show_minted_token(self, res: dict[str, Any]) -> None:
        token = str(res.get("token", ""))
        digest = str(res.get("digest", ""))
        root = self.get_root()
        dlg = Adw.AlertDialog(
            heading="One-Time Browser Proxy Token",
            body=f"Token:\n{token}\n\nDigest:\nsha256:{digest}",
        )
        dlg.add_response("copy", "Copy Token")
        dlg.add_response("close", "Close")
        dlg.set_response_appearance("copy", Adw.ResponseAppearance.SUGGESTED)

        def on_resp(_d: Adw.AlertDialog, resp: str) -> None:
            if resp == "copy":
                display = Gdk.Display.get_default()
                if display is not None:
                    display.get_clipboard().set(token)
                self._toast_cb("Copied browser-proxy token to clipboard")

        dlg.connect("response", on_resp)
        if isinstance(root, Gtk.Window):
            dlg.present(root)

    def _on_revoke_token(self, digest: str) -> None:
        self._confirm(CONFIRM_REVOKE_TOKEN, lambda: self._run_admin_rpc(
            "browser_tokens.revoke",
            {"digest": digest},
            lambda _res: self._toast_cb(f"Revoked token sha256:{short_hex(digest)}"),
        ))

    def _render_joining(self) -> None:
        """Devices waiting for approval, and what happened to invites."""
        pending = enrollment_rows(self._snapshot.get("enrollments") or {})
        self._clear_list_box(self._pending_list)
        self._pending_box.set_visible(bool(pending))
        self._stack.get_page(self._stack.get_child_by_name("invites")).set_needs_attention(
            bool(pending)
        )
        for item in pending:
            row = Adw.ActionRow(
                title=GLib.markup_escape_text(item["title"]),
                subtitle=GLib.markup_escape_text(f"{item['peer_id']}\n{item['detail']}"),
            )
            row.set_subtitle_selectable(True)
            if self._role == "admin":
                deny = Gtk.Button(label="Deny", valign=Gtk.Align.CENTER)
                deny.connect("clicked", lambda _b, i=item: self._on_enrollment(i, False))
                approve = Gtk.Button(label="Approve", valign=Gtk.Align.CENTER)
                approve.add_css_class("suggested-action")
                approve.connect("clicked", lambda _b, i=item: self._on_enrollment(i, True))
                row.add_suffix(deny)
                row.add_suffix(approve)
            self._pending_list.append(row)

        history = history_rows(self._snapshot.get("history") or {})
        if history == self._history_shown:
            return
        self._history_shown = history
        self._clear_list_box(self._history_list)
        self._history_box.set_visible(bool(history))
        for item in history:
            row = Adw.ActionRow(
                title=GLib.markup_escape_text(item["title"]),
                subtitle=GLib.markup_escape_text(item["detail"]),
            )
            when = Gtk.Label(label=item["when"], valign=Gtk.Align.CENTER)
            when.add_css_class("dim-label")
            row.add_suffix(when)
            self._history_list.append(row)

    def _on_enrollment(self, item: dict[str, str], approve: bool) -> None:
        def run() -> None:
            self._run_admin_rpc(
                "enrollments.approve" if approve else "enrollments.deny",
                {"peer_id": item["peer_id"]},
                lambda _res: self._toast_cb(
                    f"{'Approved' if approve else 'Denied'} {item['title']}"
                ),
            )

        if approve:
            self._confirm(confirm_approve(item), run, Adw.ResponseAppearance.SUGGESTED)
        else:
            self._confirm(CONFIRM_DENY, run)

    def _render_invites(self) -> None:
        self._render_joining()
        self._clear_list_box(self._invites_list)
        inv_state = self._snapshot.get("invites") or {}
        enabled = bool(inv_state.get("enabled", False))
        count = int(inv_state.get("count", 0) or 0)
        self._invites_status_lbl.set_text(
            "Connect to see and create invites"
            if not self._snapshot
            else "Invites: create a one-time invite for another of your devices (valid up to 24 hours)"
            if self._role == "member"
            else f"Invites: enabled ({count} pending)"
            if enabled
            else "Invites: disabled (configure join_dir in server.toml)"
        )
        self._create_invite_btn.set_sensitive(self._role in ("admin", "member") and enabled)
        items = inv_state.get("invites") or []
        if not items:
            if self._role != "member":
                self._invites_list.append(Adw.ActionRow(title="No pending device invites"))
            return
        for inv in items:
            inv_hash = str(inv.get("hash", ""))
            label = str(inv.get("label", "-"))
            row = Adw.ActionRow(
                title=GLib.markup_escape_text(label), subtitle=GLib.markup_escape_text(invite_detail(inv))
            )
            row.set_subtitle_selectable(True)
            if self._role == "admin":
                rev_btn = Gtk.Button(label="Revoke", valign=Gtk.Align.CENTER)
                rev_btn.add_css_class("destructive-action")
                rev_btn.connect("clicked", lambda _b, h=inv_hash: self._on_revoke_invite(h))
                row.add_suffix(rev_btn)
            self._invites_list.append(row)

    def _on_create_invite(self, _btn: Gtk.Button) -> None:
        label = self._invite_label_entry.get_text().strip() or "device"
        ttl_secs = int(self._invite_ttl_spin.get_value()) * 60
        self._run_admin_rpc(
            "invites.create",
            {"label": label, "ttl_secs": str(ttl_secs)},
            self._show_created_invite,
        )

    def _show_created_invite(self, res: dict[str, Any]) -> None:
        token = str(res.get("token", ""))
        inv_hash = str(res.get("hash", ""))
        label = str(res.get("label", "device"))
        uri = (
            build_invite_uri(self._profile, token)
            if self._profile is not None and token
            else token
        )
        root = self.get_root()
        dlg = Adw.AlertDialog(
            heading="One-Time Device Invite",
            body=f"Label: {label}\n\nInvite URI:\n{uri}\n\nToken:\n{token}\n\nHash:\nsha256:{inv_hash}",
        )
        if uri.startswith("pqpn://"):
            try:
                loader = GdkPixbuf.PixbufLoader.new_with_type("svg")
                loader.set_size(400, 400)
                loader.write(invite_qr_svg(uri))
                loader.close()
                picture = Gtk.Picture.new_for_pixbuf(loader.get_pixbuf())
                picture.set_size_request(400, 400)
                picture.set_can_shrink(True)
                dlg.set_extra_child(picture)
            except (ValueError, GLib.Error, OverflowError) as err:
                dlg.set_body(dlg.get_body() + f"\n\nCould not render QR code: {err}")
        dlg.add_response("copy", "Copy Invite URI")
        dlg.add_response("close", "Close")
        dlg.set_response_appearance("copy", Adw.ResponseAppearance.SUGGESTED)

        def on_resp(_d: Adw.AlertDialog, resp: str) -> None:
            if resp == "copy":
                display = Gdk.Display.get_default()
                if display is not None:
                    display.get_clipboard().set(uri)
                self._toast_cb("Copied invite URI to clipboard")

        dlg.connect("response", on_resp)
        if isinstance(root, Gtk.Window):
            dlg.present(root)

    def _on_revoke_invite(self, inv_hash: str) -> None:
        self._confirm(CONFIRM_REVOKE_INVITE, lambda: self._run_admin_rpc(
            "invites.revoke",
            {"hash": inv_hash},
            lambda _res: self._toast_cb(f"Revoked invite sha256:{short_hex(inv_hash)}"),
        ))

    def _render_screenshare(self) -> None:
        self._clear_list_box(self._screenshare_hosts_list)
        self._clear_list_box(self._screenshare_sessions_list)
        state = self._snapshot.get("screenshare") or {}
        enabled = bool(state.get("enabled", False))
        hosts = screenshare_host_rows(state)
        sessions = screenshare_session_rows(state)
        self._screenshare_status_lbl.set_text(
            "Screenshare: —"
            if not self._snapshot
            else f"Screenshare: enabled ({len(hosts)} host(s), {len(sessions)} session(s))"
            if enabled
            else "Screenshare: disabled (enable [screenshare] in server.toml)"
        )
        if not hosts:
            self._screenshare_hosts_list.append(Adw.ActionRow(title="No registered screenshare hosts"))
        else:
            for item in hosts:
                row = Adw.ActionRow(
                    title=GLib.markup_escape_text(item["title"]),
                    subtitle=GLib.markup_escape_text(item["detail"]),
                )
                row.set_subtitle_selectable(True)
                if self._profile is not None and item["profiles"]:
                    first_prof = item["profiles"][0]
                    connect_btn = Gtk.Button(label="Connect", valign=Gtk.Align.CENTER)
                    connect_btn.add_css_class("suggested-action")
                    connect_btn.connect(
                        "clicked",
                        lambda _b, h=item["selector"], p=first_prof: self._on_launch_screenshare(
                            host=h, session_profile=p
                        ),
                    )
                    row.add_suffix(connect_btn)
                self._screenshare_hosts_list.append(row)

        if not sessions:
            self._screenshare_sessions_list.append(Adw.ActionRow(title="No active or detached screenshare sessions"))
        else:
            for item in sessions:
                row = Adw.ActionRow(
                    title=GLib.markup_escape_text(item["title"]),
                    subtitle=GLib.markup_escape_text(item["detail"]),
                )
                row.set_subtitle_selectable(True)
                if self._profile is not None:
                    attach_btn = Gtk.Button(label="Attach", valign=Gtk.Align.CENTER)
                    attach_btn.connect(
                        "clicked",
                        lambda _b, sid=item["session_id"]: self._on_launch_screenshare(
                            session_id=sid, takeover=True
                        ),
                    )
                    row.add_suffix(attach_btn)
                if self._role == "admin":
                    kick_btn = Gtk.Button(label="Kick", valign=Gtk.Align.CENTER)
                    kick_btn.add_css_class("destructive-action")
                    kick_btn.connect(
                        "clicked",
                        lambda _b, sid=item["session_id"]: self._on_kick_screenshare(sid),
                    )
                    row.add_suffix(kick_btn)
                self._screenshare_sessions_list.append(row)

    def _on_launch_screenshare(
        self,
        *,
        host: str = "",
        session_profile: str = "desktop",
        session_id: str = "",
        takeover: bool = False,
    ) -> None:
        if self._profile is None:
            return
        cmd, label = screenshare_cmd(
            self._profile,
            host=host,
            session_profile=session_profile,
            session_id=session_id,
            takeover=takeover,
            audio=True,
            viewer="pipe",
        )
        if cmd is not None:
            try:
                from .gtk_viewer import ScreenshareWindow

                root = self.get_root()
                app = root.get_application() if isinstance(root, Gtk.Window) else None
                win = ScreenshareWindow(
                    application=app,
                    cmd=cmd,
                    title_hint=f"PQPN {label}",
                )
                win.present()
                self._toast_cb(f"Opening integrated PQPN IronRDP viewer for {label}…")
                return
            except Exception:
                pass
        ok, msg = launch_screenshare(
            self._profile,
            host=host,
            session_profile=session_profile,
            session_id=session_id,
            takeover=takeover,
        )
        if ok:
            self._toast_cb(msg)
        else:
            self._set_error(msg)

    def _on_kick_screenshare(self, session_id: str) -> None:
        self._confirm(CONFIRM_KICK_SCREENSHARE, lambda: self._run_admin_rpc(
            "screenshare.kick",
            {"session_id": session_id},
            lambda _res: self._toast_cb(f"Kicked screenshare session {short_hex(session_id)}"),
        ))
