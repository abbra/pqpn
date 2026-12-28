"""The main page of a connection: its state, what it reaches and its details."""

from __future__ import annotations

from dataclasses import replace
from typing import Callable

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gtk  # noqa: E402

from . import backend  # noqa: E402
from .backend import ClientProfile, Overview, Scope  # noqa: E402
from .gtk_util import copy_text, icon_button, info_row  # noqa: E402

_ICONS = {
    "on": "network-vpn-symbolic",
    "off": "network-vpn-disabled-symbolic",
    "busy": "network-vpn-acquiring-symbolic",
    "error": "dialog-warning-symbolic",
}


class OverviewPage(Adw.PreferencesPage):
    def __init__(
        self,
        on_action: Callable[[str], object],
        on_manage: Callable[[], object],
        on_protect: Callable[[], object],
        toast: Callable[[str], object],
    ) -> None:
        super().__init__()
        self._on_action = on_action
        self._toast = toast
        self.action = ""
        self._shown: object = None  # what the variable rows were built from

        hero = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6, margin_top=6)
        self._icon = Gtk.Image(pixel_size=40, halign=Gtk.Align.CENTER, margin_bottom=6)
        self._icon.add_css_class("pqpn-state")
        self.title_label = Gtk.Label(wrap=True, justify=Gtk.Justification.CENTER)
        self.title_label.add_css_class("title-1")
        self.text_label = Gtk.Label(wrap=True, justify=Gtk.Justification.CENTER)
        self.text_label.add_css_class("dim-label")
        self.button = Gtk.Button(halign=Gtk.Align.CENTER, margin_top=10)
        self.button.add_css_class("pill")
        self.button.connect("clicked", lambda *_: self._on_action(self.action))
        for child in (self._icon, self.title_label, self.text_label, self.button):
            hero.append(child)
        top = Adw.PreferencesGroup()
        top.add(hero)
        self.add(top)

        self._error = Adw.PreferencesGroup()
        self._reach = Adw.PreferencesGroup(title="You Can Reach")
        self._shares = Adw.PreferencesGroup(title="Shared with You")
        self._screenshare = Adw.PreferencesGroup(title="Remote Graphics")
        self._sound_row = Adw.SwitchRow(
            title="Forward Sound",
            subtitle="Play remote desktop audio over RDP when policy allows",
            active=True,
        )
        self._sound_row.set_visible(False)
        self._screenshare.add(self._sound_row)
        for group in (self._error, self._reach, self._shares, self._screenshare):
            self.add(group)
        self._rows: list[tuple[Adw.PreferencesGroup, Gtk.Widget]] = []

        more = Adw.PreferencesGroup()
        self._details = Adw.ExpanderRow(title="Connection Details")
        self._detail_rows: list[Gtk.Widget] = []
        self._latency = info_row("Latency", prop=True)
        more.add(self._details)
        self.protection = info_row("Key Protection")
        self.protection.add_prefix(Gtk.Image(icon_name="security-high-symbolic"))
        self._protect_arrow = Gtk.Image(icon_name="go-next-symbolic")
        self.protection.add_suffix(self._protect_arrow)
        self.protection.connect("activated", lambda *_: on_protect())
        more.add(self.protection)
        manage = info_row("Manage Gateway", "Sessions, devices, screenshare and invites")
        manage.add_suffix(Gtk.Image(icon_name="go-next-symbolic"))
        manage.set_activatable(True)
        manage.connect("activated", lambda *_: on_manage())
        more.add(manage)
        self.add(more)

    def show_state(self, view: Overview) -> None:
        self.action = view.action
        self._icon.set_from_icon_name(_ICONS[view.kind])
        for kind in _ICONS:
            self._icon.remove_css_class(kind)
        self._icon.add_css_class(view.kind)
        self.title_label.set_label(view.title)
        self.text_label.set_label(view.text)
        self.text_label.set_visible(bool(view.text))
        self.button.set_label(view.button)
        self.button.set_visible(bool(view.button))
        if view.action == "disconnect":
            self.button.remove_css_class("suggested-action")
        else:
            self.button.add_css_class("suggested-action")

    def show_protection(self, prof: ClientProfile) -> None:
        """Say whether the key is protected, or offer it where that can work."""
        sealed, offer = backend.is_protected(prof), backend.can_offer_protection(prof)
        self.protection.set_visible(sealed or offer)
        self.protection.set_activatable(offer)
        self._protect_arrow.set_visible(offer)
        self.protection.set_title("Key Protection" if sealed else "Protect the Key\u2026")
        self.protection.set_subtitle(
            "This device\u2019s key is protected by kuipa" if sealed
            else "It is an ordinary file now. kuipa can bind it to this computer or a security key."
        )

    def show_details(
        self, prof: ClientProfile, device_id: str, scope: Scope | None, error: str
    ) -> None:
        """Show the rows below the state; ``scope`` is None unless connected."""
        shares = backend.share_rows(scope.shares) if scope else []
        ss_hosts, ss_sessions = (
            backend.screenshare_overview_rows(scope.screenshare_hosts, scope.screenshare_sessions)
            if scope
            else ([], [])
        )
        latency = scope.latency_ms if scope else None
        if latency is not None:
            self._latency.set_subtitle(f"{latency} ms")
        # Rebuild only on a change, so that a status refresh does not take the focus away.
        shown = (
            prof.name, prof.server, prof.server_peer_id, prof.suite, device_id, error, shares,
            ss_hosts, ss_sessions,
            scope and replace(
                scope,
                latency_ms=None,
                shares=None,
                screenshare_hosts=None,
                screenshare_sessions=None,
            ),
            latency is None,
            bool(scope and scope.looked_up and scope.shares is None),
        )
        if shown == self._shown:
            return
        self._shown = shown
        for group, row in self._rows:
            group.remove(row)
        self._rows.clear()

        if error:
            row = info_row("Error Details", error)
            row.add_suffix(self._copy_button("Copy error", error))
            self._add(self._error, row)
        if scope:
            for title, text, icon in backend.reach_rows(scope):
                self._add(self._reach, info_row(title, text, icon))
        for share in shares:
            left = f"{share['minutes']} minute{'' if share['minutes'] == 1 else 's'} left"
            row = info_row(share["name"], f"From {share['owner']}  \u00b7  {left}", "folder-publicshare-symbolic")
            url = f"http://{share['host']}/"
            row.add_suffix(self._copy_button("Copy address", share["host"]))
            row.add_suffix(icon_button("web-browser-symbolic", "Open in browser", lambda url=url: self._open(url)))
            self._add(self._shares, row)
        if scope and scope.looked_up and scope.shares is None:
            self._add(self._shares, info_row("Unknown", "The gateway did not say what is shared with you."))
        self._sound_row.set_visible(bool(ss_hosts))
        for host in ss_hosts:
            profs_txt = ", ".join(host["profiles"]) if host["profiles"] else "desktop"
            sub = f"Profiles: {profs_txt}  \u00b7  {host['active_sessions']}/{host['max_sessions']} sessions"
            row = info_row(host["name"], sub, "video-display-symbolic")
            btn = Gtk.Button(label="Connect", valign=Gtk.Align.CENTER)
            btn.connect(
                "clicked",
                lambda *_a, p=prof, h=host: self._launch_screenshare(
                    p,
                    host=h["selector"],
                    session_profile=h["default_profile"],
                    audio=self._sound_row.get_active(),
                ),
            )
            row.add_suffix(btn)
            self._add(self._screenshare, row)
        for sess in ss_sessions:
            sub = f"State: {sess['state']}"
            if sess["view_only"]:
                sub += "  \u00b7  view-only"
            if sess.get("audio"):
                sub += "  \u00b7  audio"
            row = info_row(f"{sess['host_name']} \u2014 {sess['profile']}", sub, "video-display-symbolic")
            btn = Gtk.Button(label="Reattach", valign=Gtk.Align.CENTER)
            btn.connect(
                "clicked",
                lambda *_a, p=prof, s=sess: self._launch_screenshare(
                    p, session_id=s["session_id"], takeover=(s["state"] == "active")
                ),
            )
            row.add_suffix(btn)
            self._add(self._screenshare, row)
        for group in (self._error, self._reach, self._shares, self._screenshare):
            group.set_visible(any(g is group for g, _ in self._rows))
        self._show_connection_details(prof, device_id, scope)

    def _add(self, group: Adw.PreferencesGroup, row: Gtk.Widget) -> None:
        group.add(row)
        self._rows.append((group, row))

    def _show_connection_details(self, prof: ClientProfile, device_id: str, scope: Scope | None) -> None:
        for row in self._detail_rows:
            self._details.remove(row)
        self._detail_rows.clear()
        rows = []
        for title, text, full in backend.detail_rows(prof, device_id, scope):
            row = info_row(title, text, prop=True)
            if full:
                row.set_tooltip_text(full)
                row.add_suffix(self._copy_button("Copy full ID", full))
            rows.append(row)
        if scope and scope.latency_ms is not None:
            rows.append(self._latency)
        for row in rows:
            self._details.add_row(row)
        self._detail_rows = rows

    def _copy_button(self, tooltip: str, text: str) -> Gtk.Button:
        return icon_button("edit-copy-symbolic", tooltip, lambda: (copy_text(text), self._toast("Copied")))

    def _open(self, url: str) -> None:
        root = self.get_root()
        Gtk.UriLauncher(uri=url).launch(root if isinstance(root, Gtk.Window) else None, None, None)

    def _launch_screenshare(
        self,
        prof: ClientProfile,
        *,
        host: str = "",
        session_profile: str = "desktop",
        session_id: str = "",
        takeover: bool = False,
        audio: bool = True,
    ) -> None:
        cmd, label = backend.screenshare_cmd(
            prof,
            host=host,
            session_profile=session_profile,
            session_id=session_id,
            takeover=takeover,
            audio=audio,
            viewer="pipe",
        )
        if cmd is None:
            self._toast(label)
            return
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
            self._toast(f"Opening integrated PQPN IronRDP viewer for {label}…")
        except Exception:
            _ok, msg = backend.launch_screenshare(
                prof,
                host=host,
                session_profile=session_profile,
                session_id=session_id,
                takeover=takeover,
                audio=audio,
            )
            self._toast(msg)
