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
        self._action = ""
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
        self.button.connect("clicked", lambda *_: self._on_action(self._action))
        for child in (self._icon, self.title_label, self.text_label, self.button):
            hero.append(child)
        top = Adw.PreferencesGroup()
        top.add(hero)
        self.add(top)

        self._error = Adw.PreferencesGroup()
        self._reach = Adw.PreferencesGroup(title="You Can Reach")
        self._shares = Adw.PreferencesGroup(title="Shared with You")
        for group in (self._error, self._reach, self._shares):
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
        manage = info_row("Manage Gateway", "Sessions, devices and invites, for administrators")
        manage.add_suffix(Gtk.Image(icon_name="go-next-symbolic"))
        manage.set_activatable(True)
        manage.connect("activated", lambda *_: on_manage())
        more.add(manage)
        self.add(more)

    def show_state(self, view: Overview) -> None:
        self._action = view.action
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
        latency = scope.latency_ms if scope else None
        if latency is not None:
            self._latency.set_subtitle(f"{latency} ms")
        # Rebuild only on a change, so that a status refresh does not take the focus away.
        shown = (
            prof.name, prof.server, prof.server_peer_id, prof.suite, device_id, error, shares,
            scope and replace(scope, latency_ms=None, shares=None), latency is None,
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
            for row in self._reach_rows(scope):
                self._add(self._reach, row)
        for share in shares:
            left = f"{share['minutes']} minute{'' if share['minutes'] == 1 else 's'} left"
            row = info_row(share["name"], f"From {share['owner']}  \u00b7  {left}", "folder-publicshare-symbolic")
            url = f"http://{share['host']}/"
            row.add_suffix(self._copy_button("Copy address", share["host"]))
            row.add_suffix(icon_button("web-browser-symbolic", "Open in browser", lambda url=url: self._open(url)))
            self._add(self._shares, row)
        if scope and scope.looked_up and scope.shares is None:
            self._add(self._shares, info_row("Unknown", "The gateway did not say what is shared with you."))
        for group in (self._error, self._reach, self._shares):
            group.set_visible(any(g is group for g, _ in self._rows))
        self._show_connection_details(prof, device_id, scope)

    def _add(self, group: Adw.PreferencesGroup, row: Gtk.Widget) -> None:
        group.add(row)
        self._rows.append((group, row))

    def _reach_rows(self, scope: Scope) -> list[Gtk.Widget]:
        rows = []
        all4, all6 = backend.is_default_route(scope.routes4), backend.is_default_route(scope.routes6)
        private = ([] if all4 else scope.routes4) + ([] if all6 else scope.routes6)
        if scope.note:
            return [info_row("Unknown", scope.note, "dialog-question-symbolic")]
        if private:
            rows.append(info_row("Private network", ", ".join(private), "network-workgroup-symbolic"))
        if scope.mode in ("netns", "proxy"):
            text = ("Only programs that use the `pqpn connect` proxy" if scope.mode == "proxy"
                    else "Only programs started by `pqpn connect`")
            rows.append(info_row("Limited to some programs", text, "utilities-terminal-symbolic"))
        elif all4 or all6:
            version = "" if all4 and all6 else "IPv4 only. IPv6 is not covered." if all4 else "IPv6 only. IPv4 is not covered."
            rows.append(info_row("All internet traffic", version or "Goes through the gateway", "network-vpn-symbolic"))
        else:
            rows.append(info_row("Everything else", "Uses your normal internet connection", "network-wired-symbolic"))
        for text in scope.conflicts:
            rows.append(info_row("Address Conflict", text, "dialog-warning-symbolic"))
        return rows

    def _show_connection_details(self, prof: ClientProfile, device_id: str, scope: Scope | None) -> None:
        for row in self._detail_rows:
            self._details.remove(row)
        self._detail_rows.clear()
        suite = ("ML-KEM-1024, ML-DSA-87" if prof.suite == "1024" else "ML-KEM-768, ML-DSA-65") + ", AES-256-GCM"
        rows = [info_row("Gateway", prof.server or "Not set", prop=True)]
        for title, peer in (("Gateway ID", prof.server_peer_id), ("This Device\u2019s ID", device_id)):
            row = info_row(title, backend.peer_fingerprint(peer) or "Not set", prop=True)
            if backend.peer_fingerprint(peer):
                row.set_tooltip_text(peer)
                row.add_suffix(self._copy_button("Copy full ID", peer))
            rows.append(row)
        rows.append(info_row("Encryption", suite, prop=True))
        if scope:
            if scope.address:
                rows.append(info_row("Address", scope.address, prop=True))
            rows.append(info_row("DNS", ", ".join(scope.dns or []) or "None reported", prop=True))
            if scope.latency_ms is not None:
                rows.append(self._latency)
        for row in rows:
            self._details.add_row(row)
        self._detail_rows = rows

    def _copy_button(self, tooltip: str, text: str) -> Gtk.Button:
        return icon_button("edit-copy-symbolic", tooltip, lambda: (copy_text(text), self._toast("Copied")))

    def _open(self, url: str) -> None:
        root = self.get_root()
        Gtk.UriLauncher(uri=url).launch(root if isinstance(root, Gtk.Window) else None, None, None)
