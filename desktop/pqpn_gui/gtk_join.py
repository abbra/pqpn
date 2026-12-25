"""Join a gateway with an invite: one dialog with three steps."""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Callable

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gdk, Gio, GLib, Gtk, Pango  # noqa: E402

from . import backend  # noqa: E402
from .backend import InviteCheck, TaskRunner  # noqa: E402
from .gtk_util import (  # noqa: E402
    copy_text, dialog_page, icon_button, info_row, message_group, pill_button, set_message,
)


class JoinDialog(Adw.Dialog):
    """``joined(name, connect)`` runs once the device has joined, even if the dialog was closed.

    ``failed(output)`` runs only if joining fails after the dialog was closed.
    ``protect(name)``, if given, offers to protect the new key.
    """

    def __init__(
        self, tasks: TaskRunner, joined: Callable[[str, bool], object],
        failed: Callable[[str], object], uri: str = "",
        protect: Callable[[str], object] | None = None,
    ) -> None:
        super().__init__(title="Join with an Invite", content_width=460, content_height=560)
        self._tasks = tasks
        self._joined = joined
        self._failed = failed
        self._protect = protect
        self.is_open = True
        self._busy = False  # this dialog waits for its own task
        self.connect("closed", self._on_closed)
        self._nav = Adw.NavigationView()
        self.set_child(self._nav)

        self.continue_btn = Gtk.Button(label="Continue")
        self.continue_btn.add_css_class("suggested-action")
        self.continue_btn.connect("clicked", lambda *_: self._check())
        cancel = Gtk.Button(label="Cancel")
        cancel.connect("clicked", lambda *_: self.close())
        page = Adw.PreferencesPage()
        self.uri_row = Adw.EntryRow(title="Invite link")
        self.uri_row.add_suffix(icon_button("edit-paste-symbolic", "Paste", self._paste))
        group = Adw.PreferencesGroup(description="Paste the link your administrator sent you.")
        group.add(self.uri_row)
        if shutil.which("zbarimg"):
            picture = info_row("Open a QR Code Picture…", "A saved image or screenshot", "image-x-generic-symbolic")
            picture.set_activatable(True)
            picture.connect("activated", lambda *_: self._pick_picture())
            group.add(picture)
        page.add(group)
        self.name_row = Adw.EntryRow(title="Name for this connection", text=backend.free_profile_name())
        names = Adw.PreferencesGroup()
        names.add(self.name_row)
        page.add(names)
        self._status_group, self.status = message_group()
        page.add(self._status_group)
        for row in (self.uri_row, self.name_row):
            row.connect("changed", lambda *_: self._on_edited())
            row.connect("entry-activated", lambda *_: self._check())
        self._nav.push(dialog_page("Join with an Invite", page, cancel, self.continue_btn))
        self.prefill(uri)

    def prefill(self, uri: str) -> None:
        """Take an invite link opened from elsewhere, unless one is already being checked."""
        if self._nav.get_navigation_stack().get_n_items() == 1 and not self._busy:
            self.uri_row.set_text(uri)
        self._on_edited()

    def _on_closed(self, *_args: object) -> None:
        self.is_open = False

    def _on_edited(self) -> None:
        self.continue_btn.set_sensitive(
            bool(self.uri_row.get_text().strip() and self.name_row.get_text().strip()) and not self._busy
        )
        set_message(self._status_group, self.status, "")

    # ── Step 1: the invite ───────────────────────────────────────────────

    def _paste(self) -> None:
        display = Gdk.Display.get_default()
        if display is None:
            return

        def done(clipboard: Gdk.Clipboard, res: Gio.AsyncResult) -> None:
            try:
                text = clipboard.read_text_finish(res)
            except GLib.Error:
                return
            self.uri_row.set_text((text or "").strip())

        display.get_clipboard().read_text_async(None, done)

    def _pick_picture(self) -> None:
        images = Gtk.FileFilter(name="Pictures")
        images.add_pixbuf_formats()
        root = self.get_root()

        def done(dlg: Gtk.FileDialog, res: Gio.AsyncResult) -> None:
            try:
                path = dlg.open_finish(res).get_path()
            except GLib.Error:
                return
            if path:
                self._run("Reading the picture…", lambda: backend.invite_from_image(Path(path)), self._on_picture)

        Gtk.FileDialog(title="Open a QR Code Picture", default_filter=images).open(
            root if isinstance(root, Gtk.Window) else None, None, done
        )

    def _run(self, label: str, work: Callable[[], tuple], done: Callable[..., None]) -> None:
        def finished(*result: object) -> None:
            if self.is_open:
                self._set_busy(False)
                done(*result)

        if self._tasks.run(label, work, finished):
            self._set_busy(True)
            set_message(self._status_group, self.status, label, error=False)
        else:
            set_message(self._status_group, self.status, "Another operation is still running. Try again shortly.")

    def _set_busy(self, busy: bool) -> None:
        self._busy = busy
        for widget in (self.uri_row, self.name_row, self.continue_btn):
            widget.set_sensitive(not busy)

    def _on_picture(self, ok: bool, text: str) -> None:
        set_message(self._status_group, self.status, "" if ok else text)
        if ok:
            self.uri_row.set_text(text)

    def _check(self) -> None:
        if not self.continue_btn.get_sensitive():
            return
        uri, name = self.uri_row.get_text().strip(), self.name_row.get_text().strip()
        if "/" in name or name in (".", ".."):
            set_message(self._status_group, self.status, "A name cannot contain “/”.")
            return
        if (backend.config_dir() / f"{name}.toml").exists():
            set_message(self._status_group, self.status, f"You already have a connection called “{name}”.")
            return
        self._run(
            "Asking the gateway to prove its identity…",
            lambda: backend.check_invite(uri),
            lambda ok, error, check: self._on_checked(uri, name, ok, error, check),
        )

    # ── Step 2: the gateway ──────────────────────────────────────────────

    def _on_checked(self, uri: str, name: str, ok: bool, error: str, check: InviteCheck | None) -> None:
        if not ok or check is None:
            set_message(self._status_group, self.status, backend.failure_text(error))
            return
        set_message(self._status_group, self.status, "")
        page = Adw.PreferencesPage()
        gateway = Adw.PreferencesGroup(
            title="Gateway", description="If in doubt, ask your administrator to read you this ID."
        )
        gateway.add(info_row(check.server, "Proved the identity named in your invite", "security-high-symbolic"))
        peer = info_row("Gateway ID", backend.peer_fingerprint(check.peer_id), prop=True)
        peer.set_tooltip_text(check.peer_id)
        peer.add_suffix(icon_button("edit-copy-symbolic", "Copy full ID", lambda: copy_text(check.peer_id)))
        gateway.add(peer)
        page.add(gateway)

        reach = Adw.PreferencesGroup(title="After Joining You Can Reach")
        if check.default_route:
            row = info_row(
                "All internet traffic",
                "This gateway routes ALL your traffic through itself. Join only if you trust it with that.",
                "dialog-warning-symbolic",
            )
            row.add_css_class("warning")
            reach.add(row)
        for route in check.routes:
            if not route.endswith("/0"):
                reach.add(info_row(route, icon="network-workgroup-symbolic"))
        if not check.default_route:
            reach.add(info_row("Everything else", "Stays on your normal internet connection", "network-wired-symbolic"))
        page.add(reach)
        if check.dns:
            dns = Adw.PreferencesGroup()
            dns.add(info_row("DNS", ", ".join(check.dns), prop=True))
            page.add(dns)
        group, label = message_group()

        self.join_btn = Gtk.Button(label="Route All Traffic and Join" if check.default_route else "Join")
        self.join_btn.add_css_class("destructive-action" if check.default_route else "suggested-action")
        self.join_btn.connect("clicked", lambda *_: self._join(uri, name, check, group, label))
        self._check_page = dialog_page("Check the Gateway", page, None, self.join_btn)
        # Below the page rather than in it, so that a long list of routes cannot hide it.
        for side in ("top", "bottom", "start", "end"):
            group.set_property(f"margin-{side}", 12)
        self._check_page.get_child().add_bottom_bar(group)
        self._nav.push(self._check_page)

    def _join(
        self, uri: str, name: str, check: InviteCheck, group: Adw.PreferencesGroup, label: Gtk.Label
    ) -> None:
        def work() -> tuple[bool, str]:
            return backend.join_invite(
                uri, name, nm=backend.nm_plugin_installed(), approved=True,
                accept_default_route=check.default_route, scope_id=check.scope_id,
            )

        def done(ok: bool, output: str) -> None:
            if ok:
                self._joined(name, False)
            elif not self.is_open:
                self._failed(output)
            if not self.is_open:
                return
            self._check_page.set_can_pop(True)
            if ok:
                self._show_done(name, backend.join_warning(output), backend.pending_approval(output))
                return
            self.join_btn.set_sensitive(True)
            set_message(group, label, backend.failure_text(output))

        if not self._tasks.run(f"Joining {name}…", work, done):
            set_message(group, label, "Another operation is still running. Try again shortly.")
            return
        self.join_btn.set_sensitive(False)
        self._check_page.set_can_pop(False)
        set_message(group, label, "Joining…", error=False)

    # ── Step 3: done ─────────────────────────────────────────────────────

    def _show_done(self, name: str, warning: str | None, waiting_id: str | None) -> None:
        text = "Turn it on here, or any time from Quick Settings in the top bar."
        if warning:
            text = "This device has joined, but NetworkManager does not have the connection yet. Connecting adds it."
        elif not backend.nm_plugin_installed():
            text = "The PQPN plugin for NetworkManager is not installed. Install it to connect from here."
        title, icon = f"{GLib.markup_escape_text(name)} Is Ready", "object-select-symbolic"
        if waiting_id:
            title, icon = "Waiting for Approval", "document-open-recent-symbolic"
            text = (
                "An administrator of the gateway must approve this device before it can connect. "
                "They may ask for its ID:"
            )
        status = Adw.StatusPage(icon_name=icon, title=title, description=text)
        status.add_css_class("compact")
        buttons = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12, halign=Gtk.Align.CENTER)
        if waiting_id:
            buttons.append(
                Gtk.Label(label=waiting_id, selectable=True, wrap=True, css_classes=["monospace"],
                          wrap_mode=Pango.WrapMode.CHAR, justify=Gtk.Justification.CENTER)
            )
        elif backend.nm_plugin_installed():
            buttons.append(pill_button("Connect Now", lambda: self._finish(name), "suggested-action"))
        if self._can_protect(name):
            buttons.append(pill_button("Protect Its Key…", lambda: (self.close(), self._protect(name))))
        status.set_child(buttons)
        close = Gtk.Button(label="Close")
        close.connect("clicked", lambda *_: self.close())
        page = dialog_page("Joined", status, None, close)
        self._nav.replace([page])

    def _can_protect(self, name: str) -> bool:
        try:
            return self._protect is not None and backend.can_offer_protection(
                backend.ClientProfile.load(backend.config_dir() / f"{name}.toml")
            )
        except (OSError, ValueError):
            return False

    def _finish(self, name: str) -> None:
        self.close()
        self._joined(name, True)
