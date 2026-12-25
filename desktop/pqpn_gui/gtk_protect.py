"""Protect a connection's key with a kuipa seal: one dialog."""

from __future__ import annotations

from typing import Callable

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, GLib, Gtk  # noqa: E402

from . import backend  # noqa: E402
from .backend import ClientProfile, Protection, TaskRunner  # noqa: E402
from .gtk_util import dialog_page, info_row, message_group, pill_button, set_message  # noqa: E402

_BUSY = "Another operation is still running. Try again shortly."


class ProtectDialog(Adw.Dialog):
    """``protected()`` runs once the key is protected."""

    def __init__(self, tasks: TaskRunner, prof: ClientProfile, protected: Callable[[], object]) -> None:
        super().__init__(title="Protect the Key", content_width=460, content_height=600)
        self._tasks = tasks
        self._prof = prof
        self._protected = protected
        self.is_open = True
        self.unlock = ""
        self.connect("closed", self._on_closed)
        self._nav = Adw.NavigationView()
        self.set_child(self._nav)
        self.check()

    def _on_closed(self, *_args: object) -> None:
        self.is_open = False

    def _show(self, content: Gtk.Widget, start: str, end: Gtk.Widget | None = None) -> Adw.NavigationPage:
        button = Gtk.Button(label=start)
        button.connect("clicked", lambda *_: self.close())
        page = dialog_page("Protect the Key", content, button, end)
        self._nav.replace([page])
        return page

    # ── Can it be done? ──────────────────────────────────────────────────

    def check(self) -> None:
        self._show(Adw.StatusPage(title="Checking…", description="Asking kuipa and the gateway",
                                  child=Gtk.Spinner(spinning=True, width_request=32, height_request=32)), "Cancel")

        def done(ok: bool, error: str, found: Protection | None) -> None:
            if not self.is_open:
                return
            if not ok or found is None:
                self._show_problem(backend.failure_text(error))
            elif found.problem:
                self._show_problem(found.problem)
            else:
                self._show_choice(found)

        if not self._tasks.run("Checking key protection…", lambda: backend.check_protection(self._prof), done):
            self._show_problem(_BUSY)

    def _show_problem(self, text: str) -> None:
        self._show(Adw.StatusPage(
            icon_name="dialog-warning-symbolic", title="Not Possible Yet",
            description=GLib.markup_escape_text(text), child=pill_button("Try Again", self.check),
        ), "Close")

    # ── What opens it ────────────────────────────────────────────────────

    def _show_choice(self, found: Protection) -> None:
        self.protect_btn = Gtk.Button(label="Protect")
        self.protect_btn.add_css_class("suggested-action")
        self.protect_btn.connect("clicked", lambda *_: self._protect())
        page = Adw.PreferencesPage()
        self._is_new = not found.device
        choices = Adw.PreferencesGroup(
            title="What Opens the Key?" if self._is_new else "The Key Will Be Opened By",
            description="The key that identifies this device is now an ordinary file. "
                        "Protected, it cannot be used by someone who only copies it.",
        )
        first: Gtk.CheckButton | None = None
        self.choice_buttons: dict[str, Gtk.CheckButton] = {}
        for unlock in found.choices():
            title, text = backend.UNLOCK_TEXT[unlock]
            if not self._is_new:
                text = f"{text} kuipa already uses this on this computer.".strip()
            row = info_row(title, text)
            if self._is_new:
                check = Gtk.CheckButton(group=first, valign=Gtk.Align.CENTER)
                first = first or check
                check.connect("toggled", lambda b, unlock=unlock: b.get_active() and self._choose(unlock))
                row.add_prefix(check)
                row.set_activatable_widget(check)
                self.choice_buttons[unlock] = check
            choices.add(row)
        page.add(choices)

        self._secrets = Adw.PreferencesGroup()
        self.secret_row = Adw.PasswordEntryRow()
        self.again_row = Adw.PasswordEntryRow(title="The same passphrase again")
        for row in (self.secret_row, self.again_row):
            row.connect("changed", lambda *_: self._on_edited())
            self._secrets.add(row)
        page.add(self._secrets)

        # Seals can have members and other rules: worth a choice only to those who made some.
        self._seals = list(dict.fromkeys([found.seal, *found.seals]))
        self.seal_row = Adw.ComboRow(title="Seal", subtitle="Its rules decide who and what can open the key")
        self.seal_row.set_model(Gtk.StringList.new(self._seals))
        if len(self._seals) > 1:
            seals = Adw.PreferencesGroup()
            seals.add(self.seal_row)
            page.add(seals)
        lost = Adw.PreferencesGroup()
        lost.add(info_row("Keep in mind", backend.LOST_KEY_TEXT, "dialog-information-symbolic"))
        page.add(lost)

        self._choice_page = self._show(page, "Cancel", self.protect_btn)
        group, label = message_group()
        for side in ("top", "bottom", "start", "end"):
            group.set_property(f"margin-{side}", 12)
        self._choice_page.get_child().add_bottom_bar(group)
        self._message, self.status = group, label
        if first is not None:
            first.set_active(True)
        else:
            self._choose(found.device)

    def _choose(self, unlock: str) -> None:
        self.unlock = unlock
        self.secret_row.set_title(
            {"security-key": "Security key PIN, if it has one", "token": "Token PIN"}.get(unlock, "Passphrase")
        )
        self._secrets.set_visible(unlock != "tpm")
        self.again_row.set_visible(unlock == "passphrase" and self._is_new)
        self._on_edited()

    def _on_edited(self) -> None:
        secret = self.secret_row.get_text()
        ready = bool(secret) or self.unlock in ("tpm", "security-key", "other")
        if self.again_row.get_visible():
            ready = ready and secret == self.again_row.get_text()
        self.protect_btn.set_sensitive(ready)

    def _protect(self) -> None:
        unlock, seal = self.unlock, self._seals[self.seal_row.get_selected()]
        secret = "" if unlock == "tpm" else self.secret_row.get_text()

        def done(ok: bool, text: str) -> None:
            self.set_can_close(True)
            if ok:
                self._protected()
                self._show_done(text)
                return
            self._choice_page.get_child().get_content().set_sensitive(True)
            self._on_edited()
            set_message(self._message, self.status, backend.failure_text(text))

        if not self._tasks.run(
            "Protecting the key…", lambda: backend.protect_key(self._prof, unlock, seal, secret), done
        ):
            set_message(self._message, self.status, _BUSY)
            return
        self.set_can_close(False)
        self.protect_btn.set_sensitive(False)
        self._choice_page.get_child().get_content().set_sensitive(False)
        text = "Protecting the key and connecting with it to check it…"
        if unlock == "security-key":
            text = "Touch your security key each time it blinks. This takes several touches the first time."
        set_message(self._message, self.status, text, error=False)

    # ── Done ─────────────────────────────────────────────────────────────

    def _show_done(self, warning: str) -> None:
        text = "The gateway accepted the protected key, and the unprotected file is deleted."
        self._show(Adw.StatusPage(
            icon_name="dialog-warning-symbolic" if warning else "security-high-symbolic",
            title="The Key Is Protected", description=GLib.markup_escape_text(warning or text),
        ), "Close")
