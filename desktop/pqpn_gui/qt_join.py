"""Join a gateway with an invite: one Qt dialog with three steps."""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Callable

from PyQt6.QtWidgets import QApplication, QFileDialog, QHBoxLayout, QLineEdit, QPushButton, QWidget

from . import backend
from .backend import InviteCheck, TaskRunner
from .qt_steps import BUSY, Step, StepDialog, result_page
from .qt_util import RED, Card, Row, copy_text, id_lines, text_label


class JoinDialog(StepDialog):
    """``joined(name, connect)`` runs once the device has joined, even if the dialog was closed.

    ``failed(output)`` runs only if joining fails after the dialog was closed.
    ``protect(name)`` offers to protect the new key.
    """

    def __init__(
        self, parent: QWidget | None, tasks: TaskRunner, joined: Callable[[str, bool], object],
        failed: Callable[[str], object], protect: Callable[[str], object], uri: str = "",
    ) -> None:
        super().__init__(parent)
        self._tasks = tasks
        self._joined = joined
        self._failed = failed
        self._protect = protect
        self._busy = False  # this dialog waits for its own task

        self.uri_edit = QLineEdit()
        self.uri_edit.setPlaceholderText("pqpn://join?…")
        self.uri_edit.setAccessibleName("Invite link")
        paste = QPushButton("Paste")
        paste.clicked.connect(lambda *_: self._paste())
        line = QWidget()
        across = QHBoxLayout(line)
        across.setContentsMargins(0, 0, 0, 0)
        across.addWidget(self.uri_edit, 1)
        across.addWidget(paste)
        content = [text_label("Paste the link your administrator sent you."), line]
        self._inputs: list[QWidget] = [line]
        if shutil.which("zbarimg"):
            picture = QPushButton("Open a QR Code Picture…")
            picture.clicked.connect(lambda *_: self._pick_picture())
            content.append(picture)
            self._inputs.append(picture)
        self.name_edit = QLineEdit(backend.free_profile_name())
        self.name_edit.setAccessibleName("Name for this connection")
        content += [text_label("Name for this connection", bold=True), self.name_edit]
        self._inputs.append(self.name_edit)
        self._first = self.push(Step(
            "Join with an Invite", content, [("Cancel", self.reject), ("Continue", self._check)]
        ))
        self.continue_btn = self._first.buttons["Continue"]
        for edit in (self.uri_edit, self.name_edit):
            edit.textChanged.connect(lambda *_: self._on_edited())
        self.prefill(uri)

    def prefill(self, uri: str) -> None:
        """Take an invite link opened from elsewhere, unless one is already being checked."""
        if self.step is self._first and not self._busy:
            self.uri_edit.setText(uri)
            self.uri_edit.setCursorPosition(0)  # show its start
            self._on_edited()

    def _on_edited(self) -> None:
        self.continue_btn.setEnabled(
            bool(self.uri_edit.text().strip() and self.name_edit.text().strip()) and not self._busy
        )
        self._first.show_message("")

    # ── Step 1: the invite ───────────────────────────────────────────────

    def _paste(self) -> None:
        clipboard = QApplication.clipboard()
        if clipboard is not None:
            self.uri_edit.setText(clipboard.text().strip())

    def _pick_picture(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, "Open a QR Code Picture", "", "Pictures (*.png *.jpg *.jpeg *.webp *.bmp *.gif)"
        )
        if path:
            self._run("Reading the picture…", lambda: backend.invite_from_image(Path(path)), self._on_picture)

    def _run(self, label: str, work: Callable[[], tuple], done: Callable[..., None]) -> None:
        def finished(*result: object) -> None:
            if self.is_open:
                self._set_busy(False)
                done(*result)

        if self._tasks.run(label, work, finished):
            self._set_busy(True)
            self._first.show_message(label, error=False, busy=True)
        else:
            self._first.show_message(BUSY)

    def _set_busy(self, busy: bool) -> None:
        self._busy = busy
        for widget in self._inputs:
            widget.setEnabled(not busy)
        self._on_edited()

    def _on_picture(self, ok: bool, text: str) -> None:
        if ok:
            self.uri_edit.setText(text)
        else:
            self._first.show_message(text)

    def _check(self) -> None:
        uri, name = self.uri_edit.text().strip(), self.name_edit.text().strip()
        if "/" in name or name in (".", ".."):
            self._first.show_message("A name cannot contain “/”.")
            return
        if (backend.config_dir() / f"{name}.toml").exists():
            self._first.show_message(f"You already have a connection called “{name}”.")
            return
        self._run(
            "Asking the gateway to prove its identity…",
            lambda: backend.check_invite(uri),
            lambda ok, error, check: self._on_checked(uri, name, ok, error, check),
        )

    # ── Step 2: the gateway ──────────────────────────────────────────────

    def _on_checked(self, uri: str, name: str, ok: bool, error: str, check: InviteCheck | None) -> None:
        if not ok or check is None:
            self._first.show_message(backend.failure_text(error))
            return
        self.gateway, self.reach = Card(), Card()
        self.gateway.set_rows([
            Row(check.server, "Proved the identity named in your invite"),
            Row("Gateway ID", backend.peer_fingerprint(check.peer_id), tooltip=check.peer_id,
                buttons=(("Copy Full ID", lambda: copy_text(check.peer_id)),)),
        ])
        content: list[QWidget] = [
            self.gateway,
            text_label("If in doubt, ask your administrator to read you this ID.", dim=True),
            text_label("After Joining You Can Reach", bold=True),
        ]
        rows = [Row(route) for route in check.routes if not route.endswith("/0")]
        if check.default_route:
            warning = text_label(
                "This gateway routes ALL your traffic through itself. Join only if you trust it with that."
            )
            warning.setStyleSheet(f"color: {RED.name()};")
            content.append(warning)
            rows.insert(0, Row("All internet traffic"))
        else:
            rows.append(Row("Everything else", "Stays on your normal internet connection"))
        self.reach.set_rows(rows)
        content.append(self.reach)
        if check.dns:
            dns = Card()
            dns.set_rows([Row("DNS", ", ".join(check.dns))])
            content.append(dns)
        join = "Route All Traffic and Join" if check.default_route else "Join"
        step = self.push(Step(
            "Check the Gateway", content,
            [("Back", self.pop), (join, lambda: self._join(uri, name, check, step))],
        ))
        self.join_btn = step.buttons[join]
        if check.default_route:
            step.buttons["Back"].setDefault(True)  # Enter must not agree to this

    def _join(self, uri: str, name: str, check: InviteCheck, step: Step) -> None:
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
            if ok:
                self._show_done(name, backend.join_warning(output), backend.pending_approval(output))
                return
            for button in step.buttons.values():
                button.setEnabled(True)
            step.show_message(backend.failure_text(output))

        if not self._tasks.run(f"Joining {name}…", work, done):
            step.show_message(BUSY)
            return
        for button in step.buttons.values():
            button.setEnabled(False)
        step.show_message("Joining…", error=False, busy=True)

    # ── Step 3: done ─────────────────────────────────────────────────────

    def _show_done(self, name: str, warning: str | None, waiting_id: str | None) -> None:
        kind, title = "on", f"{name} Is Ready"
        text = "Turn it on here, or any time from your desktop’s network menu."
        if warning:
            text = "This device has joined, but NetworkManager does not have the connection yet. Connecting adds it."
        elif not backend.nm_plugin_installed():
            text = "The PQPN plugin for NetworkManager is not installed. Install it to connect from here."
        if waiting_id:
            kind, title = "busy", "Waiting for Approval"
            text = (
                "An administrator of the gateway must approve this device before it can connect. "
                "They may ask for its ID:"
            )
        content = result_page(kind, title, text)
        if waiting_id:
            device = Card()
            device.set_rows([
                Row("This Device’s ID", id_lines(waiting_id), (("Copy", lambda: copy_text(waiting_id)),))
            ])
            content.append(device)
        buttons: list[tuple[str, Callable[[], object]]] = []
        if self._can_protect(name):
            buttons.append(("Protect Its Key…", lambda: (self.reject(), self._protect(name))))
        buttons.append(("Close", self.reject))
        if not waiting_id and backend.nm_plugin_installed():
            buttons.append(("Connect Now", lambda: (self.reject(), self._joined(name, True))))
        self.replace(Step("Joined", content, buttons))

    @staticmethod
    def _can_protect(name: str) -> bool:
        try:
            return backend.can_offer_protection(
                backend.ClientProfile.load(backend.config_dir() / f"{name}.toml")
            )
        except (OSError, ValueError):
            return False
