"""Protect a connection's key with a kuipa seal: one Qt dialog."""

from __future__ import annotations

from typing import Callable

from PyQt6.QtWidgets import QComboBox, QLineEdit, QRadioButton, QWidget

from . import backend
from .backend import ClientProfile, Protection, TaskRunner
from .qt_steps import BUSY, Step, StepDialog, result_page
from .qt_util import Card, Row, text_label

_TITLE = "Protect the Key"


class ProtectDialog(StepDialog):
    """``protected()`` runs once the key is protected."""

    def __init__(self, parent: QWidget | None, tasks: TaskRunner, prof: ClientProfile,
                 protected: Callable[[], object]) -> None:
        super().__init__(parent)
        self._tasks = tasks
        self._prof = prof
        self._protected = protected
        self.unlock = ""
        self.check()

    # ── Can it be done? ──────────────────────────────────────────────────

    def check(self) -> None:
        step = self.replace(Step(_TITLE, [], [("Cancel", self.reject)]))
        step.show_message("Asking kuipa and the gateway…", error=False, busy=True)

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
            self._show_problem(BUSY)

    def _show_problem(self, text: str) -> None:
        self.replace(Step(
            _TITLE, result_page("error", "Not Possible Yet", text),
            [("Close", self.reject), ("Try Again", self.check)],
        ))

    # ── What opens it ────────────────────────────────────────────────────

    def _show_choice(self, found: Protection) -> None:
        self._is_new = not found.device
        content: list[QWidget] = [
            text_label("The key that identifies this device is now an ordinary file. "
                       "Protected, it cannot be used by someone who only copies it."),
            text_label("What Opens the Key?" if self._is_new else "The Key Will Be Opened By", bold=True),
        ]
        self.choice_buttons: dict[str, QRadioButton] = {}
        if self._is_new:
            for unlock in found.choices():
                title, text = backend.UNLOCK_TEXT[unlock]
                radio = QRadioButton(title)
                radio.setAccessibleDescription(text)
                radio.toggled.connect(lambda on, unlock=unlock: on and self._choose(unlock))
                self.choice_buttons[unlock] = radio
                content += [radio, text_label(text, dim=True, scale=0.9)]
        else:
            title, text = backend.UNLOCK_TEXT[found.device]
            card = Card()
            card.set_rows([Row(title, f"{text} kuipa already uses this on this computer.".strip())])
            content.append(card)

        self._secret_label = text_label(bold=True)
        self.secret_edit, self.again_edit = QLineEdit(), QLineEdit()
        self.again_edit.setPlaceholderText("The same passphrase again")
        self.again_edit.setAccessibleName("The same passphrase again")
        for edit in (self.secret_edit, self.again_edit):
            edit.setEchoMode(QLineEdit.EchoMode.Password)
            edit.textChanged.connect(lambda *_: self._on_edited())
        content += [self._secret_label, self.secret_edit, self.again_edit]

        # Seals can have members and other rules: worth a choice only to those who made some.
        self.seal_box = QComboBox()
        self.seal_box.setAccessibleName("Seal")
        self.seal_box.addItems(list(dict.fromkeys([found.seal, *found.seals])))
        if self.seal_box.count() > 1:
            content += [
                text_label("Seal", bold=True), self.seal_box,
                text_label("Its rules decide who and what can open the key.", dim=True, scale=0.9),
            ]
        content.append(text_label(f"Keep in mind: {backend.LOST_KEY_TEXT}", dim=True))

        step = self.replace(Step(_TITLE, content, [("Cancel", self.reject), ("Protect", self._protect)]))
        self.protect_btn = step.buttons["Protect"]
        if self.choice_buttons:
            next(iter(self.choice_buttons.values())).setChecked(True)
        else:
            self._choose(found.device)

    def _choose(self, unlock: str) -> None:
        self.unlock = unlock
        label = {"security-key": "Security key PIN, if it has one", "token": "Token PIN"}.get(unlock, "Passphrase")
        self._secret_label.setText(label)
        self.secret_edit.setAccessibleName(label)
        # What was typed for one choice is no answer to another.
        self.secret_edit.clear()
        self.again_edit.clear()
        self._secret_label.setVisible(unlock != "tpm")
        self.secret_edit.setVisible(unlock != "tpm")
        self.again_edit.setVisible(self._asks_twice())
        self._on_edited()

    def _asks_twice(self) -> bool:
        return self.unlock == "passphrase" and self._is_new

    def _on_edited(self) -> None:
        secret = self.secret_edit.text()
        ready = bool(secret) or self.unlock in ("tpm", "security-key", "other")
        if self._asks_twice():
            ready = ready and secret == self.again_edit.text()
        self.protect_btn.setEnabled(ready)

    def _protect(self) -> None:
        step = self.step
        unlock, seal = self.unlock, self.seal_box.currentText()
        secret = "" if unlock == "tpm" else self.secret_edit.text()

        def done(ok: bool, text: str) -> None:
            self.locked = False
            if ok:
                self._protected()
                self._show_done(text)
                return
            step.content.setEnabled(True)
            step.buttons["Cancel"].setEnabled(True)
            self._on_edited()
            step.show_message(backend.failure_text(text))

        if not self._tasks.run(
            "Protecting the key…", lambda: backend.protect_key(self._prof, unlock, seal, secret), done
        ):
            step.show_message(BUSY)
            return
        self.locked = True
        step.content.setEnabled(False)
        for button in step.buttons.values():
            button.setEnabled(False)
        text = "Protecting the key and connecting with it to check it…"
        if unlock == "security-key":
            text = "Touch your security key each time it blinks. This takes several touches the first time."
        step.show_message(text, error=False, busy=True)

    # ── Done ─────────────────────────────────────────────────────────────

    def _show_done(self, warning: str) -> None:
        text = "The gateway accepted the protected key, and the unprotected file is deleted."
        self.replace(Step(
            _TITLE, result_page("error" if warning else "on", "The Key Is Protected", warning or text),
            [("Close", self.reject)],
        ))
