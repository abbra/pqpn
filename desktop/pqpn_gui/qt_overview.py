"""The main page of a connection in Qt: its state, what it reaches and its details."""

from __future__ import annotations

from typing import Callable

from PyQt6.QtCore import QUrl, Qt
from PyQt6.QtGui import QDesktopServices
from PyQt6.QtWidgets import QCheckBox, QHBoxLayout, QPushButton, QToolButton, QVBoxLayout, QWidget

from . import backend
from .backend import ClientProfile, Overview, Scope
from .qt_util import Card, Row, StateIcon, copy_text, scrolled, text_label

_PRIMARY = """
QPushButton { background: palette(highlight); color: palette(highlighted-text); border: 2px solid transparent;
              border-radius: 6px; padding: 7px 28px; font-weight: 600; }
QPushButton:hover, QPushButton:focus { border-color: palette(text); }
QPushButton:disabled { background: rgba(128, 128, 128, 90); color: palette(placeholder-text); }
"""
_PLAIN = "QPushButton { padding: 7px 28px; }"


class OverviewPage(QWidget):
    def __init__(
        self,
        on_action: Callable[[str], object],
        on_manage: Callable[[], object],
        on_protect: Callable[[], object],
        status: Callable[[str], object],
    ) -> None:
        super().__init__()
        self._on_manage = on_manage
        self._on_protect = on_protect
        self._status = status
        self.action = ""
        self._viewer_windows: list[object] = []

        content = QWidget()
        sides = QHBoxLayout(content)
        column = QWidget()
        column.setMaximumWidth(620)
        sides.addStretch(1)
        sides.addWidget(column, 20)
        sides.addStretch(1)
        layout = QVBoxLayout(column)
        layout.setSpacing(8)

        centre = Qt.AlignmentFlag.AlignHCenter
        self._icon = StateIcon()
        layout.addWidget(self._icon, 0, centre)
        self.title_label = text_label(scale=1.9, bold=True)
        self.text_label = text_label(dim=True)
        for label in (self.title_label, self.text_label):
            label.setAlignment(centre)
            layout.addWidget(label)
        self.button = QPushButton()
        self.button.clicked.connect(lambda *_: on_action(self.action))
        layout.addWidget(self.button, 0, centre)

        self._sound_check = QCheckBox("Forward sound (RDP audio)")
        self._sound_check.setChecked(True)
        self._sound_check.setVisible(False)
        self._headings = {}
        self.cards = {}
        for name, heading in (
            ("error", ""),
            ("reach", "You Can Reach"),
            ("shares", "Shared with You"),
            ("screenshare", "Remote Graphics"),
        ):
            self._headings[name] = text_label(heading, bold=True)
            self.cards[name] = Card()
            layout.addSpacing(4)
            layout.addWidget(self._headings[name])
            if name == "screenshare":
                layout.addWidget(self._sound_check)
            layout.addWidget(self.cards[name])
        layout.addSpacing(4)
        self.more = Card()
        layout.addWidget(self.more)
        self.details_button = QToolButton()
        self.details_button.setText("Connection Details")
        self.details_button.setCheckable(True)
        self.details_button.setAutoRaise(True)
        self.details_button.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self.details_button.setArrowType(Qt.ArrowType.RightArrow)
        self.details_button.toggled.connect(self._show_details_card)
        layout.addWidget(self.details_button)
        self.details = Card()
        layout.addWidget(self.details)
        layout.addStretch(1)

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.addWidget(scrolled(content))

    def _show_details_card(self, shown: bool) -> None:
        self.details_button.setArrowType(Qt.ArrowType.DownArrow if shown else Qt.ArrowType.RightArrow)
        self.details.setVisible(shown)

    def show_state(self, view: Overview, enabled: bool) -> None:
        self.action = view.action
        self._icon.set_kind(view.kind)
        self.title_label.setText(view.title)
        self.text_label.setText(view.text)
        self.text_label.setVisible(bool(view.text))
        usable = enabled and bool(view.action)
        if self.button.hasFocus() and not usable:
            self.setFocus()  # kept here meanwhile, or Qt would move it to another button
        self.button.setText(view.button)
        self.button.setVisible(bool(view.button))
        self.button.setEnabled(usable)
        if self.hasFocus() and usable:
            self.button.setFocus()
        style = _PLAIN if view.action == "disconnect" else _PRIMARY
        if self.button.styleSheet() != style:
            self.button.setStyleSheet(style)

    def show_protection(self, prof: ClientProfile) -> None:
        """Say whether the key is protected, or offer it where that can work."""
        rows = []
        if backend.is_protected(prof):
            rows.append(Row("Key Protection", "This device\u2019s key is protected by kuipa"))
        elif backend.can_offer_protection(prof):
            rows.append(Row(
                "Protect the Key",
                "It is an ordinary file now. kuipa can bind it to this computer or a security key.",
                (("Protect\u2026", self._on_protect),),
            ))
        rows.append(Row(
            "Manage Gateway", "Sessions, devices, screenshare and invites",
            (("Manage\u2026", self._on_manage),),
        ))
        self.more.set_rows(rows)

    def show_details(
        self, prof: ClientProfile, device_id: str, scope: Scope | None, error: str
    ) -> None:
        """Show the rows below the state; ``scope`` is None unless connected."""
        self._show("error", [Row("Error Details", error, (self._copy(error),), key=error)] if error else [])
        self._show("reach", [Row(t, text) for t, text, _icon in backend.reach_rows(scope)] if scope else [])
        shares = []
        for share in backend.share_rows(scope.shares) if scope else []:
            left = f"{share['minutes']} minute{'' if share['minutes'] == 1 else 's'} left"
            host = share["host"]
            shares.append(Row(
                share["name"], f"From {share['owner']}  \u00b7  {left}",
                (self._copy(host), ("Open", lambda host=host: QDesktopServices.openUrl(QUrl(f"http://{host}/")))),
                key=f"{share['name']} {host}",
            ))
        if scope and scope.looked_up and scope.shares is None:
            shares.append(Row("Unknown", "The gateway did not say what is shared with you."))
        self._show("shares", shares)
        ss_rows: list[Row] = []
        ss_hosts: list[dict] = []
        if scope:
            ss_hosts, ss_sessions = backend.screenshare_overview_rows(
                scope.screenshare_hosts, scope.screenshare_sessions
            )
            for host in ss_hosts:
                profs_txt = ", ".join(host["profiles"]) if host["profiles"] else "desktop"
                sub = f"Profiles: {profs_txt}  \u00b7  {host['active_sessions']}/{host['max_sessions']} sessions"
                ss_rows.append(Row(
                    host["name"],
                    sub,
                    (("Connect", lambda p=prof, h=host: self._launch_screenshare(
                        p,
                        host=h["selector"],
                        session_profile=h["default_profile"],
                        audio=self._sound_check.isChecked(),
                    )),),
                    key=f"host:{host['peer_id'] or host['name']}",
                ))
            for sess in ss_sessions:
                sub = f"State: {sess['state']}"
                if sess["view_only"]:
                    sub += "  \u00b7  view-only"
                if sess.get("audio"):
                    sub += "  \u00b7  audio"
                ss_rows.append(Row(
                    f"{sess['host_name']} \u2014 {sess['profile']}",
                    sub,
                    (("Reattach", lambda p=prof, s=sess: self._launch_screenshare(
                        p, session_id=s["session_id"], takeover=(s["state"] == "active")
                    )),),
                    key=f"sess:{sess['session_id']}",
                ))
        self._sound_check.setVisible(bool(ss_hosts))
        self._show("screenshare", ss_rows)
        details = [
            Row(title, text, (self._copy(full),) if full else (), key=f"{title} {full}", tooltip=full)
            for title, text, full in backend.detail_rows(prof, device_id, scope)
        ]
        if scope and scope.latency_ms is not None:
            details.append(Row("Latency", f"{scope.latency_ms} ms"))
        self.details.set_rows(details)
        self.details.setVisible(self.details_button.isChecked())
        self._order_focus()

    def _order_focus(self) -> None:
        """Tab goes down the page; Qt would go by when the buttons were made."""
        chain: list[QWidget] = [self.button]
        for card in (*self.cards.values(), self.more):
            chain += card.buttons.values()
        chain += [self.details_button, *self.details.buttons.values()]
        for before, after in zip(chain, chain[1:]):
            QWidget.setTabOrder(before, after)

    def _show(self, name: str, rows: list[Row]) -> None:
        self.cards[name].set_rows(rows)
        self._headings[name].setVisible(bool(rows and self._headings[name].text()))

    def _copy(self, text: str) -> tuple[str, Callable[[], object]]:
        return "Copy", lambda: (copy_text(text), self._status("Copied"))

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
            self._status(label)
            return
        try:
            from .qt_viewer import QtScreenshareWindow

            win = QtScreenshareWindow(cmd=cmd, title_hint=f"PQPN {label}")
            self._viewer_windows.append(win)
            win.closed_window.connect(
                lambda w: self._viewer_windows.remove(w) if w in self._viewer_windows else None
            )
            win.show()
            self._status(f"Opening integrated PQPN IronRDP viewer for {label}…")
            return
        except Exception:
            pass
        _ok, msg = backend.launch_screenshare(
            prof,
            host=host,
            session_profile=session_profile,
            session_id=session_id,
            takeover=takeover,
            audio=audio,
        )
        self._status(msg)
