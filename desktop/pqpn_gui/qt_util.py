"""Small widget helpers shared by the Qt pages."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from PyQt6.QtCore import QPointF, QRectF, Qt
from PyQt6.QtGui import QColor, QFont, QIcon, QPainter, QPen, QPixmap
from PyQt6.QtWidgets import (
    QApplication,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLayout,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

GREEN, RED, GREY = QColor("#2ec27e"), QColor("#e01b24"), QColor(128, 128, 128)


def text_label(text: str = "", *, dim: bool = False, selectable: bool = False, scale: float = 1.0,
               bold: bool = False) -> QLabel:
    """A wrapping label of plain text: gateways and other devices choose some of it, so never markup."""
    label = QLabel(text)
    label.setTextFormat(Qt.TextFormat.PlainText)
    label.setWordWrap(True)
    # Take the width there is: a 64-character ID must not push the buttons out of the window.
    policy = QSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
    policy.setHeightForWidth(True)
    label.setSizePolicy(policy)
    if dim:
        label.setStyleSheet("color: palette(placeholder-text);")
    if selectable:
        label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    font = QFont(label.font())
    font.setPointSizeF(font.pointSizeF() * scale)
    font.setBold(bold)
    label.setFont(font)
    return label


def id_lines(peer_id: str) -> str:
    """A device ID on two lines: a label breaks lines only at spaces, and would cut it off."""
    half = (len(peer_id) + 1) // 2
    return f"{peer_id[:half]}\n{peer_id[half:]}"


def dot_icon(on: bool) -> QIcon:
    """The mark of a connection in the list: green when it is up."""
    pixmap = QPixmap(24, 24)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    # The light ring keeps it visible on a selected row.
    painter.setPen(QPen(QColor(255, 255, 255, 200), 2))
    painter.setBrush(GREEN if on else QColor(150, 150, 150))
    painter.drawEllipse(3, 3, 18, 18)
    painter.end()
    icon = QIcon()
    for mode in (QIcon.Mode.Normal, QIcon.Mode.Selected, QIcon.Mode.Disabled):
        icon.addPixmap(pixmap, mode)
    return icon


class StateIcon(QWidget):
    """A coloured disc: a tick, a bar, dots or an exclamation mark. Needs no icon theme."""

    def __init__(self) -> None:
        super().__init__()
        self._kind = "busy"
        self.setFixedSize(76, 76)

    def set_kind(self, kind: str) -> None:
        self._kind = kind
        self.update()

    def paintEvent(self, _event: object) -> None:
        colour = {"on": GREEN, "error": RED}.get(self._kind, GREY)
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        disc = QColor(colour)
        disc.setAlpha(45)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(disc)
        painter.drawEllipse(QRectF(0, 0, 76, 76))
        pen = QPen(colour, 6, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin)
        painter.setPen(pen)
        painter.setBrush(colour)
        if self._kind == "on":
            painter.drawPolyline([QPointF(24, 39), QPointF(34, 49), QPointF(53, 28)])
        elif self._kind == "error":
            painter.drawLine(QPointF(38, 22), QPointF(38, 42))
            painter.drawPoint(QPointF(38, 54))
        elif self._kind == "busy":
            for x in (24, 38, 52):
                painter.drawPoint(QPointF(x, 38))
        else:
            painter.drawLine(QPointF(26, 38), QPointF(50, 38))


@dataclass
class Row:
    """One line of a ``Card``. ``key`` says what it is about, so that updates can keep its widgets."""

    title: str
    detail: str = ""
    buttons: tuple[tuple[str, Callable[[], object]], ...] = ()
    note: str = ""  # shown at the right
    key: str = ""
    tooltip: str = ""


class Card(QFrame):
    """A framed list of rows, each with its buttons at the right."""

    def __init__(self) -> None:
        super().__init__()
        self.setObjectName("card")
        self.setStyleSheet(
            "#card { background: palette(base); border: 1px solid rgba(128, 128, 128, 70); border-radius: 8px; }"
        )
        self._layout = QVBoxLayout(self)
        self._layout.setContentsMargins(0, 0, 0, 0)
        self._layout.setSpacing(0)
        self._shape: list[tuple] = []
        self.rows: list[Row] = []
        self._labels: list[tuple[QLabel, QLabel, QLabel]] = []
        self.buttons: dict[tuple[str, str], QPushButton] = {}
        self._callbacks: dict[tuple[str, str], Callable[[], object]] = {}

    def set_rows(self, rows: list[Row], empty: str = "") -> None:
        """Show ``rows``, or the text ``empty`` without any. Keeps focus and scrolling if possible."""
        self.rows = rows
        shown = rows or ([Row(empty)] if empty else [])
        self.setVisible(bool(shown))
        shape = [(r.key or r.title, bool(r.detail), bool(r.note), [b[0] for b in r.buttons]) for r in shown]
        if shape != self._shape:
            self._shape = shape
            self._rebuild(shown)
        for row, (title, detail, note) in zip(shown, self._labels):
            title.setText(row.title)
            title.setToolTip(row.tooltip)
            detail.setText(row.detail)
            note.setText(row.note)
            for label, clicked in row.buttons:
                btn_key = (row.key or row.title, label)
                self._callbacks[btn_key] = clicked
                if btn_key in self.buttons:
                    self.buttons[btn_key].setAccessibleName(f"{label} {row.title}")

    def _rebuild(self, rows: list[Row]) -> None:
        clear_layout(self._layout)
        self._labels.clear()
        self.buttons.clear()
        self._callbacks.clear()
        for index, row in enumerate(rows):
            if index:
                line = QFrame()
                line.setFixedHeight(1)
                line.setStyleSheet("background: rgba(128, 128, 128, 50);")
                self._layout.addWidget(line)
            widget = QWidget()
            across = QHBoxLayout(widget)
            across.setContentsMargins(12, 8, 12, 8)
            texts = QVBoxLayout()
            texts.setSpacing(2)
            title, detail = text_label(selectable=True), text_label(dim=True, selectable=True, scale=0.9)
            texts.addWidget(title)
            texts.addWidget(detail)
            detail.setVisible(bool(row.detail))
            across.addLayout(texts, 1)
            note = QLabel()
            note.setTextFormat(Qt.TextFormat.PlainText)
            note.setStyleSheet("color: palette(placeholder-text);")
            note.setVisible(bool(row.note))
            across.addWidget(note)
            for label, clicked in row.buttons:
                btn_key = (row.key or row.title, label)
                self._callbacks[btn_key] = clicked
                button = QPushButton(label)
                button.setAccessibleName(f"{label} {row.title}")
                button.clicked.connect(lambda _checked=False, k=btn_key: self._callbacks[k]())
                across.addWidget(button, 0, Qt.AlignmentFlag.AlignVCenter)
                self.buttons[btn_key] = button
            self._labels.append((title, detail, note))
            self._layout.addWidget(widget)


def clear_layout(layout: QLayout) -> None:
    while (item := layout.takeAt(0)) is not None:
        if (widget := item.widget()) is not None:
            widget.hide()
            widget.deleteLater()


def scrolled(content: QWidget) -> QScrollArea:
    """``content`` in an area that scrolls down, never sideways."""
    area = QScrollArea()
    area.setWidgetResizable(True)
    area.setFrameShape(QFrame.Shape.NoFrame)
    area.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
    area.setWidget(content)
    # Show the page behind it: a tab has another colour than the window in many styles.
    for widget in (area.viewport(), content):
        widget.setAutoFillBackground(False)
    return area


def copy_text(text: str) -> None:
    clipboard = QApplication.clipboard()
    if clipboard is not None:
        clipboard.setText(text)
