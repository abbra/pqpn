"""A Qt dialog that leads through a task one page at a time."""

from __future__ import annotations

from typing import Callable

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (
    QDialog,
    QHBoxLayout,
    QProgressBar,
    QPushButton,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from .qt_util import RED, StateIcon, scrolled, text_label

BUSY = "Another operation is still running. Try again shortly."


class Step(QWidget):
    """One page: ``content`` that scrolls, a message below it, then the buttons.

    The last of ``buttons`` is the one that Enter presses.
    """

    def __init__(self, title: str, content: list[QWidget],
                 buttons: list[tuple[str, Callable[[], object]]]) -> None:
        super().__init__()
        self.title = title
        layout = QVBoxLayout(self)
        self.content = QWidget()
        inside = QVBoxLayout(self.content)
        inside.setContentsMargins(0, 6, 0, 6)
        for widget in content:
            inside.addWidget(widget)
        inside.addStretch(1)
        layout.addWidget(scrolled(self.content), 1)
        # Outside the scrolled part, so that a long page cannot hide it.
        self.message = text_label(selectable=True)
        self.message.hide()
        self._progress = QProgressBar()
        self._progress.setRange(0, 0)
        self._progress.setTextVisible(False)
        self._progress.setFixedHeight(6)
        self._progress.hide()
        layout.addWidget(self.message)
        layout.addWidget(self._progress)
        row = QHBoxLayout()
        row.addStretch(1)
        self.buttons: dict[str, QPushButton] = {}
        for label, clicked in buttons:
            button = QPushButton(label)
            button.clicked.connect(lambda _checked=False, run=clicked: run())
            row.addWidget(button)
            self.buttons[label] = button
        layout.addLayout(row)

    def show_message(self, text: str, *, error: bool = True, busy: bool = False) -> None:
        self.message.setText(text)
        self.message.setStyleSheet(f"color: {RED.name()};" if error else "")
        self.message.setVisible(bool(text))
        self._progress.setVisible(busy)


def result_page(kind: str, title: str, text: str) -> list[QWidget]:
    """The content of a page that only tells how things are."""
    icon = StateIcon()
    icon.set_kind(kind)
    middle = QWidget()
    across = QHBoxLayout(middle)
    across.addWidget(icon)
    labels = [text_label(title, bold=True, scale=1.5), text_label(text, selectable=True)]
    for label in labels:
        label.setAlignment(Qt.AlignmentFlag.AlignHCenter)
    return [middle, *labels]


class StepDialog(QDialog):
    """``is_open`` is False once closed; while ``locked`` it cannot be closed."""

    def __init__(self, parent: QWidget | None) -> None:
        super().__init__(parent)
        self.setWindowModality(Qt.WindowModality.WindowModal)
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose, False)
        self.resize(500, 560)
        self.is_open = True
        self.locked = False
        self.finished.connect(self._on_finished)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(4, 4, 4, 4)
        self._steps = QStackedWidget()
        layout.addWidget(self._steps)

    @property
    def step(self) -> Step:
        step = self._steps.currentWidget()
        assert isinstance(step, Step)
        return step

    def push(self, step: Step) -> Step:
        """Show ``step``; ``pop`` returns to the one before it."""
        self._steps.addWidget(step)
        self._show(step)
        for button in self.findChildren(QPushButton):
            button.setAutoDefault(False)
        list(step.buttons.values())[-1].setDefault(True)
        return step

    def _show(self, step: Step) -> None:
        self._steps.setCurrentWidget(step)
        self.setWindowTitle(step.title)

    def replace(self, step: Step) -> Step:
        """Show ``step`` with no way back."""
        old = [self._steps.widget(i) for i in range(self._steps.count())]
        self.push(step)
        for widget in old:
            self._drop(widget)
        return step

    def pop(self) -> None:
        self._drop(self._steps.currentWidget())
        self._show(self.step)
        list(self.step.buttons.values())[-1].setDefault(True)

    def _drop(self, widget: QWidget | None) -> None:
        if widget is not None:
            self._steps.removeWidget(widget)
            widget.hide()
            widget.deleteLater()

    def _on_finished(self, _result: int) -> None:
        self.is_open = False

    def reject(self) -> None:
        """Escape, Close and the window's own close button all end here."""
        if not self.locked:
            super().reject()
