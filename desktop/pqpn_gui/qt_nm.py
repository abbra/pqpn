"""Learn from NetworkManager when the user ends a VPN connection outside the editor."""

from __future__ import annotations

from PyQt6.QtCore import QObject, pyqtSignal, pyqtSlot
from PyQt6.QtDBus import (
    QDBusConnection,
    QDBusMessage,
    QDBusPendingCallWatcher,
    QDBusPendingReply,
)

from .backend import VPN_ACTIVATED, VPN_DISCONNECTED, VPN_ENDED_BY_USER, VPN_FAILED

_NM = "org.freedesktop.NetworkManager"
_VPN = "org.freedesktop.NetworkManager.VPN.Connection"
_ACTIVE = "org.freedesktop.NetworkManager.Connection.Active"


class VpnEnds(QObject):
    """Tell which VPN connections came up, and which ones the user ended.

    Without a system bus nothing is reported.
    """

    activated = pyqtSignal(str)
    ended_by_user = pyqtSignal(str)

    def __init__(self, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._names: dict[str, str] = {}  # object path of an active connection: its name
        self._bus = QDBusConnection.systemBus()
        # An empty path matches every connection.
        self._bus.connect(_NM, "", _VPN, "VpnStateChanged", self._on_signal)
        self._get("/org/freedesktop/NetworkManager", _NM, "ActiveConnections", self._on_active)

    def _on_active(self, paths: list[str]) -> None:
        for path in paths:
            self._get(path, _VPN, "VpnState",
                      lambda state, path=path: state == VPN_ACTIVATED and self._on_state(path, state, 0))

    def _get(self, path: str, interface: str, name: str, then) -> None:
        call = QDBusMessage.createMethodCall(_NM, path, "org.freedesktop.DBus.Properties", "Get")
        call.setArguments([interface, name])
        watcher = QDBusPendingCallWatcher(self._bus.asyncCall(call), self)

        def done() -> None:
            reply = QDBusPendingReply(watcher).reply()
            watcher.deleteLater()
            # An error if the connection has gone meanwhile, or is not a VPN.
            if reply.type() == QDBusMessage.MessageType.ReplyMessage:
                value = reply.arguments()[0]
                then(value.variant() if hasattr(value, "variant") else value)

        watcher.finished.connect(done)

    @pyqtSlot(QDBusMessage)
    def _on_signal(self, message: QDBusMessage) -> None:
        state, reason = message.arguments()
        self._on_state(message.path(), state, reason)

    def _on_state(self, path: str, state: int, reason: int) -> None:
        if state == VPN_ACTIVATED:
            self._get(path, _ACTIVE, "Id", lambda name: self._up(path, name))
        elif state in (VPN_FAILED, VPN_DISCONNECTED):
            name = self._names.pop(path, None)
            if name is not None and reason in VPN_ENDED_BY_USER:
                self.ended_by_user.emit(name)

    def _up(self, path: str, name: str) -> None:
        self._names[path] = name
        self.activated.emit(name)
