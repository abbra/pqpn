"""Tell the user when a VPN connection is lost, and offer to reconnect it."""

from __future__ import annotations

from typing import Callable

import gi

gi.require_version("Gtk", "4.0")
from gi.repository import Gio, GLib  # noqa: E402

from .backend import VPN_ACTIVATED, VPN_DISCONNECTED, VPN_ENDED_BY_USER, VPN_FAILED  # noqa: E402

_NM = "org.freedesktop.NetworkManager"
_VPN = "org.freedesktop.NetworkManager.VPN.Connection"
_ACTIVE = "org.freedesktop.NetworkManager.Connection.Active"

LOST_AFTER_SECS = 30


class OutageWatch:
    """Notify about connections that NetworkManager lost and did not get back.

    NetworkManager says why a VPN ended, so switching it off in Quick Settings
    is not mistaken for an outage. Nothing is said about a short interruption,
    or about a connection that never came up.
    """

    def __init__(
        self,
        profile_of: Callable[[str], str | None],
        notify: Callable[[str, str, bool], object],
        bus: Gio.DBusConnection | None = None,
    ) -> None:
        """``profile_of`` maps the name of a NetworkManager connection to ours, or None.

        ``notify`` gets the connection's name, a message, and whether to offer Reconnect.
        """
        self._profile_of = profile_of
        self._notify = notify
        self._names: dict[str, str] = {}  # object path of an active connection: its name
        self._waiting: dict[str, int] = {}  # lost connection: timer
        self._reported: set[str] = set()
        self._subscription = 0
        self._cancel = Gio.Cancellable()
        self._bus = bus
        if bus is not None:
            self._start(bus)
        else:
            Gio.bus_get(Gio.BusType.SYSTEM, self._cancel, self._on_bus)

    def _on_bus(self, _source: object, result: Gio.AsyncResult) -> None:
        try:
            self._bus = Gio.bus_get_finish(result)
        except GLib.Error:
            return  # no system bus, or closed meanwhile
        self._start(self._bus)

    def _start(self, bus: Gio.DBusConnection) -> None:
        self._subscription = bus.signal_subscribe(
            _NM, _VPN, "VpnStateChanged", None, None, Gio.DBusSignalFlags.NONE,
            lambda _bus, _sender, path, _iface, _signal, args: self._on_state(path, *args.unpack()),
        )
        self._get("/org/freedesktop/NetworkManager", _NM, "ActiveConnections", self._on_active)

    def _on_active(self, paths: list[str]) -> None:
        for path in paths:
            self._get(path, _VPN, "VpnState",
                      lambda state, path=path: state == VPN_ACTIVATED and self._on_state(path, state, 0))

    def _get(self, path: str, interface: str, name: str, then: Callable[..., object]) -> None:
        assert self._bus is not None

        def done(bus: Gio.DBusConnection, result: Gio.AsyncResult) -> None:
            try:
                value = bus.call_finish(result).unpack()[0]
            except GLib.Error:
                return  # gone meanwhile, or not a VPN
            then(value)

        self._bus.call(
            _NM, path, "org.freedesktop.DBus.Properties", "Get", GLib.Variant("(ss)", (interface, name)),
            GLib.VariantType("(v)"), Gio.DBusCallFlags.NO_AUTO_START, -1, self._cancel, done,
        )

    def _on_state(self, path: str, state: int, reason: int) -> None:
        if state == VPN_ACTIVATED:
            self._get(path, _ACTIVE, "Id", lambda name: self._up(path, name))
        elif state in (VPN_FAILED, VPN_DISCONNECTED) and path in self._names:
            name = self._names.pop(path)
            self._forget(name)
            if reason not in VPN_ENDED_BY_USER:
                self._waiting[name] = GLib.timeout_add_seconds(LOST_AFTER_SECS, self._lost, name)

    def _up(self, path: str, name: str) -> None:
        self._names[path] = name
        reported = name in self._reported
        self._forget(name)
        profile = self._profile_of(name)
        if reported and profile:
            self._notify(profile, "Connected again.", False)

    def _lost(self, name: str) -> bool:
        del self._waiting[name]
        profile = self._profile_of(name)
        if profile:
            self._reported.add(name)
            self._notify(profile, "The connection to the gateway was lost.", True)
        return GLib.SOURCE_REMOVE

    def _forget(self, name: str) -> None:
        self._reported.discard(name)
        if timer := self._waiting.pop(name, 0):
            GLib.source_remove(timer)

    def close(self) -> None:
        self._cancel.cancel()
        if self._bus is not None and self._subscription:
            self._bus.signal_unsubscribe(self._subscription)
            self._subscription = 0
        for timer in self._waiting.values():
            GLib.source_remove(timer)
        self._waiting.clear()
