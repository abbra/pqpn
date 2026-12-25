"""Small widget helpers shared by the GTK pages."""

from __future__ import annotations

from typing import Callable

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gdk, Gtk  # noqa: E402

_CSS = """
.pqpn-state { border-radius: 99px; padding: 18px; }
.pqpn-state.on { background: alpha(@success_color, 0.16); color: @success_color; }
.pqpn-state.off, .pqpn-state.busy { background: alpha(@window_fg_color, 0.08); color: alpha(@window_fg_color, 0.55); }
.pqpn-state.error { background: alpha(@error_color, 0.14); color: @error_color; }
.pqpn-dot { border-radius: 9px; min-width: 9px; min-height: 9px; background: alpha(@window_fg_color, 0.25); }
.pqpn-dot.on { background: @success_color; }
"""


def install_css() -> None:
    display = Gdk.Display.get_default()
    if display is not None:
        provider = Gtk.CssProvider()
        provider.load_from_string(_CSS)
        Gtk.StyleContext.add_provider_for_display(
            display, provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
        )


def copy_text(text: str) -> None:
    display = Gdk.Display.get_default()
    if display is not None:
        display.get_clipboard().set(text)


def info_row(title: str, subtitle: str = "", icon: str = "", *, prop: bool = False) -> Adw.ActionRow:
    """A row of plain text: gateways and other devices choose some of it, so it is never markup."""
    row = Adw.ActionRow(use_markup=False, subtitle_lines=0)
    row.set_title(title)  # only now: as constructor arguments they may be parsed as markup
    row.set_subtitle(subtitle)
    if icon:
        row.add_prefix(Gtk.Image(icon_name=icon))
    if prop:
        row.add_css_class("property")
    return row


def icon_button(icon: str, tooltip: str, clicked: Callable[[], object]) -> Gtk.Button:
    btn = Gtk.Button(icon_name=icon, tooltip_text=tooltip, valign=Gtk.Align.CENTER)
    btn.add_css_class("flat")
    btn.connect("clicked", lambda *_: clicked())
    return btn


def pill_button(label: str, clicked: Callable[[], object], *css: str) -> Gtk.Button:
    btn = Gtk.Button(label=label, halign=Gtk.Align.CENTER)
    for name in ("pill", *css):
        btn.add_css_class(name)
    btn.connect("clicked", lambda *_: clicked())
    return btn
