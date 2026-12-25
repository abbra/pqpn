"""Standalone Qt6 (PyQt6) configuration editor for PQPN (KDE Plasma & Qt desktops)."""

from __future__ import annotations

import shlex
import sys
from dataclasses import replace
from pathlib import Path
from typing import Callable

from PyQt6.QtCore import QSize, QTimer, QUrl, Qt, pyqtSignal
from PyQt6.QtGui import QDesktopServices, QIcon, QKeySequence, QShortcut
from PyQt6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPushButton,
    QSizePolicy,
    QSpinBox,
    QSplitter,
    QStackedWidget,
    QSystemTrayIcon,
    QTabWidget,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from . import backend
from .backend import ClientProfile
from .qt_admin import QtAdminPane
from .qt_nm import VpnEnds
from .qt_overview import OverviewPage
from .qt_util import copy_text, dot_icon, text_label


def app_icon() -> QIcon:
    """The PQPN icon: installed, else from the source tree, else a generic VPN icon."""
    source = Path(__file__).resolve().parents[1] / "org.pqpn.Editor.svg"
    for icon in (QIcon.fromTheme("org.pqpn.Editor"), QIcon(str(source))):
        # An SVG file without the qtsvg plugin gives a non-null icon that draws nothing.
        if not icon.pixmap(32, 32).isNull():
            return icon
    return QIcon.fromTheme("network-vpn")


class PqpnQtWindow(QMainWindow):
    _dispatch_status = pyqtSignal(object)

    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("PQPN")
        self._dots = {on: dot_icon(on) for on in (False, True)}
        self.resize(920, 660)

        self._profiles: list[ClientProfile] = []
        self._current: ClientProfile | None = None
        self._clean: ClientProfile | None = None  # form values as loaded; None: nothing to lose
        self._loading = False
        self._nm_active = False
        self._cli_active = False
        self._state: tuple = ("checking", backend.NOT_CONNECTED, None, None)
        self._failures: dict[str, str] = {}  # connection name: output of its failed connect
        self._connecting = ""  # name of the connection a running task connects or disconnects
        self._active_names: set[str] = set()
        self._device_id = ""
        self._outage = backend.NmOutageTracker()
        self._status_name = ""
        self._vpn_ends = VpnEnds(self)
        self._vpn_ends.activated.connect(lambda con: con == self._status_name and self._outage.activated())
        self._vpn_ends.ended_by_user.connect(
            lambda con: con == self._status_name and self._outage.ended_by_user()
        )
        self._tray = None
        self._quitting = False

        self._root = QStackedWidget()
        self.setCentralWidget(self._root)
        self._root.addWidget(self._build_welcome())
        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.setChildrenCollapsible(False)
        self._root.addWidget(splitter)

        # ── Left sidebar: connections ────────────────────────────────────
        left = QWidget()
        left_layout = QVBoxLayout(left)
        self._list = QListWidget()
        self._list.setIconSize(QSize(11, 11))
        self._list.currentRowChanged.connect(self._on_row_changed)
        left_layout.addWidget(self._list)
        list_btns = QHBoxLayout()
        join_btn = QPushButton("Join…")
        join_btn.setToolTip("Join a gateway with an invite")
        join_btn.clicked.connect(lambda *_: self._on_join_invite())
        new_btn = QPushButton("New…")
        new_btn.setToolTip("Set up a connection by hand")
        new_btn.clicked.connect(self._on_new_profile)
        list_btns.addWidget(join_btn)
        list_btns.addWidget(new_btn)
        left_layout.addLayout(list_btns)
        splitter.addWidget(left)

        # ── Right panel: one page at a time under a header ───────────────
        right = QWidget()
        right_layout = QVBoxLayout(right)
        header = QHBoxLayout()
        self._back_btn = QToolButton()
        self._back_btn.setText("Back")
        self._back_btn.setArrowType(Qt.ArrowType.LeftArrow)
        self._back_btn.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self._back_btn.setAutoRaise(True)
        self._back_btn.clicked.connect(lambda *_: self._go_back())
        self._page_title = text_label(bold=True, scale=1.15)
        self._menu_btn = QToolButton()
        self._menu_btn.setText("More")
        self._menu_btn.setToolTip("More for this connection")
        self._menu_btn.setAutoRaise(True)
        self._menu_btn.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        header.addWidget(self._back_btn)
        header.addWidget(self._page_title, 1)
        header.addWidget(self._menu_btn)
        right_layout.addLayout(header)
        self._pages = QStackedWidget()
        right_layout.addWidget(self._pages, 1)
        self._overview = OverviewPage(
            self._on_overview_action, lambda: self._show_page(self._admin_pane), self._on_protect, self._status
        )
        self._pages.addWidget(self._overview)
        self._edit_page = QWidget()
        edit_layout = QVBoxLayout(self._edit_page)
        edit_layout.setContentsMargins(0, 0, 0, 0)
        self._configure = configure = QTabWidget()
        edit_layout.addWidget(configure)
        self._pages.addWidget(self._edit_page)

        # Tab 1: Gateway & Identity
        conn_tab = QWidget()
        conn_layout = QVBoxLayout(conn_tab)

        gw_box = QGroupBox("Gateway")
        gw_form = QFormLayout(gw_box)
        gw_form.setLabelAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop)
        self._server = QLineEdit()
        self._server.setPlaceholderText("vpn.example.com:8444")
        self._peer_id = QLineEdit()
        self._peer_id.setPlaceholderText("64-character hex SHA-256 PeerId")
        self._sni = QLineEdit()
        self._sni.setPlaceholderText("(optional, defaults to gateway host)")
        self._ca_cert = QLineEdit()
        ca_row = self._with_browse(self._ca_cert, "Select CA Certificate PEM")
        gw_form.addRow("Gateway (host:port):", self._server)
        gw_form.addRow("Gateway Peer ID:", self._peer_id)
        gw_form.addRow("TLS SNI:", self._sni)
        gw_form.addRow("CA Certificate:", ca_row)
        conn_layout.addWidget(gw_box)

        id_box = QGroupBox("Client Identity && Post-Quantum Crypto")
        id_form = QFormLayout(id_box)
        id_form.setLabelAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop)
        self._suite = QComboBox()
        self._suite.addItem("768 — ML-KEM-768 / ML-DSA-65 / AES-256-GCM", "768")
        self._suite.addItem("1024 — ML-KEM-1024 / ML-DSA-87 / AES-256-GCM", "1024")
        self._identity = QLineEdit()
        self._identity.textChanged.connect(self._refresh_client_peer_id)
        id_row_w = QWidget()
        id_row = QHBoxLayout(id_row_w)
        id_row.setContentsMargins(0, 0, 0, 0)
        id_row.addWidget(self._identity)
        id_browse = QPushButton("Browse…")
        id_browse.clicked.connect(lambda: self._browse_into(self._identity, "Select identity.json"))
        id_gen = QPushButton("Generate")
        id_gen.clicked.connect(self._on_generate_keys)
        self._protect_btn = QPushButton("Protect…")
        self._protect_btn.setToolTip("Protect this key with kuipa: bind it to this computer or a security key")
        self._protect_btn.clicked.connect(self._on_protect)
        id_row.addWidget(id_browse)
        id_row.addWidget(id_gen)
        id_row.addWidget(self._protect_btn)

        self._client_peer = QLineEdit()
        self._client_peer.setReadOnly(True)
        peer_w = QWidget()
        peer_row = QHBoxLayout(peer_w)
        peer_row.setContentsMargins(0, 0, 0, 0)
        peer_row.addWidget(self._client_peer)
        copy_btn = QPushButton("Copy Authorize Cmd")
        copy_btn.clicked.connect(self._on_copy_authorize)
        peer_row.addWidget(copy_btn)

        self._client_cert = QLineEdit()
        self._client_cert.setPlaceholderText("Optional ML-DSA X.509 certificate PEM")
        id_form.addRow("Cipher Suite:", self._suite)
        id_form.addRow("Identity Key:", id_row_w)
        id_form.addRow(
            "Client Certificate:",
            self._with_browse(self._client_cert, "Select Client Certificate PEM"),
        )
        id_form.addRow("Client Peer ID:", peer_w)
        conn_layout.addWidget(id_box)
        conn_layout.addStretch(1)
        configure.addTab(conn_tab, "Connection")

        # Tab 2: Routing & Mode
        route_tab = QWidget()
        route_form = QFormLayout(route_tab)
        route_form.setLabelAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop)
        self._routes = QLineEdit()
        self._routes.setPlaceholderText("10.100.0.0/16, 192.168.50.0/24")
        self._exclude = QLineEdit()
        self._exclude.setPlaceholderText("192.168.0.0/16, 127.0.0.0/8 (proxy mode)")
        self._shards = QSpinBox()
        self._shards.setRange(1, 16)
        self._netns = QCheckBox("Use rootless L3 network namespace (--netns) by default in CLI")
        self._tun = QCheckBox("Use host-wide L3 TUN interface (--tun, requires root)")
        self._exit_node = QCheckBox("Use as exit node (--exit-node, route all IPv4 traffic)")
        self._ifname = QLineEdit()
        self._proxy = QLineEdit()
        route_form.addRow("Extra Tunneled Routes:", self._routes)
        route_form.addRow("Excluded Routes:", self._exclude)
        route_form.addRow("Parallel Shards (1–16):", self._shards)
        route_form.addRow("", self._netns)
        route_form.addRow("", self._tun)
        route_form.addRow("", self._exit_node)
        route_form.addRow("TUN Interface Name:", self._ifname)
        route_form.addRow("Local Proxy Listen:", self._proxy)
        configure.addTab(route_tab, "Routing && Mode")

        preview = QWidget()
        preview_layout = QVBoxLayout(preview)
        preview_box = QGroupBox("Routing preview")
        preview_form = QFormLayout(preview_box)
        preview_form.setLabelAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop)
        preview_notice = QLabel(
            "Unsaved form values, not active routes. Gateway routes, system routing and "
            "authorization are unknown. Proxy exclusions do not apply to NetworkManager."
        )
        preview_notice.setWordWrap(True)
        preview_form.addRow(preview_notice)
        self._preview_lans = QLineEdit()
        self._preview_lans.setPlaceholderText("Local LAN CIDRs, entered manually")
        preview_form.addRow("Local LAN CIDRs:", self._preview_lans)
        self._preview_ipv4 = QLabel()
        self._preview_ipv6 = QLabel()
        self._preview_overlaps = QLabel()
        for title, label in (("IPv4:", self._preview_ipv4), ("IPv6:", self._preview_ipv6),
                             ("Overlap warnings:", self._preview_overlaps)):
            label.setWordWrap(True)
            label.setTextFormat(Qt.TextFormat.PlainText)
            label.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.MinimumExpanding)
            label.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop)
            preview_form.addRow(title, label)
        preview_layout.addWidget(preview_box)
        preview_layout.addStretch(1)
        for edit in (self._routes, self._exclude, self._preview_lans):
            edit.textChanged.connect(self._refresh_routing_preview)
        self._exit_node.toggled.connect(self._refresh_routing_preview)

        # Tab 3: FreeIPA & kuipa
        kuipa_tab = QWidget()
        kuipa_layout = QVBoxLayout(kuipa_tab)
        seal_box = QGroupBox("kuipa Sealed Identity (kuipa seal open)")
        seal_form = QFormLayout(seal_box)
        seal_form.setLabelAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop)
        self._kuipa_bin = QLineEdit()
        self._kuipa_bin.setPlaceholderText("kuipa")
        self._kuipa_pw = QLineEdit()
        self._kuipa_pin = QLineEdit()
        self._kuipa_req = QLineEdit()
        self._kuipa_req.setPlaceholderText("Optional approval request ID")
        seal_form.addRow("kuipa Binary:", self._kuipa_bin)
        seal_form.addRow(
            "Passphrase File:",
            self._with_browse(self._kuipa_pw, "Select kuipa Passphrase File"),
        )
        seal_form.addRow(
            "Passkey PIN File:",
            self._with_browse(self._kuipa_pin, "Select kuipa Passkey PIN File"),
        )
        seal_form.addRow("Approval Request ID:", self._kuipa_req)
        kuipa_layout.addWidget(seal_box)

        enroll_box = QGroupBox("Unenrolled Host Bootstrap (kuipa enroll)")
        enroll_form = QFormLayout(enroll_box)
        enroll_form.setLabelAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop)
        self._kuipa_enroll_file = QLineEdit()
        self._kuipa_enroll_file.setPlaceholderText("Path to ipa-ku1 / ipa-ku2 enrollment string file")
        self._kuipa_enroll_srv = QLineEdit()
        self._kuipa_enroll_srv.setPlaceholderText("Optional (auto-discovered from gateway)")
        self._kuipa_enroll_host = QLineEdit()
        self._kuipa_enroll_host.setPlaceholderText("Optional host FQDN override")
        self._kuipa_voucher = QLineEdit()
        enroll_form.addRow(
            "Enrollment String File:",
            self._with_browse(self._kuipa_enroll_file, "Select kuipa Enrollment String File"),
        )
        enroll_form.addRow("IPA Server Name:", self._kuipa_enroll_srv)
        enroll_form.addRow("Hostname Override:", self._kuipa_enroll_host)
        enroll_form.addRow(
            "Voucher File:",
            self._with_browse(self._kuipa_voucher, "Select kuipa Enrollment Voucher File"),
        )
        kuipa_layout.addWidget(enroll_box)
        kuipa_layout.addStretch(1)
        configure.addTab(kuipa_tab, "FreeIPA && kuipa")

        # Tab 3: NetworkManager
        nm_tab = QWidget()
        nm_layout = QVBoxLayout(nm_tab)
        nm_box = QGroupBox("NetworkManager Integration")
        nm_form = QFormLayout(nm_box)
        nm_form.setLabelAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop)
        self._nm_status = QLabel("Checking…")
        self._nm_inline = QCheckBox(
            "Store all settings inline in NetworkManager vpn.data (instead of referencing .toml)"
        )
        nm_form.addRow("Status:", self._nm_status)
        nm_form.addRow("", self._nm_inline)

        nm_btns = QHBoxLayout()
        self._nm_sync_btn = QPushButton("Sync to NetworkManager")
        self._nm_sync_btn.clicked.connect(self._on_nm_sync)
        nm_export_btn = QPushButton("Export .nmconnection…")
        nm_export_btn.clicked.connect(self._on_nm_export)
        nm_btns.addWidget(self._nm_sync_btn)
        nm_btns.addWidget(nm_export_btn)
        nm_form.addRow(nm_btns)

        nm_layout.addWidget(nm_box)
        nm_layout.addStretch(1)
        configure.addTab(nm_tab, "NetworkManager")

        configure.addTab(preview, "Routing Preview")

        bottom = QHBoxLayout()
        bottom.addStretch(1)
        check_btn = QPushButton("Check Config")
        check_btn.clicked.connect(self._on_check)
        save_btn = QPushButton("Save")
        save_btn.setDefault(True)
        save_btn.clicked.connect(self._on_save)
        bottom.addWidget(check_btn)
        bottom.addWidget(save_btn)
        edit_layout.addLayout(bottom)

        self._admin_pane = QtAdminPane(status_cb=self._status)
        self._pages.addWidget(self._admin_pane)
        self._pages.currentChanged.connect(lambda _i: self._on_page_changed())
        self._add_actions()

        splitter.addWidget(right)
        splitter.setStretchFactor(0, 1)
        splitter.setStretchFactor(1, 3)
        splitter.setSizes([210, 710])

        self._detected_lans = ([], "LAN detection pending (NetworkManager).")
        self._dispatch_status.connect(lambda callback: callback())
        self._lan_poller = backend.LanPoller(self._dispatch_status.emit, self._apply_local_lans)
        self._lan_poller.request()
        self._status_poller = backend.NmStatusPoller(
            self._dispatch_status.emit, self._apply_nm_status
        )
        self._active_poller = backend.LanPoller(
            self._dispatch_status.emit, self._apply_active_names, backend.nm_active_connections
        )
        self._tasks = backend.TaskRunner(self._dispatch_status.emit, self._on_busy_changed)
        self._on_page_changed()
        self._reload_profiles()
        self._status_timer = QTimer(self)
        self._status_timer.timeout.connect(self._refresh_nm_status)
        self._status_timer.timeout.connect(self._poll_visible)
        self._status_timer.start(5000)
        if QSystemTrayIcon.isSystemTrayAvailable():
            icon = app_icon()
            if icon.isNull():
                icon = self.style().standardIcon(self.style().StandardPixmap.SP_ComputerIcon)
            self._tray = QSystemTrayIcon(icon, self)
            self._tray.setToolTip("PQPN")
            self._tray_menu = QMenu(self)
            self._tray_menu.aboutToShow.connect(self._build_tray_menu)
            self._tray.setContextMenu(self._tray_menu)
            self._tray.activated.connect(self._on_tray_activated)
            self._tray.show()

    # ── Pages and menus ──────────────────────────────────────────────────

    def _build_welcome(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        centre = Qt.AlignmentFlag.AlignHCenter
        icon = QLabel()
        icon.setPixmap(app_icon().pixmap(96, 96))
        title = text_label("Connect to a Private Network", scale=1.9, bold=True)
        text = text_label("Ask your administrator for an invite link or QR code.", dim=True)
        join = QPushButton("Join with an Invite")
        join.setDefault(True)
        join.clicked.connect(lambda *_: self._on_join_invite())
        by_hand = QPushButton("Set Up by Hand")
        by_hand.clicked.connect(self._on_new_profile)
        layout.addStretch(1)
        layout.addWidget(icon, 0, centre)
        for label in (title, text):
            label.setAlignment(centre)
            layout.addWidget(label)
        layout.addSpacing(8)
        layout.addWidget(join, 0, centre)
        layout.addWidget(by_hand, 0, centre)
        layout.addStretch(1)
        return page

    def _add_actions(self) -> None:
        """The menu of a connection, and the keyboard shortcuts (the same as in GTK)."""
        menu = QMenu(self)
        for text, keys, run in (
            ("Edit Connection\u2026", "Ctrl+E", lambda: self._show_page(self._edit_page)),
            ("Manage Gateway\u2026", "Ctrl+G", lambda: self._show_page(self._admin_pane)),
            ("", "", None),
            ("Copy pqpn Command", "", self._on_copy_command),
            ("Open Profile File", "", self._on_open_file),
            ("Export Keyfile\u2026", "", self._on_nm_export),
            ("", "", None),
            ("Delete Connection\u2026", "", self._on_delete_profile),
        ):
            if run is None:
                menu.addSeparator()
                continue
            action = menu.addAction(text)
            action.setShortcut(QKeySequence(keys))
            action.triggered.connect(lambda _checked=False, run=run: self._root.isEnabled() and self._current and run())
            self.addAction(action)
        self._menu_btn.setMenu(menu)
        for keys, run in (
            ("Ctrl+N", self._on_join_invite),
            ("Ctrl+Shift+N", self._on_new_profile),
            ("Ctrl+Return", lambda: self._overview.button.isEnabled()
             and self._on_overview_action(self._overview.action)),
            ("Ctrl+S", lambda: self._pages.currentWidget() is self._edit_page and self._on_save()),
            ("Alt+Left", self._go_back),
            ("Ctrl+W", self.close),
            ("Ctrl+Q", self._quit),
        ):
            shortcut = QShortcut(QKeySequence(keys), self)
            shortcut.activated.connect(lambda run=run: self._root.isEnabled() and run())

    def _show_page(self, page: QWidget) -> None:
        self._pages.setCurrentWidget(page)

    def _go_back(self) -> None:
        if self._pages.currentWidget() is not self._overview and self._resolve_unsaved():
            self._show_page(self._overview)

    def _on_page_changed(self) -> None:
        page = self._pages.currentWidget()
        main = page is self._overview
        name = self._current.name if self._current else ""
        prefix = "" if main else "Edit Connection: " if page is self._edit_page else "Manage Gateway: "
        self._page_title.setText(prefix + name)
        self._back_btn.setVisible(not main)
        self._menu_btn.setVisible(main)

    def _on_overview_action(self, action: str) -> None:
        if action == "edit":
            self._show_page(self._edit_page)
        elif action:
            self._on_nm_toggle()

    def _on_copy_command(self) -> None:
        assert self._current is not None
        copy_text(f"pqpn connect {shlex.quote(self._current.name)}")
        self._status("Copied the `pqpn connect` command")

    def _on_open_file(self) -> None:
        assert self._current is not None
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(self._current.path)))

    def _apply_active_names(self, names: set[str]) -> None:
        self._active_names = names
        self._refresh_marks()

    def _refresh_marks(self) -> None:
        """Show in the list which connections are up."""
        for row, prof in enumerate(self._profiles):
            if prof is self._current and self._state[0] != "checking":
                on = self._nm_active or self._cli_active
            else:
                on = prof.nm_connection_name() in self._active_names
            item = self._list.item(row)
            if item is not None:
                item.setIcon(self._dots[on])
                item.setText(f"{prof.name}\n{'Connected' if on else 'Not connected'}")

    def _refresh_overview(self) -> None:
        prof = self._current
        if prof is None:
            return
        status, scope, since, traffic = self._state
        failure = self._failures.get(prof.name)
        view = backend.overview(
            prof, status, since=since, traffic=traffic, failure=failure,
            busy=self._tasks.label if self._connecting == prof.name else "",
        )
        self._overview.show_state(view, enabled=not self._tasks.busy)
        self._overview.show_details(
            prof, self._device_id, scope if view.kind == "on" else None,
            failure if failure and view.kind == "error" else "",
        )

    # ── Tray ─────────────────────────────────────────────────────────────

    def _build_tray_menu(self) -> None:
        self._tray_menu.clear()
        can_toggle = self._current is not None and self._overview.button.isEnabled() and (
            self._overview.action in ("connect", "disconnect")
        )
        self._tray_menu.addAction("Open PQPN", self._show_window)
        profiles = self._tray_menu.addMenu("Select profile (does not connect)")
        for index, profile in enumerate(self._profiles):
            action = profiles.addAction(profile.name)
            action.setCheckable(True)
            action.setChecked(profile is self._current)
            action.triggered.connect(lambda _checked, row=index: self._list.setCurrentRow(row))
        self._tray_menu.addAction(
            "Disconnect" if self._nm_active or self._cli_active else "Connect", self._on_nm_toggle
        ).setEnabled(can_toggle)
        switch = self._tray_menu.addMenu("Switch to (disconnects the current profile)")
        for index, profile in enumerate(self._profiles):
            if profile is not self._current:
                switch.addAction(profile.name).triggered.connect(
                    lambda _checked, row=index: self._on_tray_switch(row)
                )
        switch.setEnabled(can_toggle)
        startup = self._tray_menu.addAction("Start at login", self._on_toggle_autostart)
        startup.setCheckable(True)
        startup.setChecked(backend.autostart_enabled())
        self._tray_menu.addSeparator()
        self._tray_menu.addAction("Quit", self._quit)

    def _on_tray_switch(self, row: int) -> None:
        if not self._resolve_unsaved():
            return
        old = self._current.nm_connection_name() if self._current is not None and self._nm_active else None
        self._list.setCurrentRow(row)
        if self._current is None:
            return
        new = self._current.nm_connection_name()

        def done(ok: bool, out: str) -> None:
            self._outage.reset()
            if ok:
                self._status(out)
            else:
                QMessageBox.warning(self, "Could Not Switch", backend.failure_text(out))

        self._run_for(
            self._current.name, f"Switching to {new}…", lambda: backend.nm_switch(old, new), done
        )

    def _on_toggle_autostart(self) -> None:
        ok, message = backend.set_autostart(not backend.autostart_enabled())
        (self._status if ok else lambda m: QMessageBox.warning(self, "Start at login", m))(message)

    def _show_window(self) -> None:
        self.showNormal()
        self.raise_()
        self.activateWindow()

    def _on_tray_activated(self, reason: QSystemTrayIcon.ActivationReason) -> None:
        if reason == QSystemTrayIcon.ActivationReason.Trigger:
            self._show_window()

    def _quit(self) -> None:
        self._quitting = True
        if self.close():
            QApplication.instance().quit()
        else:
            self._quitting = False

    def _with_browse(self, edit: QLineEdit, title: str) -> QWidget:
        w = QWidget()
        h = QHBoxLayout(w)
        h.setContentsMargins(0, 0, 0, 0)
        h.addWidget(edit)
        btn = QPushButton("Browse…")
        btn.clicked.connect(lambda: self._browse_into(edit, title))
        h.addWidget(btn)
        return w

    def _browse_into(self, edit: QLineEdit, title: str) -> None:
        path, _ = QFileDialog.getOpenFileName(self, title)
        if path:
            edit.setText(path)

    def _status(self, msg: str) -> None:
        bar = self.statusBar()
        if bar is not None:
            bar.showMessage(msg, 5000)

    def _is_dirty(self) -> bool:
        if self._clean is None or self._current is None:
            return False
        return self._read_from_form(replace(self._current)) != self._clean

    def _resolve_unsaved(self) -> bool:
        """Offer to save edits before they are lost; False if the user cancels."""
        if not self._is_dirty():
            return True
        assert self._current is not None
        buttons = QMessageBox.StandardButton
        answer = QMessageBox.question(
            self, "Save Changes?", f"Profile '{self._current.name}' has unsaved changes.",
            buttons.Save | buttons.Discard | buttons.Cancel, buttons.Save,
        )
        if answer == buttons.Save:
            return self._on_save()
        if answer == buttons.Discard:
            self._revert_form()
            return True
        return False

    def _revert_form(self) -> None:
        """Drop unsaved edits, including those already copied into the profile object."""
        assert self._current is not None and self._clean is not None
        vars(self._current).update(vars(self._clean))
        self._load_into_form(self._current)

    def _on_busy_changed(self) -> None:
        if not self._tasks.busy:
            if self._connecting:
                self._connecting = ""
                self._state = ("checking", backend.NOT_CONNECTED, None, None)
            self._refresh_nm_status()
            self._active_poller.request()
        self._refresh_overview()

    def _set_editable(self, editable: bool) -> None:
        """Lock the pages and the list; the window itself stays responsive."""
        self._root.setEnabled(editable)

    def _select_row(self, name: str) -> None:
        for idx, prof in enumerate(self._profiles):
            if prof.name == name:
                self._list.setCurrentRow(idx)

    def _reload_profiles(self, select_name: str | None = None) -> None:
        self._clean = self._current = None
        self._profiles = backend.list_profiles()
        self._root.setCurrentIndex(1 if self._profiles else 0)
        if not self._profiles:
            self._show_page(self._overview)
            self._admin_pane.set_profile(None)
            self.setWindowTitle("PQPN")
        self._list.blockSignals(True)
        self._list.clear()
        target = 0
        for idx, prof in enumerate(self._profiles):
            self._list.addItem(QListWidgetItem(prof.name))
            if select_name is not None and prof.name == select_name:
                target = idx
        self._list.blockSignals(False)
        self._list.setCurrentRow(target)
        self._on_row_changed(target)
        self._refresh_marks()
        self._active_poller.request()

    def _on_row_changed(self, row: int) -> None:
        if not 0 <= row < len(self._profiles):
            return
        prof = self._profiles[row]
        if prof is self._current:
            return
        if self._is_dirty():
            # After the click is fully handled, or Qt would still highlight the clicked row.
            QTimer.singleShot(0, lambda: self._switch_from_dirty(prof.name))
            return
        self._load_into_form(prof)

    def _switch_from_dirty(self, name: str) -> None:
        if self._current is not None:
            self._select_row(self._current.name)
        if self._resolve_unsaved():
            self._select_row(name)

    def _load_into_form(self, prof: ClientProfile) -> None:
        self._loading = True
        self._current = prof
        self.setWindowTitle(f"{prof.name} — PQPN")
        self._protect_btn.setVisible(backend.can_offer_protection(prof))
        self._server.setText(prof.server)
        self._peer_id.setText(prof.server_peer_id)
        self._sni.setText(prof.sni)
        self._ca_cert.setText(prof.ca_cert)
        self._suite.setCurrentIndex(1 if prof.suite == "1024" else 0)
        self._identity.setText(prof.identity)
        self._client_cert.setText(prof.client_cert)
        self._routes.setText(", ".join(prof.routes))
        self._exclude.setText(", ".join(prof.exclude_routes))
        self._shards.setValue(max(1, min(16, prof.shards)))
        self._netns.setChecked(prof.netns)
        self._tun.setChecked(prof.tun)
        self._exit_node.setChecked(prof.exit_node)
        self._ifname.setText(prof.ifname or "pqpn0")
        self._proxy.setText(prof.proxy_listen or "127.0.0.1:1080")
        self._kuipa_bin.setText(prof.kuipa_bin)
        self._kuipa_pw.setText(prof.kuipa_passphrase_file)
        self._kuipa_pin.setText(prof.kuipa_passkey_pin_file)
        self._kuipa_req.setText(prof.kuipa_request)
        self._kuipa_enroll_file.setText(prof.kuipa_enrollment_file)
        self._kuipa_enroll_srv.setText(prof.kuipa_enroll_server)
        self._kuipa_enroll_host.setText(prof.kuipa_enroll_hostname)
        self._kuipa_voucher.setText(prof.kuipa_voucher_file)
        self._loading = False
        self._clean = self._read_from_form(replace(prof))
        self._on_page_changed()
        self._refresh_client_peer_id()
        self._overview.show_protection(prof)
        self._refresh_nm_status()
        self._refresh_routing_preview()
        self._admin_pane.set_profile(prof)

    def _poll_visible(self) -> None:
        if not self.isVisible():
            return  # in the tray, only the state of the selected connection is watched
        self._active_poller.request()
        self._detected_lans = ([], "LAN detection refreshing (NetworkManager).")
        self._refresh_routing_preview()
        self._lan_poller.request()

    def _apply_local_lans(self, result: tuple[list[str], str]) -> None:
        self._detected_lans = result
        self._refresh_routing_preview()

    def _refresh_routing_preview(self, *_args: object) -> None:
        if self._loading:
            return
        ipv4, ipv6, overlaps = backend.routing_preview(
            backend.parse_csv(self._routes.text()),
            backend.parse_csv(self._exclude.text()),
            self._exit_node.isChecked(),
            backend.parse_csv(self._preview_lans.text()),
            self._detected_lans,
            backend.active_gateway_routes(getattr(self._current, "path", None)),
        )
        self._preview_ipv4.setText(ipv4)
        self._preview_ipv6.setText(ipv6)
        self._preview_overlaps.setText(overlaps)

    def _read_from_form(self, prof: ClientProfile | None = None) -> ClientProfile | None:
        """Write the form values into ``prof`` (default: the current profile)."""
        prof = prof or self._current
        if prof is None:
            return None
        prof.server = self._server.text().strip()
        prof.server_peer_id = self._peer_id.text().strip()
        prof.sni = self._sni.text().strip()
        prof.ca_cert = self._ca_cert.text().strip()
        prof.suite = str(self._suite.currentData() or "768")
        prof.identity = self._identity.text().strip()
        prof.client_cert = self._client_cert.text().strip()
        prof.routes = backend.parse_csv(self._routes.text())
        prof.exclude_routes = backend.parse_csv(self._exclude.text())
        prof.shards = int(self._shards.value())
        prof.netns = self._netns.isChecked()
        prof.tun = self._tun.isChecked()
        prof.exit_node = self._exit_node.isChecked()
        prof.ifname = self._ifname.text().strip() or "pqpn0"
        prof.proxy_listen = self._proxy.text().strip() or "127.0.0.1:1080"
        prof.kuipa_bin = self._kuipa_bin.text().strip()
        prof.kuipa_passphrase_file = self._kuipa_pw.text().strip()
        prof.kuipa_passkey_pin_file = self._kuipa_pin.text().strip()
        prof.kuipa_request = self._kuipa_req.text().strip()
        prof.kuipa_enrollment_file = self._kuipa_enroll_file.text().strip()
        prof.kuipa_enroll_server = self._kuipa_enroll_srv.text().strip()
        prof.kuipa_enroll_hostname = self._kuipa_enroll_host.text().strip()
        prof.kuipa_voucher_file = self._kuipa_voucher.text().strip()
        return prof

    def _refresh_client_peer_id(self) -> None:
        if self._loading or self._current is None:
            return
        self._current.identity = self._identity.text().strip()
        resolved = self._current.resolved_identity()
        if resolved is None:
            self._device_id = ""
            self._client_peer.setText("")
            self._client_peer.setPlaceholderText("No identity key configured")
            return
        ok, out = backend.read_peer_id(resolved)
        self._device_id = out.strip() if ok else ""
        self._client_peer.setText(out if ok else f"Unavailable: {out}")

    def _refresh_nm_status(self) -> None:
        if self._current is None:
            return
        con = self._current.nm_connection_name()
        if con != self._status_name:
            self._status_name = con
            self._outage.reset()
            self._nm_active = self._cli_active = False
            self._state = ("checking", backend.NOT_CONNECTED, None, None)
            self._nm_status.setText(f"{con}: Checking…")
        self._refresh_overview()
        self._status_poller.request(con)

    def _apply_nm_status(self, con: str, status: str, scope: backend.Scope, since: int | None = None,
                         traffic: tuple[int, int] | None = None) -> None:
        if self._current is None or con != self._current.nm_connection_name():
            return
        event = self._outage.observe(status)
        if event and self._tray is not None and QSystemTrayIcon.supportsMessages():
            message = (
                f"{con} has been disconnected for 30 seconds."
                if event == "outage" else f"{con} is connected again."
            )
            self._tray.showMessage("PQPN", message)
        if self._connecting == self._current.name:
            return  # the running task owns the state and refreshes it when done
        self._state = (status, scope, since, traffic)
        self._nm_active = status == "active"
        self._cli_active = status.startswith("cli:")
        if self._nm_active or self._cli_active:
            self._failures.pop(self._current.name, None)
        label = "Not added yet. Sync it below, or press Connect on the main page."
        self._nm_status.setText(
            f"{con}: {label if status == 'not-registered' else backend.status_text(status)}"
        )
        self._refresh_overview()
        self._refresh_marks()

    def _on_join_invite(self, prefill_uri: str = "") -> None:
        from PyQt6.QtWidgets import QDialog, QDialogButtonBox

        if not self._resolve_unsaved():
            return
        dlg = QDialog(self)
        dlg.setWindowTitle("Join PQPN Gateway")
        layout = QFormLayout(dlg)
        layout.setLabelAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop)
        name_edit = QLineEdit("client")
        uri_edit = QLineEdit(prefill_uri)
        uri_edit.setPlaceholderText("pqpn://join?...")
        nm_box = QCheckBox("Register in NetworkManager")
        nm_box.setChecked(backend.nm_plugin_installed())
        layout.addRow("Profile Name:", name_edit)
        layout.addRow("Invite URI:", uri_edit)
        layout.addRow("", nm_box)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(dlg.accept)
        buttons.rejected.connect(dlg.reject)
        layout.addRow(buttons)
        if dlg.exec() != QDialog.DialogCode.Accepted:
            return
        name = name_edit.text().strip()
        uri = uri_edit.text().strip()
        ok, preview = backend.preview_invite(uri)
        if not ok:
            QMessageBox.warning(self, "Invite Not Usable", backend.failure_text(preview))
            return
        if QMessageBox.question(
            self, "Confirm Gateway", preview + "\n\nJoin this gateway?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        ) != QMessageBox.StandardButton.Yes:
            return
        # The gateway now proves the invited identity and states its routes.
        if not self._tasks.run(
            "Asking the gateway to prove its identity…",
            lambda: backend.preview_scope(uri),
            lambda *result: self._confirm_scope(uri, name, nm_box.isChecked(), *result),
        ):
            QMessageBox.information(self, "Join", "Another operation is still running.")
            return
        self._set_editable(False)
        self._status("Asking the gateway to prove its identity…")

    def _confirm_scope(
        self, uri: str, name: str, nm: bool, ok: bool, scope: str, default: bool, scope_id: str
    ) -> None:
        self._set_editable(True)
        if not ok:
            QMessageBox.critical(self, "Could Not Join", backend.failure_text(scope))
            return
        if QMessageBox.question(
            self, "Confirm Routing Scope",
            scope + ("\n\nRoute ALL traffic through this gateway and join?" if default
                     else "\n\nJoin with this scope?"),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        ) != QMessageBox.StandardButton.Yes:
            return
        if not self._tasks.run(
            f"Joining {name}…",
            lambda: backend.join_invite(
                uri, name, nm=nm, approved=True, accept_default_route=default,
                scope_id=scope_id),
            lambda *result: self._on_joined(name, *result),
        ):
            QMessageBox.information(self, "Join", "Another operation is still running.")
            return
        self._set_editable(False)
        self._status(f"Joining {name}…")

    def _on_joined(self, name: str, ok: bool, out: str) -> None:
        self._set_editable(True)
        if ok:
            self._reload_profiles(select_name=name)
            warning = backend.join_warning(out)
            if warning:
                QMessageBox.warning(self, "Joined, Not Yet Set Up", warning)
            elif waiting_id := backend.pending_approval(out):
                QMessageBox.information(
                    self, "Waiting for Approval",
                    "An administrator of the gateway must approve this device before it can "
                    f"connect. They may ask for its ID:\n\n{waiting_id}",
                )
            else:
                QMessageBox.information(self, "Joined", f"Joined profile '{name}'.")
        else:
            QMessageBox.critical(self, "Could Not Join", backend.failure_text(out))

    def _on_protect(self) -> None:
        if not self._resolve_unsaved() or self._current is None:
            return
        prof = self._current
        if self._tasks.run(
            "Checking key protection…", lambda: backend.check_protection(prof),
            lambda *result: self._confirm_protect(prof, *result),
        ):
            self._set_editable(False)
        else:
            QMessageBox.information(self, "Protect the Key", "Another operation is still running.")

    def _confirm_protect(
        self, prof: ClientProfile, ok: bool, error: str, found: backend.Protection | None
    ) -> None:
        self._set_editable(True)
        if not ok or found is None or found.problem:
            text = found.problem if found else backend.failure_text(error)
            QMessageBox.warning(self, "Key Cannot Be Protected", text)
            return
        choices = {backend.UNLOCK_TEXT[c][0]: c for c in found.choices()}
        help_text = "\n".join(f"{t}: {backend.UNLOCK_TEXT[c][1]}" for t, c in choices.items())
        title, accepted = QInputDialog.getItem(
            self, "Protect the Key", f"{help_text}\n\n{backend.LOST_KEY_TEXT}\n\nThe key is opened by:",
            list(choices), 0, False,
        )
        if not accepted:
            return
        unlock, seal, secret = choices[title], found.seal, ""
        if len(found.seals) > 1:
            seals = list(dict.fromkeys([found.seal, *found.seals]))
            seal, accepted = QInputDialog.getItem(self, "Protect the Key", "Seal:", seals, 0, False)
            if not accepted:
                return
        if unlock != "tpm":
            label = "Security key PIN, if it has one:" if unlock == "security-key" else "Passphrase or PIN:"
            hidden = QLineEdit.EchoMode.Password
            secret, accepted = QInputDialog.getText(self, "Protect the Key", label, hidden)
            if accepted and unlock == "passphrase" and not found.device:
                again, accepted = QInputDialog.getText(
                    self, "Protect the Key", "The same passphrase again:", hidden
                )
                if accepted and again != secret:
                    QMessageBox.warning(self, "Protect the Key", "The passphrases differ.")
                    return
            if not accepted:
                return
        if not self._tasks.run(
            "Protecting the key…", lambda: backend.protect_key(prof, unlock, seal, secret),
            lambda *result: self._on_protected(prof, *result),
        ):
            QMessageBox.information(self, "Protect the Key", "Another operation is still running.")
            return
        self._set_editable(False)
        self._status("Touch your security key each time it blinks" if unlock == "security-key"
                     else "Protecting the key…")

    def _on_protected(self, prof: ClientProfile, ok: bool, text: str) -> None:
        self._set_editable(True)
        if not ok:
            QMessageBox.critical(self, "Could Not Protect the Key", backend.failure_text(text))
            return
        self._reload_profiles(select_name=prof.name)
        QMessageBox.information(
            self, "The Key Is Protected",
            text or "The gateway accepted the protected key, and the unprotected file is deleted.",
        )

    def _on_new_profile(self) -> None:
        if not self._resolve_unsaved():
            return
        name, ok = QInputDialog.getText(
            self, "New Client Profile", "Profile name (~/.config/pqpn/<name>.toml):"
        )
        name = name.strip()
        if not ok or not name or "/" in name:
            return
        prof = ClientProfile.new_default(name)
        if not prof.path.exists():
            prof.save()
        self._reload_profiles(select_name=name)
        self._show_page(self._edit_page)
        self._status(f"Created profile `{name}`")

    def _on_delete_profile(self) -> None:
        if self._current is None:
            return
        prof = self._current
        yes, no = QMessageBox.StandardButton.Yes, QMessageBox.StandardButton.Cancel
        if QMessageBox.question(
            self, f"Delete '{prof.name}'?", backend.delete_profile_text(prof), yes | no, no
        ) != yes:
            return
        if prof.path.exists():
            prof.path.unlink()
            self._status(f"Deleted {prof.path.name}")
        self._failures.pop(prof.name, None)
        self._reload_profiles()

    def _on_save(self) -> bool:
        prof = self._read_from_form()
        if prof is None:
            return False
        errs = prof.validate()
        if errs:
            QMessageBox.warning(self, "Invalid Profile", "\n".join(errs))
            return False
        try:
            prof.save()
        except (OSError, ValueError) as exc:
            QMessageBox.warning(self, "Not Saved", str(exc))
            return False
        self._failures.pop(prof.name, None)
        self._admin_pane.set_profile(prof)
        self._reload_profiles(select_name=prof.name)
        self._status(f"Saved {prof.path}")
        return True

    def _on_check(self) -> None:
        if not self._on_save():
            return
        assert self._current is not None
        ok, out = backend.check_profile(self._current)
        if ok:
            QMessageBox.information(self, "Configuration OK", out)
        else:
            QMessageBox.critical(self, "Configuration Error", out)

    def _on_generate_keys(self) -> None:
        prof = self._read_from_form()
        if prof is None:
            return
        key_dir = prof.path.parent / prof.name
        if (key_dir / "identity.json").exists():
            self._status(f"Keys already exist in {key_dir}")
            return
        ok, out = backend.generate_keys(key_dir, suite=prof.suite)
        if ok:
            self._identity.setText(f"{prof.name}/identity.json")
            self._refresh_client_peer_id()
            self._status(f"Generated post-quantum keys in {key_dir}")
        else:
            QMessageBox.critical(self, "Keygen Failed", out)

    def _on_copy_authorize(self) -> None:
        if self._current is None:
            return
        resolved = self._current.resolved_identity()
        if resolved is None:
            return
        ok, pid = backend.read_peer_id(resolved)
        if not ok:
            self._status(pid)
            return
        copy_text(f"pqpn authorize {pid.strip()} --name {self._current.name}")
        self._status("Copied `pqpn authorize` command to clipboard")

    def _on_nm_sync(self) -> None:
        if not self._on_save():
            return
        assert self._current is not None
        ok, out = backend.nm_sync_profile(self._current, inline=self._nm_inline.isChecked())
        self._refresh_nm_status()
        if ok:
            self._status(f"Synced {self._current.nm_connection_name()} to NetworkManager")
        else:
            QMessageBox.warning(self, "NetworkManager Sync Failed", out)

    def _connect(self) -> None:
        prof = self._current
        assert prof is not None

        def done(ok: bool, out: str) -> None:
            if ok:
                self._failures.pop(prof.name, None)
            else:
                self._failures[prof.name] = out
                if not self.isVisible():  # asked for in the tray; the main page says what is wrong
                    self._show_window()
            self._refresh_overview()

        self._run_for(prof.name, "Connecting…", lambda: backend.nm_connect(prof), done)

    def _on_nm_toggle(self) -> None:
        prof = self._current
        if prof is None:
            return
        if not (self._nm_active or self._cli_active):
            self._connect()
            return
        con, cli = prof.nm_connection_name(), self._cli_active

        def done(ok: bool, out: str) -> None:
            if ok:
                self._outage.reset()
            else:
                QMessageBox.warning(self, "Could Not Disconnect", backend.failure_text(out))

        self._run_for(
            prof.name, "Disconnecting…",
            lambda: backend.cli_down(prof.name) if cli else backend.nm_set_active(con, False), done,
        )

    def _run_for(self, name: str, label: str, work: Callable[[], tuple], done: Callable[..., None]) -> None:
        """Run a task that changes the state of connection ``name``."""
        if self._tasks.busy:
            self._status("Another operation is still running")
            return
        self._connecting = name
        self._tasks.run(label, work, done)

    def _on_nm_export(self) -> None:
        if not self._on_save():
            return
        assert self._current is not None
        prof = self._current
        path, _ = QFileDialog.getSaveFileName(
            self,
            "Export NetworkManager Keyfile",
            f"{prof.nm_connection_name()}.nmconnection",
            "NetworkManager Connections (*.nmconnection);;All Files (*)",
        )
        if not path:
            return
        ok, out = backend.nm_export_keyfile(
            prof, Path(path), inline=self._nm_inline.isChecked()
        )
        if ok:
            self._status(f"Exported {path}")
        else:
            QMessageBox.warning(self, "Export Failed", out)

    def closeEvent(self, event: object) -> None:
        if self._tray is not None and self._tray.isVisible() and not self._quitting:
            self.hide()
            event.ignore()  # type: ignore[attr-defined]
            return
        if not self._resolve_unsaved():
            event.ignore()  # type: ignore[attr-defined]
            return
        self._status_timer.stop()
        self._status_poller.close()
        self._tasks.close()
        self._lan_poller.close()
        self._active_poller.close()
        self._admin_pane.shutdown()
        super().closeEvent(event)  # type: ignore[arg-type]


def main(argv: list[str] | None = None) -> int:
    raw = list(argv if argv is not None else sys.argv)
    join_uri = ""
    background = False
    cleaned: list[str] = [raw[0]] if raw else ["pqpn-editor"]
    i = 1
    while i < len(raw):
        if raw[i] == "--join-uri" and i + 1 < len(raw):
            join_uri = raw[i + 1]
            i += 2
        elif raw[i] == "--background":
            background = True
            i += 1
        else:
            cleaned.append(raw[i])
            i += 1
    app = QApplication(cleaned)
    app.setApplicationName("PQPN")
    app.setDesktopFileName("org.pqpn.Editor")
    app.setWindowIcon(app_icon())
    win = PqpnQtWindow()
    # Login start stays in the tray; without one the window is the only way in.
    if not (background and win._tray is not None):
        win.show()
    if join_uri:
        win._on_join_invite(join_uri)
    return int(app.exec())


if __name__ == "__main__":
    raise SystemExit(main())
