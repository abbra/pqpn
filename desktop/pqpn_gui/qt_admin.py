"""PyQt6 Gateway Administration & Live Statistics pane."""

from __future__ import annotations

import queue
import threading
from functools import partial
from typing import Any, Callable

from PyQt6.QtCore import QPointF, Qt, QTimer, pyqtSignal
from PyQt6.QtGui import QColor, QFont, QPainter, QPainterPath, QPen, QPixmap
from PyQt6.QtWidgets import (
    QApplication,
    QComboBox,
    QFormLayout,
    QFrame,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from .backend import ClientProfile, failure_advice, launch_screenshare, screenshare_cmd
from .mgmt_client import (
    CONFIRM_DENY,
    CONFIRM_KICK,
    CONFIRM_KICK_SCREENSHARE,
    CONFIRM_REVOKE_PEER,
    CONFIRM_REVOKE_INVITE,
    CONFIRM_REVOKE_TOKEN,
    CONFIRM_SUSPEND,
    MgmtBridge,
    MgmtCancelled,
    StatsHistory,
    build_invite_uri,
    confirm_approve,
    enrollment_rows,
    format_bytes,
    format_rate,
    format_uptime,
    history_rows,
    invite_detail,
    invite_qr_svg,
    token_mint_params,
    peer_rows,
    screenshare_host_rows,
    screenshare_session_rows,
    token_rows,
    short_hex,
    revoke_result,
    session_rows,
    suspend_result,
)
from .qt_util import Card, Row, id_lines, scrolled, text_label

_POLL_INTERVALS: list[tuple[str, int | None]] = [
    ("1s", 1000),
    ("2s", 2000),
    ("5s", 5000),
    ("Paused", None),
]


class QtTrafficChart(QWidget):
    """QPainter rolling dual-series RX/TX throughput chart."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._history: StatsHistory | None = None
        self.setMinimumHeight(190)

    def set_history(self, history: StatsHistory) -> None:
        self._history = history
        self.update()

    def paintEvent(self, _event: Any) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        w = self.width()
        h = self.height()
        if w <= 16 or h <= 16:
            return

        samples = list(self._history.samples) if self._history is not None else []
        pad_left = 10.0
        pad_right = 10.0
        pad_top = 30.0
        pad_bottom = 12.0
        plot_w = max(10.0, w - pad_left - pad_right)
        plot_h = max(10.0, h - pad_top - pad_bottom)

        painter.fillRect(0, 0, w, h, QColor(128, 128, 128, 20))

        grid_pen = QPen(QColor(128, 128, 128, 55), 1.0)
        painter.setPen(grid_pen)
        for i in range(5):
            y = pad_top + (plot_h * i) / 4.0
            painter.drawLine(QPointF(pad_left, y), QPointF(pad_left + plot_w, y))

        peak = max([1024.0, *(max(s.rx_bps, s.tx_bps) for s in samples)])
        last_rx = samples[-1].rx_bps if samples else 0.0
        last_tx = samples[-1].tx_bps if samples else 0.0

        font = QFont()
        font.setPointSize(9)
        painter.setFont(font)

        painter.setPen(QColor(46, 148, 230))
        painter.drawText(QPointF(pad_left + 2, 18), f"RX {format_rate(last_rx)}")

        painter.setPen(QColor(235, 122, 36))
        painter.drawText(QPointF(pad_left + 135, 18), f"TX {format_rate(last_tx)}")

        painter.setPen(QColor(140, 140, 140))
        peak_text = f"Peak: {format_rate(peak)}"
        fm = painter.fontMetrics()
        tw = fm.horizontalAdvance(peak_text)
        painter.drawText(QPointF(max(pad_left + 270, w - pad_right - tw), 18), peak_text)

        if len(samples) < 2:
            painter.drawText(
                QPointF(pad_left + 4, pad_top + plot_h * 0.52),
                "Waiting for samples…" if not samples else "Collecting second sample for rate…",
            )
            return

        n = len(samples)

        def draw_series(vals: list[float], color: QColor) -> None:
            pts = [
                QPointF(
                    pad_left + (plot_w * idx) / (n - 1),
                    pad_top + plot_h * (1.0 - min(1.0, max(0.0, v / peak))),
                )
                for idx, v in enumerate(vals)
            ]
            fill_path = QPainterPath()
            fill_path.moveTo(pts[0].x(), pad_top + plot_h)
            for p in pts:
                fill_path.lineTo(p)
            fill_path.lineTo(pts[-1].x(), pad_top + plot_h)
            fill_path.closeSubpath()
            fill_color = QColor(color)
            fill_color.setAlpha(42)
            painter.fillPath(fill_path, fill_color)

            line_path = QPainterPath(pts[0])
            for p in pts[1:]:
                line_path.lineTo(p)
            painter.setPen(QPen(color, 2.0))
            painter.drawPath(line_path)

        draw_series([s.rx_bps for s in samples], QColor(46, 148, 230))
        draw_series([s.tx_bps for s in samples], QColor(235, 122, 36))


class QtAdminPane(QWidget):
    """Live gateway administration and observability pane for `pqpn-editor`."""

    _connected_sig = pyqtSignal(int, object, dict)
    _connect_failed_sig = pyqtSignal(int, str)
    _poll_ok_sig = pyqtSignal(int, dict)
    _poll_err_sig = pyqtSignal(int, str)
    _admin_ok_sig = pyqtSignal(int, dict, object, object)
    _admin_err_sig = pyqtSignal(int, str)
    _secret_sig = pyqtSignal(str, object)

    def __init__(
        self,
        status_cb: Callable[[str], None] | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._status_cb = status_cb or (lambda _msg: None)
        self._profile: ClientProfile | None = None
        self._bridge: MgmtBridge | None = None
        self._history = StatsHistory(maxlen=60)
        self._busy = False
        self._conn_gen = 0
        self._role: str | None = None
        self._snapshot: dict[str, Any] = {}
        self._session_rates: dict[str, tuple[float, float]] = {}

        self._poll_timer = QTimer(self)
        self._poll_timer.timeout.connect(self._trigger_poll)

        self._connected_sig.connect(self._on_connected)
        self._connect_failed_sig.connect(self._on_connect_failed)
        self._poll_ok_sig.connect(self._on_poll_ok)
        self._poll_err_sig.connect(self._on_poll_error)
        self._admin_ok_sig.connect(self._on_admin_ok)
        self._admin_err_sig.connect(self._on_admin_err)
        self._secret_sig.connect(self._show_secret_dialog)

        root = QVBoxLayout(self)

        # ── Top control bar ──────────────────────────────────────────────
        ctrl = QHBoxLayout()
        self._connect_btn = QPushButton("Connect")
        self._connect_btn.clicked.connect(self._on_toggle_connect)
        ctrl.addWidget(self._connect_btn)

        self._refresh_btn = QPushButton("Refresh")
        self._refresh_btn.setEnabled(False)
        self._refresh_btn.clicked.connect(self._trigger_poll)
        ctrl.addWidget(self._refresh_btn)

        self._interval_combo = QComboBox()
        for label, ms in _POLL_INTERVALS:
            self._interval_combo.addItem(label, ms)
        self._interval_combo.setCurrentIndex(1)  # 2s default
        self._interval_combo.currentIndexChanged.connect(self._on_interval_changed)
        ctrl.addWidget(self._interval_combo)

        self._gw_label = QLabel("No profile selected")
        ctrl.addWidget(self._gw_label, 1)

        self._role_pill = QLabel("Disconnected")
        self._role_pill.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._set_role(None)
        ctrl.addWidget(self._role_pill)
        root.addLayout(ctrl)

        # ── Error banner ─────────────────────────────────────────────────
        self._error_banner = QLabel()
        self._error_banner.setWordWrap(True)
        self._error_banner.setStyleSheet(
            "background-color: rgba(224, 27, 36, 0.14); color: #c01c28; "
            "padding: 6px 10px; border-radius: 6px; font-weight: 600;"
        )
        self._error_banner.setVisible(False)
        root.addWidget(self._error_banner)

        # ── Sub-tabs ─────────────────────────────────────────────────────
        self._tabs = QTabWidget()
        root.addWidget(self._tabs, 1)

        self._tabs.addTab(self._build_overview_tab(), "Overview && Stats")
        self._tabs.addTab(self._build_sessions_tab(), "Sessions")
        self._tabs.addTab(self._build_peers_tab(), "Peers && Routes")
        self._tabs.addTab(self._build_tokens_tab(), "Browser Tokens")
        self._tabs.addTab(self._build_invites_tab(), "Invites")
        self._tabs.addTab(self._build_screenshare_tab(), "Screenshare")

    def _build_overview_tab(self) -> QWidget:
        inner = QWidget()
        layout = QVBoxLayout(inner)

        grid = QGridLayout()
        self._stat_cards: dict[str, tuple[QLabel, QLabel]] = {}
        cards = [
            ("sessions", "Active Sessions"),
            ("leases", "IP Pool Leases"),
            ("uptime", "Uptime"),
            ("rate", "Live RX / TX"),
            ("totals", "Total RX / TX"),
            ("health", "Drops / Handshakes"),
        ]
        for idx, (key, title) in enumerate(cards):
            frame = QFrame()
            frame.setFrameShape(QFrame.Shape.StyledPanel)
            fl = QVBoxLayout(frame)
            fl.setContentsMargins(10, 8, 10, 8)
            t_lbl = QLabel(title)
            t_lbl.setStyleSheet("color: palette(placeholder-text); font-size: 11px;")
            v_lbl = QLabel("—")
            v_lbl.setStyleSheet("font-size: 16px; font-weight: 700;")
            s_lbl = QLabel("")
            s_lbl.setStyleSheet("color: palette(placeholder-text); font-size: 11px;")
            fl.addWidget(t_lbl)
            fl.addWidget(v_lbl)
            fl.addWidget(s_lbl)
            grid.addWidget(frame, idx // 3, idx % 3)
            self._stat_cards[key] = (v_lbl, s_lbl)
        layout.addLayout(grid)

        chart_box = QGroupBox("Gateway Throughput")
        chart_layout = QVBoxLayout(chart_box)
        self._chart = QtTrafficChart()
        chart_layout.addWidget(self._chart)
        layout.addWidget(chart_box)

        cfg_box = QGroupBox("Gateway Configuration")
        cfg_form = QFormLayout(cfg_box)
        cfg_form.setLabelAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop)
        self._cfg_labels: dict[str, QLabel] = {}
        for key, title in (
            ("peer_id", "Gateway PeerId:"),
            ("version", "Version:"),
            ("mtu", "MTU:"),
            ("subnet", "IPv4 Subnet:"),
            ("ipv6_subnet", "IPv6 Prefix:"),
            ("pushed_routes", "Pushed Routes:"),
            ("dns_servers", "DNS Servers:"),
            ("dead_peer_timeout_secs", "Dead Peer Timeout:"),
            ("flags", "Features:"),
        ):
            lbl = QLabel("—")
            lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            lbl.setWordWrap(True)
            cfg_form.addRow(title, lbl)
            self._cfg_labels[key] = lbl
        layout.addWidget(cfg_box)
        layout.addStretch(1)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setWidget(inner)
        return scroll

    @staticmethod
    def _top(*widgets: QWidget) -> QWidget:
        """The widgets under each other, with the space left over below them."""
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)
        for widget in widgets:
            layout.addWidget(widget)
        layout.addStretch(1)
        return page

    def _build_sessions_tab(self) -> QWidget:
        w = QWidget()
        layout = QVBoxLayout(w)
        self._session_filter = QLineEdit()
        self._session_filter.setPlaceholderText("Filter by Session ID, PeerId, or IP…")
        self._session_filter.textChanged.connect(self._render_sessions)
        layout.addWidget(self._session_filter)

        self._sessions_card = Card()
        layout.addWidget(scrolled(self._top(self._sessions_card)), 1)
        return w

    def _build_peers_tab(self) -> QWidget:
        w = QWidget()
        layout = QVBoxLayout(w)

        top = QHBoxLayout()
        self._peers_mode_lbl = QLabel("Allowlist mode: —")
        top.addWidget(self._peers_mode_lbl)
        top.addStretch(1)
        layout.addLayout(top)

        add_row = QHBoxLayout()
        self._add_peer_edit = QLineEdit()
        self._add_peer_edit.setPlaceholderText("64-hex PeerId to authorize…")
        self._add_peer_btn = QPushButton("Add Peer")
        self._add_peer_btn.setEnabled(False)
        self._add_peer_btn.clicked.connect(self._on_add_peer)
        add_row.addWidget(self._add_peer_edit, 1)
        add_row.addWidget(self._add_peer_btn)
        layout.addLayout(add_row)

        self._peers_card = Card()
        layout.addWidget(scrolled(self._top(self._peers_card)), 1)
        return w

    def _build_tokens_tab(self) -> QWidget:
        w = QWidget()
        layout = QVBoxLayout(w)

        top = QHBoxLayout()
        self._tokens_status_lbl = QLabel("Browser proxy: —")
        self._mint_token_btn = QPushButton("Mint Token")
        self._mint_token_btn.setEnabled(False)
        self._mint_token_btn.clicked.connect(self._on_mint_token)
        top.addWidget(self._tokens_status_lbl, 1)
        top.addWidget(self._mint_token_btn)
        layout.addLayout(top)

        mint_row = QHBoxLayout()
        self._token_label_edit = QLineEdit()
        self._token_label_edit.setPlaceholderText("Label (e.g. CI runner)")
        self._token_ttl_spin = QSpinBox()
        self._token_ttl_spin.setRange(0, 525600)
        self._token_ttl_spin.setSuffix(" min")
        self._token_ttl_spin.setSpecialValueText("never expires")
        mint_row.addWidget(self._token_label_edit, 1)
        mint_row.addWidget(QLabel("Expires after:"))
        mint_row.addWidget(self._token_ttl_spin)
        layout.addLayout(mint_row)

        self._tokens_card = Card()
        layout.addWidget(scrolled(self._top(self._tokens_card)), 1)
        return w

    def _build_invites_tab(self) -> QWidget:
        w = QWidget()
        layout = QVBoxLayout(w)

        self._invites_status_lbl = QLabel("Invites: —")
        layout.addWidget(self._invites_status_lbl)

        create_row = QHBoxLayout()
        self._invite_label_edit = QLineEdit("device")
        self._invite_label_edit.setPlaceholderText("Device label (e.g. laptop)")
        self._invite_ttl_spin = QSpinBox()
        self._invite_ttl_spin.setRange(1, 43200)
        self._invite_ttl_spin.setValue(60)
        self._invite_ttl_spin.setSuffix(" min")
        self._create_invite_btn = QPushButton("Create Invite")
        self._create_invite_btn.setEnabled(False)
        self._create_invite_btn.clicked.connect(self._on_create_invite)
        create_row.addWidget(self._invite_label_edit, 1)
        create_row.addWidget(QLabel("TTL:"))
        create_row.addWidget(self._invite_ttl_spin)
        create_row.addWidget(self._create_invite_btn)
        layout.addLayout(create_row)

        self._pending_lbl, self._pending_card = text_label("Waiting for Approval", bold=True), Card()
        self._invites_card = Card()
        self._history_lbl, self._history_card = text_label("History", bold=True), Card()
        lists = self._top(
            self._pending_lbl, self._pending_card,
            text_label("Pending Invites", bold=True), self._invites_card,
            self._history_lbl, self._history_card,
        )
        layout.addWidget(scrolled(lists), 1)
        return w

    def _build_screenshare_tab(self) -> QWidget:
        w = QWidget()
        layout = QVBoxLayout(w)

        self._screenshare_status_lbl = QLabel("Screenshare: —")
        layout.addWidget(self._screenshare_status_lbl)

        self._screenshare_hosts_card = Card()
        self._screenshare_sessions_card = Card()
        lists = self._top(
            text_label("Registered Hosts", bold=True),
            self._screenshare_hosts_card,
            text_label("Active && Detached Sessions", bold=True),
            self._screenshare_sessions_card,
        )
        layout.addWidget(scrolled(lists), 1)
        return w

    def set_profile(self, profile: ClientProfile | None) -> None:
        """Bind the pane to `profile`, disconnecting any previous gateway session."""
        if self._profile is not None and profile is not None and self._profile.path == profile.path:
            self._profile = profile
            self._gw_label.setText(f"{profile.name} ({profile.server or 'unconfigured'})")
            return
        self._disconnect()
        self._set_error("")
        self._profile = profile
        if profile is None:
            self._gw_label.setText("No profile selected")
        else:
            self._gw_label.setText(f"{profile.name} ({profile.server or 'unconfigured'})")

    def shutdown(self) -> None:
        """Stop polling and close any open management bridge."""
        self._disconnect()

    def _set_role(self, role: str | None) -> None:
        self._role = role
        if role == "admin":
            self._role_pill.setText("Admin")
            self._role_pill.setStyleSheet(
                "background-color: rgba(46, 194, 126, 0.22); color: #26a269; "
                "padding: 3px 10px; border-radius: 10px; font-weight: 700;"
            )
        elif role == "member":
            self._role_pill.setText("Member (invites only)")
            self._role_pill.setStyleSheet(
                "background-color: rgba(229, 165, 10, 0.22); color: #c64600; "
                "padding: 3px 10px; border-radius: 10px; font-weight: 700;"
            )
        elif role == "observer":
            self._role_pill.setText("Observer (read-only)")
            self._role_pill.setStyleSheet(
                "background-color: rgba(229, 165, 10, 0.22); color: #c64600; "
                "padding: 3px 10px; border-radius: 10px; font-weight: 700;"
            )
        else:
            self._role_pill.setText("Disconnected")
            self._role_pill.setStyleSheet(
                "background-color: rgba(128, 128, 128, 0.16); color: palette(text); "
                "padding: 3px 10px; border-radius: 10px; font-weight: 600;"
            )

    def _apply_member_view(self) -> None:
        """A member sees only the invite tab, with the 24-hour lifetime cap."""
        member = self._role == "member"
        for idx in (0, 1, 2, 3, 5):
            self._tabs.setTabVisible(idx, not member)
        if member:
            self._tabs.setCurrentIndex(4)
        self._invite_ttl_spin.setRange(1, 1440 if member else 43200)

    def _set_error(self, msg: str) -> None:
        self._error_banner.setVisible(bool(msg))
        self._error_banner.setText(msg)

    def _on_toggle_connect(self) -> None:
        if self._bridge is not None and self._bridge.is_connected:
            self._disconnect()
            return
        if self._profile is None:
            self._set_error("Select a saved client profile first.")
            return
        if not self._profile.path.is_file():
            self._set_error("Save the profile before connecting to its gateway.")
            return
        self._set_error("")
        self._history.reset()
        self._conn_gen += 1
        gen = self._conn_gen
        self._connect_btn.setEnabled(False)
        self._connect_btn.setText("Connecting…")
        profile = self._profile

        def worker() -> None:
            bridge = MgmtBridge(profile, prompter=self._ask_secret)
            try:
                bridge.connect()
                snap = bridge.poll_snapshot()
            except Exception as exc:
                bridge.close()
                err = "" if isinstance(exc, MgmtCancelled) else failure_advice(str(exc)) or str(exc)
                self._connect_failed_sig.emit(gen, err)
                return
            self._connected_sig.emit(gen, bridge, snap)

        threading.Thread(target=worker, daemon=True).start()

    def _ask_secret(self, prompt: str) -> str | None:
        """Ask for what opens a protected key; called in a worker thread."""
        answer: queue.Queue[str | None] = queue.Queue()
        self._secret_sig.emit(prompt, answer)
        return answer.get()

    def _show_secret_dialog(self, prompt: str, answer: queue.Queue[str | None]) -> None:
        name = self._profile.name if self._profile else "This connection"
        secret, accepted = QInputDialog.getText(
            self, "Open the Key", f"\u201c{name}\u201d uses a protected key.\n\n{prompt}:",
            QLineEdit.EchoMode.Password,
        )
        answer.put(secret if accepted and secret else None)

    def _on_connect_failed(self, gen: int, err: str) -> None:
        if gen != self._conn_gen:
            return
        self._connect_btn.setEnabled(True)
        self._connect_btn.setText("Connect")
        self._set_role(None)
        self._set_error(err)

    def _on_connected(self, gen: int, bridge: MgmtBridge, snap: dict[str, Any]) -> None:
        if gen != self._conn_gen:
            bridge.close()
            return
        self._bridge = bridge
        self._connect_btn.setEnabled(True)
        self._connect_btn.setText("Disconnect")
        self._refresh_btn.setEnabled(True)
        self.apply_snapshot(snap)
        self._reschedule_timer()

    def _disconnect(self) -> None:
        self._conn_gen += 1
        self._busy = False
        self._poll_timer.stop()
        if self._bridge is not None:
            self._bridge.close()
            self._bridge = None
        self._history.reset()
        self._snapshot = {}
        self._session_rates = {}
        self._set_role(None)
        self._apply_member_view()
        self._connect_btn.setEnabled(True)
        self._connect_btn.setText("Connect")
        self._refresh_btn.setEnabled(False)
        self._add_peer_btn.setEnabled(False)
        self._mint_token_btn.setEnabled(False)
        self._create_invite_btn.setEnabled(False)
        for v_lbl, s_lbl in self._stat_cards.values():
            v_lbl.setText("—")
            s_lbl.setText("")
        for lbl in self._cfg_labels.values():
            lbl.setText("—")
        self._render_sessions()
        self._render_peers()
        self._render_tokens()
        self._render_invites()
        self._render_screenshare()
        self._chart.set_history(self._history)

    def _on_interval_changed(self, _idx: int) -> None:
        if self._bridge is not None and self._bridge.is_connected:
            self._reschedule_timer()

    def _reschedule_timer(self) -> None:
        self._poll_timer.stop()
        ms = self._interval_combo.currentData()
        if isinstance(ms, int) and ms > 0:
            self._poll_timer.start(ms)

    def _trigger_poll(self) -> None:
        if self._busy or self._bridge is None or not self._bridge.is_connected:
            return
        self._busy = True
        bridge = self._bridge
        gen = self._conn_gen

        def worker() -> None:
            try:
                snap = bridge.poll_snapshot()
            except Exception as exc:
                self._poll_err_sig.emit(gen, str(exc))
                return
            self._poll_ok_sig.emit(gen, snap)

        threading.Thread(target=worker, daemon=True).start()

    def _on_poll_ok(self, gen: int, snap: dict[str, Any]) -> None:
        if gen != self._conn_gen:
            return
        self._busy = False
        self._set_error("")
        self.apply_snapshot(snap)

    def _on_poll_error(self, gen: int, err: str) -> None:
        if gen != self._conn_gen:
            return
        self._busy = False
        self._set_error(err)
        if self._bridge is None or not self._bridge.is_connected:
            self._disconnect()

    def apply_snapshot(self, snap: dict[str, Any]) -> None:
        """Update all widgets and charts from a `poll_snapshot()` dictionary."""
        self._snapshot = snap
        info = snap.get("info") or {}
        stats = snap.get("stats") or {}
        router = snap.get("router") or {}
        sessions = snap.get("sessions") or []

        sample, rates = self._history.record(stats, sessions)
        self._session_rates = rates
        self._set_role(info.get("role"))
        self._apply_member_view()
        self._chart.set_history(self._history)

        cap = sample.pool_capacity
        pct = f" ({(sample.active_leases * 100) // cap}%)" if cap > 0 else ""
        self._stat_cards["sessions"][0].setText(str(sample.active_sessions))
        self._stat_cards["sessions"][1].setText(
            f"{int(stats.get('active_tcp_streams', 0) or 0)} TCP streams"
        )
        self._stat_cards["leases"][0].setText(
            f"{sample.active_leases} / {cap}" if cap > 0 else str(sample.active_leases)
        )
        self._stat_cards["leases"][1].setText(f"Pool usage{pct}" if cap > 0 else "Active leases")
        self._stat_cards["uptime"][0].setText(format_uptime(int(info.get("uptime_secs", 0) or 0)))
        self._stat_cards["uptime"][1].setText(f"v{info.get('version', '-')}")
        self._stat_cards["rate"][0].setText(f"↓ {format_rate(sample.rx_bps)}")
        self._stat_cards["rate"][1].setText(f"↑ {format_rate(sample.tx_bps)}")
        self._stat_cards["totals"][0].setText(f"↓ {format_bytes(sample.rx_bytes)}")
        self._stat_cards["totals"][1].setText(f"↑ {format_bytes(sample.tx_bytes)}")
        self._stat_cards["health"][0].setText(f"{sample.dropped_packets} drops")
        self._stat_cards["health"][1].setText(
            f"{int(stats.get('handshakes_ok', 0) or 0)} ok / "
            f"{int(stats.get('handshakes_failed', 0) or 0)} fail"
        )

        self._cfg_labels["peer_id"].setText(str(info.get("peer_id", "—")))
        self._cfg_labels["version"].setText(str(info.get("version", "—")))
        self._cfg_labels["mtu"].setText(str(info.get("mtu", "—")))
        self._cfg_labels["subnet"].setText(str(router.get("subnet") or info.get("subnet") or "—"))
        self._cfg_labels["ipv6_subnet"].setText(
            str(router.get("ipv6_subnet") or info.get("ipv6_subnet") or "disabled")
        )
        self._cfg_labels["pushed_routes"].setText(
            ", ".join(info.get("pushed_routes") or []) or "none"
        )
        self._cfg_labels["dns_servers"].setText(
            ", ".join(info.get("dns_servers") or []) or "none"
        )
        self._cfg_labels["dead_peer_timeout_secs"].setText(
            f"{info.get('dead_peer_timeout_secs', '—')}s"
        )
        ss_state = snap.get("screenshare") or {}
        flags = [
            f"Browser Proxy: {'on' if info.get('browser_proxy_enabled') else 'off'}",
            f"PROXY Protocol: {'on' if info.get('proxy_protocol') else 'off'}",
            f"kuipa Relay: {'on' if info.get('kuipa_relay_enabled') else 'off'}",
            f"Join: {'on' if info.get('join_enabled') else 'off'}",
            f"Screenshare: {'on' if ss_state.get('enabled') else 'off'}",
        ]
        self._cfg_labels["flags"].setText(" · ".join(flags))

        self._render_sessions()
        self._render_peers()
        self._render_tokens()
        self._render_invites()
        self._render_screenshare()

    def _render_sessions(self) -> None:
        rows = session_rows(
            self._snapshot.get("sessions") or [], self._session_filter.text(), self._session_rates
        )
        self._sessions_card.set_rows(
            [
                Row(
                    item["title"], item["detail"], key=item["session_id"], tooltip=item["peer_id"],
                    buttons=self._for_admin(
                        ("Suspend", partial(self._on_suspend, item["peer_id"], True)),
                        ("Kick", partial(self._on_kick, item["session_id"])),
                    ),
                )
                for item in rows
            ],
            "No matching active sessions",
        )

    def _for_admin(self, *buttons: tuple[str, Callable[[], object]]) -> tuple:
        return buttons if self._role == "admin" else ()

    def _render_peers(self) -> None:
        p = self._snapshot.get("peers") or {}
        mode = str(p.get("mode", "—"))
        self._peers_mode_lbl.setText(f"Allowlist mode: {mode}")
        self._add_peer_btn.setEnabled(self._role == "admin" and mode == "dynamic")
        rows = []
        for peer in peer_rows(p):
            peer_id, suspended = peer["peer_id"], peer["suspended"]
            buttons = () if peer["revoked"] else self._for_admin(
                ("Resume" if suspended else "Suspend", partial(self._on_suspend, peer_id, not suspended)),
                ("Revoke", partial(self._on_revoke_peer, peer_id)),
            )
            rows.append(Row(
                peer["title"] or "Unnamed device", f"{id_lines(peer_id)}\n{peer['detail']}", buttons,
                key=peer_id, tooltip=peer_id,
            ))
        self._peers_card.set_rows(rows, "No peers in allowlist")

    def _render_tokens(self) -> None:
        t = self._snapshot.get("tokens") or {}
        enabled = bool(t.get("enabled", False))
        count = int(t.get("count", 0) or 0)
        self._tokens_status_lbl.setText(
            f"Browser proxy: {'enabled' if enabled else 'disabled'} ({count} token(s))"
        )
        self._mint_token_btn.setEnabled(self._role == "admin" and enabled)
        self._tokens_card.set_rows(
            [
                Row(
                    tok["title"], tok["detail"], key=tok["digest"], tooltip=f"sha256:{tok['digest']}",
                    buttons=self._for_admin(("Revoke", partial(self._on_revoke_token, tok["digest"]))),
                )
                for tok in token_rows(t)
            ],
            "No browser-proxy tokens registered",
        )

    def _run_admin_rpc(
        self,
        method: str,
        params: dict[str, str] | None = None,
        on_result: Callable[[Any], None] | None = None,
    ) -> None:
        if self._bridge is None or not self._bridge.is_connected:
            return
        bridge = self._bridge
        gen = self._conn_gen

        def worker() -> None:
            try:
                res = bridge.rpc(method, params)
                snap = bridge.poll_snapshot()
            except Exception as exc:
                self._admin_err_sig.emit(gen, str(exc))
                return
            self._admin_ok_sig.emit(gen, snap, res, on_result)

        threading.Thread(target=worker, daemon=True).start()

    def _on_admin_err(self, gen: int, err: str) -> None:
        if gen == self._conn_gen:
            self._set_error(err)

    def _on_admin_ok(
        self,
        gen: int,
        snap: dict[str, Any],
        res: Any,
        on_result: Callable[[Any], None] | None,
    ) -> None:
        if gen != self._conn_gen:
            return
        self._set_error("")
        self.apply_snapshot(snap)
        if on_result is not None:
            on_result(res)

    def _confirm(
        self,
        text: tuple[str, str, str],
        icon: QMessageBox.Icon = QMessageBox.Icon.Warning,
    ) -> bool:
        heading, body, label = text
        box = QMessageBox(icon, heading, body, parent=self)
        box.setTextFormat(Qt.TextFormat.PlainText)
        warn = icon == QMessageBox.Icon.Warning
        role = QMessageBox.ButtonRole
        go = box.addButton(label, role.DestructiveRole if warn else role.AcceptRole)
        cancel = box.addButton(QMessageBox.StandardButton.Cancel)
        box.setDefaultButton(cancel)
        box.exec()
        return box.clickedButton() == go

    def _on_kick(self, session_id: str) -> None:
        if not self._confirm(CONFIRM_KICK):
            return
        self._run_admin_rpc(
            "sessions.kick",
            {"session_id": session_id},
            lambda res: self._status_cb(f"Kicked {res.get('kicked', 0)} session(s)"),
        )

    def _on_add_peer(self) -> None:
        peer_id = self._add_peer_edit.text().strip()
        if not peer_id:
            return
        self._run_admin_rpc(
            "peers.add",
            {"peer_id": peer_id},
            lambda _res: (
                self._add_peer_edit.clear(),
                self._status_cb(f"Added peer {short_hex(peer_id)}"),
            ),
        )

    def _on_revoke_peer(self, peer_id: str) -> None:
        if not self._confirm(CONFIRM_REVOKE_PEER):
            return
        self._run_admin_rpc(
            "peers.revoke",
            {"peer_id": peer_id},
            lambda res: self._status_cb(revoke_result(res)),
        )

    def _on_suspend(self, peer_id: str, suspend: bool) -> None:
        if suspend and not self._confirm(CONFIRM_SUSPEND):
            return
        self._run_admin_rpc(
            "peers.suspend" if suspend else "peers.resume",
            {"peer_id": peer_id},
            lambda res: self._status_cb(suspend_result(res)),
        )

    def _on_mint_token(self) -> None:
        params = token_mint_params(self._token_label_edit.text(), self._token_ttl_spin.value())
        self._run_admin_rpc("browser_tokens.create", params, self._show_minted_token)

    def _show_minted_token(self, res: dict[str, Any]) -> None:
        token = str(res.get("token", ""))
        digest = str(res.get("digest", ""))
        box = QMessageBox(self)
        box.setWindowTitle("One-Time Browser Proxy Token")
        box.setText(f"Token:\n{token}\n\nDigest:\nsha256:{digest}")
        copy_btn = box.addButton("Copy Token", QMessageBox.ButtonRole.AcceptRole)
        box.addButton(QMessageBox.StandardButton.Close)
        box.exec()
        if box.clickedButton() == copy_btn:
            cb = QApplication.clipboard()
            if cb is not None:
                cb.setText(token)
            self._status_cb("Copied browser-proxy token to clipboard")

    def _on_revoke_token(self, digest: str) -> None:
        if not self._confirm(CONFIRM_REVOKE_TOKEN):
            return
        self._run_admin_rpc(
            "browser_tokens.revoke",
            {"digest": digest},
            lambda _res: self._status_cb(f"Revoked token sha256:{short_hex(digest)}"),
        )

    def _render_joining(self) -> None:
        """Devices waiting for approval, and what happened to invites."""
        pending = enrollment_rows(self._snapshot.get("enrollments") or {})
        self._tabs.setTabText(4, f"Invites ({len(pending)} waiting)" if pending else "Invites")
        self._pending_lbl.setVisible(bool(pending))
        self._pending_card.set_rows([
            Row(
                item["title"], f"{id_lines(item['peer_id'])}\n{item['detail']}",
                key=str(item | {"detail": ""}), tooltip=item["peer_id"],
                buttons=self._for_admin(
                    ("Deny", partial(self._on_enrollment, item, False)),
                    ("Approve", partial(self._on_enrollment, item, True)),
                ),
            )
            for item in pending
        ])
        history = history_rows(self._snapshot.get("history") or {})
        self._history_lbl.setVisible(bool(history))
        self._history_card.set_rows([Row(i["title"], i["detail"], note=i["when"]) for i in history])

    def _on_enrollment(self, item: dict[str, str], approve: bool) -> None:
        if approve:
            confirmed = self._confirm(confirm_approve(item), QMessageBox.Icon.Question)
        else:
            confirmed = self._confirm(CONFIRM_DENY)
        if not confirmed:
            return
        self._run_admin_rpc(
            "enrollments.approve" if approve else "enrollments.deny",
            {"peer_id": item["peer_id"]},
            lambda _res: self._status_cb(f"{'Approved' if approve else 'Denied'} {item['title']}"),
        )

    def _render_invites(self) -> None:
        self._render_joining()
        inv_state = self._snapshot.get("invites") or {}
        enabled = bool(inv_state.get("enabled", False))
        count = int(inv_state.get("count", 0) or 0)
        is_admin = self._role == "admin"
        is_member = self._role == "member"
        self._invites_status_lbl.setText(
            "Connect to see and create invites"
            if not self._snapshot
            else "Invites: create a one-time invite for another of your devices (valid up to 24 hours)"
            if is_member
            else f"Invites: enabled ({count} pending)"
            if enabled
            else "Invites: disabled (configure join_dir in server.toml)"
        )
        self._create_invite_btn.setEnabled((is_admin or is_member) and enabled)

        self._invites_card.set_rows(
            [
                Row(
                    str(inv.get("label", "-")), invite_detail(inv), key=str(inv.get("hash", "")),
                    tooltip=f"sha256:{inv.get('hash', '')}",
                    buttons=self._for_admin(
                        ("Revoke", partial(self._on_revoke_invite, str(inv.get("hash", ""))))
                    ),
                )
                for inv in inv_state.get("invites") or []
            ],
            "" if is_member else "No pending device invites",
        )

    def _on_create_invite(self) -> None:
        label = self._invite_label_edit.text().strip() or "device"
        ttl_secs = int(self._invite_ttl_spin.value()) * 60
        self._run_admin_rpc(
            "invites.create",
            {"label": label, "ttl_secs": str(ttl_secs)},
            self._show_created_invite,
        )

    def _show_created_invite(self, res: dict[str, Any]) -> None:
        token = str(res.get("token", ""))
        inv_hash = str(res.get("hash", ""))
        label = str(res.get("label", "device"))
        uri = (
            build_invite_uri(self._profile, token)
            if self._profile is not None and token
            else token
        )
        box = QMessageBox(self)
        box.setWindowTitle("One-Time Device Invite")
        box.setText(
            f"Label: {label}\n\nInvite URI:\n{uri}\n\nToken:\n{token}\n\nHash:\nsha256:{inv_hash}"
        )
        if uri.startswith("pqpn://"):
            try:
                from PyQt6.QtSvg import QSvgRenderer

                svg = invite_qr_svg(uri)
                renderer = QSvgRenderer(svg)
                if not renderer.isValid():
                    raise ValueError("Invalid SVG")
                pixmap = QPixmap(400, 400)
                pixmap.fill(Qt.GlobalColor.white)
                painter = QPainter(pixmap)
                renderer.render(painter)
                painter.end()
                box.setIconPixmap(pixmap)
            except (ImportError, ValueError, OverflowError) as err:
                box.setText(box.text() + f"\n\nCould not render QR code: {err}")
        copy_btn = box.addButton("Copy Invite URI", QMessageBox.ButtonRole.AcceptRole)
        box.addButton(QMessageBox.StandardButton.Close)
        box.exec()
        if box.clickedButton() == copy_btn:
            cb = QApplication.clipboard()
            if cb is not None:
                cb.setText(uri)
            self._status_cb("Copied invite URI to clipboard")

    def _on_revoke_invite(self, inv_hash: str) -> None:
        if not self._confirm(CONFIRM_REVOKE_INVITE):
            return
        self._run_admin_rpc(
            "invites.revoke",
            {"hash": inv_hash},
            lambda _res: self._status_cb(f"Revoked invite sha256:{short_hex(inv_hash)}"),
        )

    def _render_screenshare(self) -> None:
        state = self._snapshot.get("screenshare") or {}
        enabled = bool(state.get("enabled", False))
        hosts = screenshare_host_rows(state)
        sessions = screenshare_session_rows(state)
        self._screenshare_status_lbl.setText(
            "Screenshare: —"
            if not self._snapshot
            else f"Screenshare: enabled ({len(hosts)} host(s), {len(sessions)} session(s))"
            if enabled
            else "Screenshare: disabled (enable [screenshare] in server.toml)"
        )
        host_rows: list[Row] = []
        for item in hosts:
            buttons: tuple = ()
            if self._profile is not None and item["profiles"]:
                buttons = (
                    (
                        "Connect",
                        partial(
                            self._on_launch_screenshare,
                            host=item["selector"],
                            session_profile=item["profiles"][0],
                        ),
                    ),
                )
            host_rows.append(
                Row(
                    item["title"],
                    item["detail"],
                    buttons,
                    key=item["peer_id"],
                    tooltip=item["peer_id"],
                )
            )
        self._screenshare_hosts_card.set_rows(host_rows, "No registered screenshare hosts")

        sess_rows: list[Row] = []
        for item in sessions:
            btns: list[tuple[str, Callable[[], object]]] = []
            if self._profile is not None:
                btns.append(
                    (
                        "Attach",
                        partial(
                            self._on_launch_screenshare,
                            session_id=item["session_id"],
                            takeover=True,
                        ),
                    )
                )
            if self._role == "admin":
                btns.append(("Kick", partial(self._on_kick_screenshare, item["session_id"])))
            sess_rows.append(
                Row(
                    item["title"],
                    item["detail"],
                    tuple(btns),
                    key=item["session_id"],
                    tooltip=item["session_id"],
                )
            )
        self._screenshare_sessions_card.set_rows(
            sess_rows, "No active or detached screenshare sessions"
        )

    def _on_launch_screenshare(
        self,
        *,
        host: str = "",
        session_profile: str = "desktop",
        session_id: str = "",
        takeover: bool = False,
    ) -> None:
        if self._profile is None:
            return
        cmd, label = screenshare_cmd(
            self._profile,
            host=host,
            session_profile=session_profile,
            session_id=session_id,
            takeover=takeover,
            audio=True,
            viewer="pipe",
        )
        if cmd is not None:
            try:
                from .qt_viewer import QtScreenshareWindow

                windows = getattr(self, "_viewer_windows", None)
                if windows is None:
                    windows = []
                    self._viewer_windows = windows
                win = QtScreenshareWindow(cmd=cmd, title_hint=f"PQPN {label}")
                windows.append(win)
                win.closed_window.connect(
                    lambda w: windows.remove(w) if w in windows else None
                )
                win.show()
                self._status_cb(f"Opening integrated PQPN IronRDP viewer for {label}…")
                return
            except Exception:
                pass
        ok, msg = launch_screenshare(
            self._profile,
            host=host,
            session_profile=session_profile,
            session_id=session_id,
            takeover=takeover,
        )
        if ok:
            self._status_cb(msg)
        else:
            self._set_error(msg)

    def _on_kick_screenshare(self, session_id: str) -> None:
        if not self._confirm(CONFIRM_KICK_SCREENSHARE):
            return
        self._run_admin_rpc(
            "screenshare.kick",
            {"session_id": session_id},
            lambda _res: self._status_cb(f"Kicked screenshare session {short_hex(session_id)}"),
        )
