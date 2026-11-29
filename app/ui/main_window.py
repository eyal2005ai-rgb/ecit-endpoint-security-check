"""Main window: ECIT sidebar, run button, score and findings."""
from __future__ import annotations

import os
import sys
from pathlib import Path

from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QColor, QDesktopServices, QFont
from PySide6.QtWidgets import (QCheckBox, QFrame, QHBoxLayout, QLabel, QMainWindow, QMessageBox,
                               QPushButton, QSplitter, QTextBrowser, QTreeWidget, QTreeWidgetItem,
                               QVBoxLayout, QWidget)

from .. import checks, collector, report
from ..config import APP_NAME, APP_VERSION, reports_dir
from .common import AboutDialog, brand_footer, logo_label, run_in_background

STYLE = """
#sidebar { background: #0d2747; }
#sidebar QPushButton { color: #e8eef7; background: transparent; border: none; text-align: left;
                       padding: 9px 14px; font-size: 13px; border-radius: 6px; }
#sidebar QPushButton:hover { background: #1b3d68; }
#sidebarTitle { color: white; font-size: 15px; font-weight: bold; padding: 4px 14px 0 14px; }
#sidebarText { color: #9fb3d1; font-size: 11px; padding: 2px 14px 10px 14px; }
#brandFooter { font-size: 10px; padding: 8px; }
#topbar { background: #f3f5f8; border-bottom: 1px solid #dde3ea; }
#scoreBox { background: #f7f9fc; border: 1px solid #dde3ea; border-radius: 8px; }
QPushButton#primaryButton:enabled { background: #2a5a96; color: white; border-radius: 4px; padding: 6px 18px;
                                    font-weight: bold; min-height: 24px; }
QPushButton#primaryButton:disabled { background: #9db1cc; color: white; border-radius: 4px; padding: 6px 18px; }
"""

STATUS_COLOR = {s: QColor(c) for s, c in report.STATUS_COLOR.items()}
STATUS_ICON = {checks.Status.PASS: "✔", checks.Status.WARN: "!", checks.Status.FAIL: "✖",
               checks.Status.INFO: "i", checks.Status.UNKNOWN: "?"}


def is_windows_admin() -> bool:
    if sys.platform != "win32":
        return False
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def relaunch_as_admin() -> bool:
    import ctypes
    if getattr(sys, "frozen", False):
        exe, params = sys.executable, ""
    else:
        exe = sys.executable
        params = f'"{Path(sys.argv[0]).resolve()}"'
    rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, None, 1)
    return int(rc) > 32


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle(f"{APP_NAME} {APP_VERSION} — by ECIT")
        self.resize(1100, 780)
        self.setStyleSheet(STYLE)
        self.findings: list[checks.Finding] = []
        self.record: dict | None = None
        self.pdf_path: Path | None = None

        root = QWidget()
        h = QHBoxLayout(root)
        h.setContentsMargins(0, 0, 0, 0)
        h.setSpacing(0)
        h.addWidget(self._sidebar())
        right = QVBoxLayout()
        right.setContentsMargins(0, 0, 0, 0)
        right.setSpacing(0)
        right.addWidget(self._topbar())
        right.addWidget(self._body(), 1)
        w = QWidget()
        w.setLayout(right)
        h.addWidget(w, 1)
        self.setCentralWidget(root)

    # ---------------------------------------------------------------- layout
    def _sidebar(self) -> QWidget:
        side = QFrame()
        side.setObjectName("sidebar")
        side.setFixedWidth(230)
        v = QVBoxLayout(side)
        v.setContentsMargins(8, 16, 8, 8)
        box = QFrame()
        box.setStyleSheet("background: white; border-radius: 8px;")
        bl = QVBoxLayout(box)
        bl.addWidget(logo_label(64))
        v.addWidget(box)
        v.addSpacing(12)
        t = QLabel("Endpoint Security Check")
        t.setObjectName("sidebarTitle")
        t.setWordWrap(True)
        v.addWidget(t)
        s = QLabel(f"for Windows · version {APP_VERSION}\nRead-only: it changes nothing on this computer.")
        s.setObjectName("sidebarText")
        s.setWordWrap(True)
        v.addWidget(s)
        for text, slot in (("📁  Reports folder", self.open_reports), ("ⓘ  About and license", self.about)):
            b = QPushButton(text)
            b.clicked.connect(slot)
            v.addWidget(b)
        v.addStretch(1)
        help_lbl = QLabel("<span style='color:#c9d6ea'>Need help fixing what it finds?</span><br/>"
                          "<a href='mailto:info@ecit.co.il' style='color:white'>info@ecit.co.il</a>")
        help_lbl.setOpenExternalLinks(True)
        help_lbl.setWordWrap(True)
        help_lbl.setStyleSheet("padding: 6px 14px; font-size: 12px;")
        v.addWidget(help_lbl)
        v.addWidget(brand_footer())
        return side

    def _topbar(self) -> QWidget:
        bar = QFrame()
        bar.setObjectName("topbar")
        v = QVBoxLayout(bar)
        v.setContentsMargins(18, 14, 18, 12)
        title = QLabel(f"<b style='font-size:17px'>Check this computer</b>")
        v.addWidget(title)
        desc = QLabel("Checks Windows updates, antivirus, firewall, BitLocker, Secure Boot, local administrators, "
                      "LAPS, SMBv1, Remote Desktop and more, then gives a score and a PDF report you can hand to "
                      "management.")
        desc.setWordWrap(True)
        desc.setStyleSheet("color:#444")
        v.addWidget(desc)
        row = QHBoxLayout()
        self.updates_box = QCheckBox("Also search Windows Update for missing updates (takes 1–3 minutes)")
        row.addWidget(self.updates_box)
        row.addStretch(1)
        self.admin_lbl = QLabel()
        row.addWidget(self.admin_lbl)
        self.admin_btn = QPushButton("Restart as administrator")
        self.admin_btn.clicked.connect(self.restart_admin)
        row.addWidget(self.admin_btn)
        self.run_btn = QPushButton("Run check")
        self.run_btn.setObjectName("primaryButton")
        self.run_btn.clicked.connect(self.run_check)
        row.addWidget(self.run_btn)
        v.addLayout(row)
        self._update_admin_state()
        return bar

    def _body(self) -> QWidget:
        body = QWidget()
        v = QVBoxLayout(body)
        v.setContentsMargins(18, 12, 18, 12)

        self.score_box = QFrame()
        self.score_box.setObjectName("scoreBox")
        sh = QHBoxLayout(self.score_box)
        self.score_lbl = QLabel("–")
        f = QFont()
        f.setPointSize(30)
        f.setBold(True)
        self.score_lbl.setFont(f)
        self.score_lbl.setMinimumWidth(110)
        self.score_lbl.setAlignment(Qt.AlignCenter)
        sh.addWidget(self.score_lbl)
        self.grade_lbl = QLabel("Press <b>Run check</b> to start. It takes about 20 seconds.")
        self.grade_lbl.setWordWrap(True)
        sh.addWidget(self.grade_lbl, 1)
        self.pdf_btn = QPushButton("Open PDF report")
        self.pdf_btn.setEnabled(False)
        self.pdf_btn.clicked.connect(self.open_pdf)
        sh.addWidget(self.pdf_btn)
        v.addWidget(self.score_box)

        split = QSplitter(Qt.Vertical)
        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(["Check", "Result", "Details"])
        self.tree.setColumnWidth(0, 330)
        self.tree.setColumnWidth(1, 110)
        self.tree.setAlternatingRowColors(True)
        self.tree.setWordWrap(True)
        self.tree.currentItemChanged.connect(self._show_detail)
        split.addWidget(self.tree)
        self.detail = QTextBrowser()
        self.detail.setOpenExternalLinks(True)
        self.detail.setPlaceholderText("Select a check to see why it matters and how to fix it.")
        split.addWidget(self.detail)
        split.setSizes([480, 150])
        v.addWidget(split, 1)

        self.status = QLabel("")
        self.status.setStyleSheet("color:#555")
        self.status.setWordWrap(True)
        v.addWidget(self.status)
        return body

    # ---------------------------------------------------------------- actions
    def _update_admin_state(self):
        admin = is_windows_admin()
        self.admin_lbl.setText("<span style='color:#1e7d32'>● Running as administrator</span>" if admin else
                               "<span style='color:#b26a00'>● Not administrator: some checks are limited</span>")
        self.admin_btn.setVisible(sys.platform == "win32" and not admin)

    def restart_admin(self):
        try:
            if relaunch_as_admin():
                self.close()
        except Exception as e:
            QMessageBox.warning(self, APP_NAME, f"Could not restart as administrator: {e}")

    def run_check(self):
        self.run_btn.setEnabled(False)
        self.pdf_btn.setEnabled(False)
        self.tree.clear()
        self.detail.clear()
        slow = self.updates_box.isChecked()
        self.score_lbl.setText("…")
        self.grade_lbl.setText("Checking this computer" + (" and searching Windows Update (1–3 minutes)…" if slow else "…"))
        self.status.setText("Read-only checks: nothing on this computer is changed.")
        run_in_background(lambda progress: collector.collect(include_updates=slow),
                          on_done=self._done, on_failed=self._failed)

    def _failed(self, msg: str):
        self.run_btn.setEnabled(True)
        self.score_lbl.setText("–")
        self.grade_lbl.setText("The check could not run.")
        QMessageBox.warning(self, APP_NAME, msg)

    def _done(self, facts: dict):
        self.run_btn.setEnabled(True)
        self.findings = checks.evaluate(facts)
        self.record = report.build_record(facts, self.findings)
        sc = self.record["score"]
        label, col = checks.grade(sc)
        self.score_lbl.setText(f"<span style='color:{col}'>{sc if sc is not None else '–'}</span>")
        c = checks.summary_counts(self.findings)
        self.grade_lbl.setText(f"<b style='color:{col}; font-size:15px'>{label}</b><br/>"
                               f"{c['Pass']} pass · {c['Warning']} warning · {c['Fail']} fail · "
                               f"{c['Not checked']} not checked<br/><span style='color:#555'>"
                               f"{self.record['computer']} · {self.record['os']}</span>")
        self._fill_tree()
        try:
            self.pdf_path = report.write_pdf(self.record, self.findings)
            report.write_json(self.record)
            self.pdf_btn.setEnabled(True)
            self.status.setText(f"Report saved: {self.pdf_path}")
        except Exception as e:
            self.status.setText(f"Could not save the report: {e}")

    def _fill_tree(self):
        self.tree.clear()
        for cat in checks.CATEGORIES:
            items = [x for x in self.findings if x.category == cat]
            if not items:
                continue
            parent = QTreeWidgetItem([cat])
            f = parent.font(0)
            f.setBold(True)
            parent.setFont(0, f)
            self.tree.addTopLevelItem(parent)
            for x in items:
                it = QTreeWidgetItem([x.title, f"{STATUS_ICON[x.status]}  {x.status.value}", x.detail])
                it.setForeground(1, STATUS_COLOR[x.status])
                bf = it.font(1)
                bf.setBold(True)
                it.setFont(1, bf)
                it.setToolTip(2, x.detail)
                it.setData(0, Qt.UserRole, x.id)
                parent.addChild(it)
            parent.setExpanded(True)

    def _show_detail(self, cur, _prev):
        if not cur:
            return
        fid = cur.data(0, Qt.UserRole)
        x = next((f for f in self.findings if f.id == fid), None)
        if not x:
            self.detail.clear()
            return
        col = report.STATUS_COLOR[x.status]
        html = (f"<h3 style='margin:0'>{report._esc(x.title)} — <span style='color:{col}'>{x.status.value}</span></h3>"
                f"<p>{report._esc(x.detail)}</p>")
        if x.items:
            html += "<ul>" + "".join(f"<li>{report._esc(i)}</li>" for i in x.items[:20]) + "</ul>"
        if x.why:
            html += f"<p><b>Why it matters:</b> {report._esc(x.why)}</p>"
        if x.fix:
            html += f"<p><b>How to fix:</b> {report._esc(x.fix)}</p>"
        self.detail.setHtml(html)

    def open_pdf(self):
        if self.pdf_path:
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(self.pdf_path)))

    def open_reports(self):
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(reports_dir())))

    def about(self):
        AboutDialog(self).exec()
