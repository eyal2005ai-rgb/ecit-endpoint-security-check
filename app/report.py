"""Branded PDF report and JSON record for one check."""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (Image, KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table,
                                TableStyle)

from .checks import CATEGORIES, Finding, Status, grade, score, summary_counts
from .config import (APP_NAME, APP_VERSION, BRAND_LINE, CONTACT_EMAIL, EULA_VERSION, PUBLISHER,
                     REPORT_TITLE, reports_dir, resource_path)

STATUS_COLOR = {Status.PASS: "#1e7d32", Status.WARN: "#b26a00", Status.FAIL: "#c62828",
                Status.INFO: "#2a5a96", Status.UNKNOWN: "#616161"}
PRIORITY = {Status.FAIL: 0, Status.WARN: 1}


def _esc(text) -> str:
    return (str(text if text is not None else "").replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;"))


def build_record(facts: dict, findings: list[Finding]) -> dict:
    now = datetime.now(timezone.utc)
    os_ = facts.get("os") or {}
    return {
        "app": APP_NAME, "version": APP_VERSION, "eula_version": EULA_VERSION,
        "time_utc": now.isoformat(timespec="seconds"),
        "time_local": now.astimezone().strftime("%Y-%m-%d %H:%M"),
        "computer": facts.get("computer") or "",
        "user": facts.get("user") or "",
        "is_admin": bool(facts.get("is_admin")),
        "os": f"{os_.get('caption', '')} {os_.get('display_ver') or ''} (build {os_.get('build', '?')}.{os_.get('ubr') or 0})".strip()
        if isinstance(os_, dict) and "error" not in os_ else "unknown",
        "model": " ".join(x for x in ((facts.get("computer_system") or {}).get("manufacturer"),
                                      (facts.get("computer_system") or {}).get("model")) if x),
        "score": score(findings),
        "findings": [{"id": x.id, "category": x.category, "title": x.title, "status": x.status.value,
                      "detail": x.detail, "fix": x.fix, "weight": x.weight, "why": x.why, "items": x.items}
                     for x in findings],
    }


def priorities(findings: list[Finding], limit: int = 6) -> list[Finding]:
    todo = [x for x in findings if x.status in PRIORITY]
    todo.sort(key=lambda x: (PRIORITY[x.status], -x.weight))
    return todo[:limit]


def report_stem(record: dict) -> str:
    stamp = record["time_utc"].replace(":", "").replace("-", "")[:13]
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", record.get("computer") or "pc")[:40]
    return f"endpoint-check_{safe}_{stamp}"


def write_json(record: dict, folder: Path | None = None) -> Path:
    folder = folder or reports_dir()
    path = folder / f"{report_stem(record)}.json"
    path.write_text(json.dumps(record, indent=2, ensure_ascii=False), encoding="utf-8")
    return path


def write_pdf(record: dict, findings: list[Finding], folder: Path | None = None) -> Path:
    folder = folder or reports_dir()
    path = folder / f"{report_stem(record)}.pdf"
    styles = getSampleStyleSheet()
    cell = ParagraphStyle("cell", parent=styles["Normal"], fontSize=8.8, leading=11)
    small = ParagraphStyle("small", parent=styles["Normal"], fontSize=7.5, leading=9.5, textColor=colors.grey)
    h4 = styles["Heading4"]
    story = []

    logo = resource_path("ecit_logo.png")
    left = (Image(str(logo), width=34 * mm, height=20 * mm, kind="proportional") if logo.exists()
            else Paragraph("<b>ECIT</b>", styles["Title"]))
    head = Table([[left, Paragraph(f"<b>{APP_NAME}</b><br/>{REPORT_TITLE}", styles["Heading3"])]],
                 colWidths=[48 * mm, 132 * mm])
    head.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "MIDDLE")]))
    story += [head, Spacer(1, 4 * mm)]

    sc = record["score"]
    label, col = grade(sc)
    counts = summary_counts(findings)
    score_par = Paragraph(f'<font size="30" color="{col}"><b>{sc if sc is not None else "–"}</b></font>'
                          f'<font size="11" color="{col}"> / 100</font><br/><br/>'
                          f'<font size="12" color="{col}"><b>{label}</b></font>', cell)
    info = [["Computer", f"{record['computer']}" + (f" · {record['model']}" if record['model'] else "")],
            ["Windows", record["os"]],
            ["Checked by", record["user"] + ("" if record["is_admin"] else " (not as administrator)")],
            ["Date", record["time_local"]],
            ["Results", f"{counts['Pass']} pass · {counts['Warning']} warning · {counts['Fail']} fail · "
                        f"{counts['Not checked']} not checked"]]
    info_tbl = Table([[Paragraph(f"<b>{a}</b>", cell), Paragraph(_esc(b), cell)] for a, b in info],
                     colWidths=[24 * mm, 104 * mm])
    info_tbl.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("BOTTOMPADDING", (0, 0), (-1, -1), 2)]))
    top = Table([[score_par, info_tbl]], colWidths=[50 * mm, 130 * mm])
    top.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("BOX", (0, 0), (-1, -1), 0.5, colors.lightgrey),
                             ("BACKGROUND", (0, 0), (0, 0), colors.HexColor("#f7f9fc")),
                             ("ALIGN", (0, 0), (0, 0), "CENTER"), ("TOPPADDING", (0, 0), (-1, -1), 6),
                             ("BOTTOMPADDING", (0, 0), (-1, -1), 6)]))
    story += [top, Spacer(1, 5 * mm)]

    # ---- management summary
    pr = priorities(findings)
    story.append(Paragraph("<b>Summary for management</b>", h4))
    if not pr:
        story.append(Paragraph("No problems were found in the areas checked. Keep updates, antivirus and backups "
                               "running and repeat this check every few months.", cell))
    else:
        nf = sum(1 for x in findings if x.status == Status.FAIL)
        nw = sum(1 for x in findings if x.status == Status.WARN)
        story.append(Paragraph(f"This computer has <b>{nf}</b> problem(s) that need fixing and <b>{nw}</b> "
                               f"item(s) to improve. Fix these first:", cell))
        story.append(Spacer(1, 2 * mm))
        rows = []
        for i, x in enumerate(pr, 1):
            c = STATUS_COLOR[x.status]
            rows.append([Paragraph(f"<b>{i}</b>", cell),
                         Paragraph(f'<font color="{c}"><b>{x.status.value}: {_esc(x.title)}</b></font> — {_esc(x.detail)}'
                                   f'<br/><i>{_esc(x.why)}</i>', cell)])
        t = Table(rows, colWidths=[7 * mm, 173 * mm])
        t.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("LINEBELOW", (0, 0), (-1, -2), 0.25, colors.lightgrey)]))
        story.append(t)
    story.append(Spacer(1, 5 * mm))

    # ---- details per category
    story.append(Paragraph("<b>All checks</b>", h4))
    for cat in CATEGORIES:
        items = [x for x in findings if x.category == cat]
        if not items:
            continue
        rows = [[Paragraph(f"<b>{_esc(cat)}</b>", cell), Paragraph("<b>Result</b>", cell),
                 Paragraph("<b>Details and what to do</b>", cell)]]
        for x in items:
            c = STATUS_COLOR[x.status]
            det = _esc(x.detail)
            if x.items:
                det += "<br/>" + "<br/>".join("• " + _esc(i) for i in x.items[:15])
            if x.fix:
                det += f'<br/><font color="#2a5a96"><b>Fix:</b> {_esc(x.fix)}</font>'
            rows.append([Paragraph(_esc(x.title), cell),
                         Paragraph(f'<font color="{c}"><b>{x.status.value}</b></font>', cell),
                         Paragraph(det, cell)])
        t = Table(rows, colWidths=[46 * mm, 20 * mm, 114 * mm], repeatRows=1)
        t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.3, colors.lightgrey),
                               ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eef2f7")),
                               ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        story += [t, Spacer(1, 3 * mm)]

    notes = ["This is an automated, read-only check of common security settings on one computer at one point in "
             "time. It is guidance only, not a full security audit or a guarantee that the computer is secure. "
             "Settings applied by policy, other security products or network devices may not be visible to it."]
    if not record["is_admin"]:
        notes.append("The check ran without administrator rights, so some items could not be read. Run it as "
                     "administrator for complete results.")
    story.append(Spacer(1, 2 * mm))
    for n in notes:
        story.append(Paragraph(n, small))
    story.append(Spacer(1, 4 * mm))
    story.append(KeepTogether([Paragraph(f"<b>Want help fixing these?</b> ECIT IT Services secures and manages "
                                         f"business computers and Microsoft 365. {CONTACT_EMAIL} · ecit.co.il", cell)]))

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(colors.grey)
        canvas.drawString(15 * mm, 10 * mm, BRAND_LINE)
        canvas.drawRightString(195 * mm, 10 * mm, f"Provided as-is under the {PUBLISHER} EULA "
                                                  f"({record['eula_version']}). Page {doc.page}")
        canvas.restoreState()

    doc = SimpleDocTemplate(str(path), pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm,
                            topMargin=14 * mm, bottomMargin=18 * mm,
                            title=f"{REPORT_TITLE} - {record['computer']}", author=PUBLISHER)
    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return path
