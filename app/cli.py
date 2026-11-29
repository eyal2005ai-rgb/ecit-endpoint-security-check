"""Command-line run (used for testing on build machines):  python -m app.cli [--updates] [--out DIR]"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import checks, collector, report


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Endpoint Security Check for Windows (read-only)")
    ap.add_argument("--updates", action="store_true", help="also search Windows Update (slow)")
    ap.add_argument("--out", default=".", help="folder for the PDF and JSON report")
    ap.add_argument("--raw", action="store_true", help="also save the raw facts")
    a = ap.parse_args(argv)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    facts = collector.collect(include_updates=a.updates)
    if a.raw:
        (out / "raw-facts.json").write_text(json.dumps(facts, indent=2, ensure_ascii=False), encoding="utf-8")
    findings = checks.evaluate(facts)
    rec = report.build_record(facts, findings)
    pdf = report.write_pdf(rec, findings, out)
    report.write_json(rec, out)
    print(f"Score: {rec['score']}  ({checks.grade(rec['score'])[0]})  admin={rec['is_admin']}")
    for x in findings:
        print(f"  [{x.status.value:11}] {x.title}: {x.detail}")
    print(f"PDF: {pdf}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
