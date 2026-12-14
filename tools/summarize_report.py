"""Add the model-written executive summary to saved audit reports.

The checks are not run again: the model reads only the findings already in each file
(without their evidence blocks), so a report from a lab scenario that no longer exists
can still get its summary. Needs `az login` for keyless access to the model.

Usage:
    python tools/summarize_report.py docs/samples/audit-report-entragoat-s6.json [more reports ...]
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))  # import entra_audit from the project root

from entra_audit.report import _executive_summary  # noqa: E402


def main():
    paths = [Path(arg) for arg in sys.argv[1:]]
    if not paths:
        sys.exit(__doc__)
    for path in paths:
        report = json.loads(path.read_text(encoding="utf-8"))
        report["executive_summary"] = _executive_summary(report)
        path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
        tokens = report["executive_summary"]["tokens"]
        print(f"{path}: summary added ({tokens['in']} tokens in, {tokens['out']} out)")
        for problem in report["executive_summary"]["consistency_problems"]:
            print(f"  ! summary check: {problem}")


if __name__ == "__main__":
    main()
