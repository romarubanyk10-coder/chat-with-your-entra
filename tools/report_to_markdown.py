"""Render an audit report (reports/audit_report_*.json) as Markdown, for sharing a sample.

Before writing anything, the script refuses (exit code 1) if the report contains a GUID
(tenant, object or app ID), a *.onmicrosoft.com domain or an e-mail address: a shared
sample must not identify the tenant.

Usage:
    python tools/report_to_markdown.py reports/audit_report_<timestamp>.json docs/samples/<name>.md
"""
import json
import re
import sys
from pathlib import Path

GUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.IGNORECASE)
TENANT_DOMAIN = re.compile(r"[a-z0-9-]+\.onmicrosoft\.com", re.IGNORECASE)
EMAIL = re.compile(r"[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}", re.IGNORECASE)
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")


def identifiers_in(text):
    """Return a count of tenant identifiers found, per kind; empty means safe to share."""
    found = {}
    for kind, pattern in (("GUID", GUID), ("tenant domain", TENANT_DOMAIN), ("e-mail address", EMAIL)):
        count = len(pattern.findall(text))
        if count:
            found[kind] = count
    return found


def cell(value):
    """Make a value safe inside a Markdown table cell."""
    return str(value if value is not None else "").replace("|", "\\|").replace("\n", " ")


def render(report):
    summary = report["summary"]
    lines = [
        f"# {report['report']}",
        "",
        f"- Tenant: {report['tenant']}",
        f"- Generated (UTC): {report['generated_at_utc']}",
        f"- Code version: `{report['code_version']}`",
        "",
        "## Summary",
        "",
        "| " + " | ".join(SEVERITIES) + " |",
        "|" + "---|" * len(SEVERITIES),
        "| " + " | ".join(str(summary.get(s, 0)) for s in SEVERITIES) + " |",
        "",
    ]
    written = report.get("executive_summary") or {}
    if written.get("text"):
        lines += [
            "## Executive summary",
            "",
            f"_Written by the {written.get('written_by', 'model')}; every finding below is decided in code._",
            "",
            written["text"],
            "",
        ]
        if written.get("consistency_problems"):
            lines += [f"**Summary check failed:** {'; '.join(written['consistency_problems'])}", ""]
    lines += [
        "## Checks",
        "",
        "| Check | Status | Findings | Scope and limits |",
        "|---|---|---|---|",
    ]
    for check in report["checks"]:
        lines.append(
            f"| {cell(check['check'])} | {cell(check['status'])} | {cell(check.get('findings'))} "
            f"| {cell(check.get('scope_note') or check.get('error'))} |"
        )
    lines += ["", "## Findings", "", "Evidence for every finding is in the JSON file next to this one.", ""]
    for severity in SEVERITIES:
        group = [f for f in report["findings"] if f["severity"] == severity]
        if not group:
            continue
        lines += [f"### {severity} ({len(group)})", ""]
        for finding in group:
            lines += [
                f"**{finding['subject']}** ({finding['check']})",
                "",
                f"- Risk: {finding['risk']}",
                f"- Recommendation: {finding['recommendation']}",
                "",
            ]
    return "\n".join(lines)


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    source, target = Path(sys.argv[1]), Path(sys.argv[2])
    text = source.read_text(encoding="utf-8")
    found = identifiers_in(text)
    if found:
        details = ", ".join(f"{count} {kind}" for kind, count in found.items())
        print(f"Refused: {source} contains tenant identifiers ({details}). Nothing written.", file=sys.stderr)
        sys.exit(1)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(render(json.loads(text)), encoding="utf-8")
    print(f"Written: {target} (no GUIDs, tenant domains or e-mail addresses found)")


if __name__ == "__main__":
    main()
