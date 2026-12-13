# Sample audit report: EntraGoat scenario 6

`audit-report-entragoat-s6.json` is a real report from `python -m entra_audit.report`, run on
13 December 2026 against the Pearson lab tenant while EntraGoat scenario 6 was deployed.
`audit-report-entragoat-s6.md` is the same report rendered for reading.

## What the run shows

- 23 findings: 12 CRITICAL, 7 HIGH, 4 MEDIUM. The lab tenant's own baseline is 15; the other 8 come from the scenario.
- The scenario's attack chain was detected:
  - `DataSync-Production` is CRITICAL: `Organization.ReadWrite.All`, plus an escalation path through its owner app
    `Legacy-Automation-Service`.
  - `Legacy-Automation-Service` is HIGH: `Application.ReadWrite.OwnedBy`.
- Not detected: the scenario's entry user, whose only access is an eligible group membership through PIM for Groups,
  which the audit does not read (see [coverage-map.md](../coverage-map.md), row 12).

## Conditions of the run

- Before the audit, all scenario accounts were blocked and `Legacy-Automation-Service` was disabled, because the setup
  prints its client secret. The scenario was removed the same evening and the removal verified by counting objects.
- `Legacy authentication` is `partial`: the sign-in log did not answer within the time limit. The rating comes from
  the tenant configuration, which was read in full.
- `code_version` reads `44d88e6+local-changes` because the run came before the commit. The code that ran is the one
  committed as `d1a0062`.
- No model-written executive summary is included: the run was made without `--summary`. Every finding, risk and
  recommendation is produced by code, not by the model.

## How it was produced

```bash
python -m entra_audit.report
python tools/report_to_markdown.py reports/audit_report_<timestamp>.json docs/samples/audit-report-entragoat-s6.md \
  && cp reports/audit_report_<timestamp>.json docs/samples/audit-report-entragoat-s6.json
```

`tools/report_to_markdown.py` refuses to write anything if the report contains a GUID, a `*.onmicrosoft.com` domain
or an e-mail address. The report itself stores display names only, never IDs or sign-in names.
