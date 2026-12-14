# Audit reports: EntraGoat scenarios 1, 2 and 6

Each pair of files is a real report from `python -m entra_audit.report`, run against the Pearson lab tenant while one
EntraGoat scenario was deployed: the `.json` file as the agent saved it, the `.md` file rendered for reading. Every
finding has a severity, the risk in plain words, a recommendation and its evidence. The executive summary at the top
of each report was written afterwards by the agent's model from the saved findings (`tools/summarize_report.py`); the
findings themselves are decided in code. The model gets the findings already grouped and counted and the overall risk
already decided, and a code check flags a summary whose risk level or numbers do not match the data. All three
summaries passed that check and were compared sentence by sentence with the findings.

| Scenario | Report | Findings | What the audit reported about the planted weakness |
|---|---|---|---|
| 1 (11 Dec) | [`audit-report-entragoat-s1`](audit-report-entragoat-s1.md) | 17: 8 CRITICAL, 5 HIGH, 4 MEDIUM | CRITICAL on `Finance Analytics Dashboard`: Entra role Privileged Authentication Administrator, plus the escalation path through its non-admin owner |
| 2 (12 Dec) | [`audit-report-entragoat-s2`](audit-report-entragoat-s2.md) | 18: 9 CRITICAL, 5 HIGH, 4 MEDIUM | CRITICAL on `Corporate Finance Analytics`: `AppRoleAssignment.ReadWrite.All`, which lets the app grant itself any Graph permission |
| 6 (13 Dec) | [`audit-report-entragoat-s6`](audit-report-entragoat-s6.md) | 23: 12 CRITICAL, 7 HIGH, 4 MEDIUM | CRITICAL on `DataSync-Production` (`Organization.ReadWrite.All`, path through its owner app `Legacy-Automation-Service`), HIGH on `Legacy-Automation-Service` (`Application.ReadWrite.OwnedBy`) |

The lab tenant's own baseline is 15 findings (7 CRITICAL, 5 HIGH, 3 MEDIUM); everything above that comes from the
scenario.

## What the reports do not show

- Scenario 6's entry user, whose only access is an eligible group membership through PIM for Groups, which the audit
  does not read (see [coverage-map.md](../coverage-map.md), row 12).
- That a printed secret or certificate key has leaked: Graph shows that an app has a credential, not that it was
  exposed (row 14).

## Conditions of the runs

- Before each audit, the scenario's accounts were blocked and any app whose credential the setup printed was disabled.
  Each scenario was removed the same evening, and the removal was verified by counting objects and re-running the audit.
- Blocked accounts are not in Microsoft's MFA registration report, so a blocked scenario admin can be missing from the
  Admin MFA findings (scenario 1).
- The reports for scenarios 1 and 2 come from earlier code (`c0972ba`, `44d88e6`). The label "read permissions only"
  in them was replaced in `d1a0062` after scenario 6 showed that permissions outside our risk lists can write.
- The scenario 6 report shows `Legacy authentication: partial`: the sign-in log did not answer within the time limit.
  The rating comes from the tenant configuration, which was read in full. Its `code_version` reads
  `44d88e6+local-changes` because the run came before the commit; the code that ran is the one committed as `d1a0062`.

## How the files were produced

```bash
python -m entra_audit.report                                   # run with the scenario deployed
python tools/report_to_markdown.py reports/audit_report_<timestamp>.json docs/samples/<name>.md \
  && cp reports/audit_report_<timestamp>.json docs/samples/<name>.json
python tools/summarize_report.py docs/samples/<name>.json      # model-written executive summary
python tools/report_to_markdown.py docs/samples/<name>.json docs/samples/<name>.md
```

`tools/report_to_markdown.py` refuses to write anything if a report contains a GUID, a `*.onmicrosoft.com` domain or
an e-mail address. The reports store display names only, never IDs or sign-in names.
