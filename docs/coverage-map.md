# Audit coverage vs. Microsoft recommendations

What `python -m entra_audit.report` checks, what it found in the Pearson lab tenant, and which
Microsoft recommendations it does **not** check, with the reason. An audit is only as useful as its
honesty about its own gaps.

Baseline run: 11 December 2026, 4 of 4 checks complete, 15 findings (7 CRITICAL, 5 HIGH, 3 MEDIUM).
Updated 13 December 2026 after EntraGoat scenarios 2 and 6 and the permission-rating fix (commit `d1a0062`).
The JSON report itself stays out of git (`reports/` holds real tenant data).

## Covered

| # | Microsoft recommendation | Our check | Result in the lab tenant |
|---|---|---|---|
| 1 | Require MFA for every administrator ([Best practices for Microsoft Entra roles](https://learn.microsoft.com/entra/identity/role-based-access-control/best-practices)) | `audit_admin_mfa` | 5 of 6 admins have no MFA method at all (CRITICAL); 1 has MFA registered but nothing enforces it (HIGH). No security defaults, no Conditional Access policy |
| 2 | Block legacy authentication ([Block legacy authentication with Conditional Access](https://learn.microsoft.com/entra/identity/conditional-access/policy-block-legacy-authentication)) | `audit_legacy_authentication` | Not blocked (HIGH). 0 legacy sign-ins among 192 interactive sign-ins in the last 30 days |
| 3 | Least privilege for applications; apps that hold privileged roles are control-plane (Tier 0) assets ([Privileged roles and permissions](https://learn.microsoft.com/entra/identity/role-based-access-control/privileged-roles-permissions)) | `audit_privileged_service_principals` | 2 lab platform apps with Global Administrator and role-management rights (CRITICAL, report only). `ExchangeOnlineApp-26-04-15-01` holds Exchange Administrator, no owners (HIGH). `MOD Demo Platform UnifiedApiConsumer` has `User.ReadWrite.All` (HIGH). Since 13 December, permissions missing from our risk lists are rated HIGH "review it" unless they clearly only read; this surfaced more write permissions on these apps, for example `User-PasswordProfile.ReadWrite.All` and `Policy.ReadWrite.Authorization` on the lab platform apps |
| 4 | No path from a non-admin owner or from another app to a privileged app (EntraGoat scenarios 1 and 6; reference solution) | `audit_privileged_service_principals` | No owners on the privileged apps in the baseline, so no escalation path. In EntraGoat scenario 6 the check reported `DataSync-Production` owned by `Legacy-Automation-Service` (CRITICAL) |
| 5 | Fewer than five Global Administrators ([Best practices, #5](https://learn.microsoft.com/entra/identity/role-based-access-control/best-practices#5-limit-the-number-of-global-administrators-to-less-than-5)) | `audit_privileged_roles` | 6 people plus 2 lab platform apps (HIGH) |
| 6 | Fewer than ten privileged role assignments ([Privileged roles and permissions](https://learn.microsoft.com/entra/identity/role-based-access-control/privileged-roles-permissions#best-practices-for-using-privileged-roles)) | `audit_privileged_roles` | Within the recommendation (no finding) |
| 7 | Just-in-time admin access through Privileged Identity Management ([Best practices, #2](https://learn.microsoft.com/entra/identity/role-based-access-control/best-practices)) | `audit_privileged_roles` | 0 eligible assignments: all admin access is standing (MEDIUM) |

## Not covered

| # | Microsoft recommendation | Why not | Next step |
|---|---|---|---|
| 8 | Two cloud-only emergency access accounts ([Manage emergency access accounts](https://learn.microsoft.com/entra/identity/role-based-access-control/security-emergency-access)) | Graph has no reliable marker for a break-glass account | Ask the tenant owner which accounts they are; then check their exclusions and sign-in monitoring |
| 9 | MFA for all users ([Microsoft-managed Conditional Access policies](https://learn.microsoft.com/entra/identity/conditional-access/managed-policies)) | We rate admins only | Easy next check: the registration report already covers every user |
| 10 | Block device code flow (Microsoft-managed Conditional Access policies) | Needs analysis of the authentication-flow condition in Conditional Access | Candidate check |
| 11 | Recurring access reviews ([Best practices, #4](https://learn.microsoft.com/entra/identity/role-based-access-control/best-practices)) | Needs `AccessReview.Read.All`, which the reader app was deliberately not given | Manual check in the portal |
| 12 | Require approval for eligible members of groups used to elevate into Entra roles ([PIM for Groups](https://learn.microsoft.com/entra/id-governance/privileged-identity-management/concept-pim-for-groups)) | The audit reads PIM eligibility for directory roles only, not eligible group membership or ownership. EntraGoat scenario 6's entry user held only such an eligibility and did not appear in the report | Add a read permission for PIM for Groups and check role-assignable groups |
| 13 | Trust only known certificate authorities for certificate-based authentication ([Configure certificate authorities](https://learn.microsoft.com/entra/identity/authentication/how-to-configure-certificate-authorities)) | The audit does not read the certificate trust store or the authentication methods policy, so a rogue root CA would not be reported | Candidate check: list trusted CAs and whether certificate-based authentication is enabled |
| 14 | Detect app credentials that leaked outside the tenant | Graph shows that an app has a secret or certificate, not whether it was exposed (EntraGoat scenarios 2 and 6 printed theirs) | Out of scope for a directory audit: secret scanning and short credential lifetimes |
| 15 | Review delegated permissions granted to apps, especially tenant-wide consent ([Review permissions granted to enterprise applications](https://learn.microsoft.com/entra/identity/enterprise-apps/manage-application-permissions)) | The reader app has no permission to read consent grants. Our own tenant-wide grant for Microsoft Graph Command Line Tools (14 delegated scopes, created at the EntraGoat setup sign-ins on 11 and 13 December) went unreported and was found by a manual footprint check on 14 December, then removed | Candidate check: tenant-wide grants that include write scopes |

## Known limits of the checks above

- **Privileged roles.** Graph's `isPrivileged` flag came back empty (`null` = "classification unavailable") for every
  role in this tenant. The checks then use our own fallback list of 16 high-impact built-in roles and say so in
  `privileged_classification`. Before this fallback, empty was read as "not privileged": the check reported
  0 Global Administrators and rated the tenant LOW (a false negative), and the Exchange Administrator app was invisible.
- **Sanity check.** A tenant always has at least one Global Administrator. If the check ever finds none, it marks
  itself partial and gives no rating.
- **Sign-in log.** Interactive user sign-ins of the last 30 days, newest 1,000 at most. Non-interactive sign-ins and
  Exchange Online protocol settings (for example SMTP AUTH per mailbox) are not visible to this audit. On 13 December
  the endpoint timed out in 3 of 4 runs; the check then reports itself partial and never claims zero legacy sign-ins.
- **Unlisted permissions.** A permission missing from our risk lists counts as low risk only if its operation part
  (`Resource.Operation.Scope`) starts with Read and contains no Write, Update, Create or Delete; anything else is rated
  HIGH "review it". Before this rule, such permissions were labelled "read permissions only", and two write-capable
  EntraGoat apps were rated MEDIUM. A first fix matched words anywhere in the name and flagged
  `RoleManagement.Read.Directory` because of "Manage"; it was caught by comparing the run with a written prediction.
- **MFA registration report.** Admin MFA relies on Microsoft's MFA registration report, which lags behind the
  directory: an admin deleted shortly before a run can still be listed.
- **Lab platform apps** are reported with "report only, do not change": they run the lab itself.
