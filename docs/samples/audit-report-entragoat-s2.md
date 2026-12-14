# Chat with Your Entra - Entra ID security audit

- Tenant: Pearson lab tenant (Contoso demo)
- Generated (UTC): 2026-12-12T16:18:03Z
- Code version: `44d88e6+local-changes`

## Summary

| CRITICAL | HIGH | MEDIUM | LOW |
|---|---|---|---|
| 9 | 5 | 4 | 0 |

## Executive summary

_Written by the model gpt-5.4-mini, from the findings in this report; every finding below is decided in code._

Overall risk: CRITICAL. There are 9 CRITICAL, 5 HIGH, 4 MEDIUM, and 0 LOW findings. The most urgent problems are 6 admins without any MFA method registered, the Corporate Finance Analytics app with AppRoleAssignment.ReadWrite.All, and the lab platform service principals ProvisioningHealthPME and managedenvironments-ar-tenant-connector-ame, which have paths to Global Administrator and other broad privileges but should not be changed. Other immediate issues are that MFA is registered for MOD Administrator but not enforced, legacy authentication is open across the whole tenant, and Global Administrator is held by 7 people plus 2 service principals. First actions should be to register and enforce MFA for all admin roles, block legacy authentication, and reduce or review privileged access and high-risk service principal permissions, while reporting the lab platform items to the platform owner rather than modifying them. The audit also found standing privileged access with no role eligible through Privileged Identity Management, 10 active privileged role assignments, and the HIGH-risk service principals ExchangeOnlineApp-26-04-15-01 and MOD Demo Platform UnifiedApiConsumer. Scope notes: privileged service principals checks do not cover permissions to other APIs or delegated grants, Admin MFA does not check legacy per-user MFA settings or disabled accounts, legacy authentication checks do not cover Exchange Online protocol settings or non-interactive sign-ins, and privileged roles checks do not identify emergency access accounts or time limits of active assignments.

## Checks

| Check | Status | Findings | Scope and limits |
|---|---|---|---|
| Privileged service principals | ok | 7 | Checks Microsoft Graph application permissions and privileged Entra roles held by service principals. Permissions to other APIs (for example Exchange Online) and delegated grants are not checked. |
| Admin MFA | ok | 7 | Admins = users with any Entra admin role (isAdmin in the registration report). Legacy per-user MFA settings are not checked. Disabled accounts are not in the report. |
| Legacy authentication | ok | 1 | Exchange Online protocol settings (for example SMTP AUTH per mailbox) are not visible through Microsoft Graph. Sign-in log: interactive user sign-ins of the last 30 days; non-interactive sign-ins are not checked. Exclusions inside blocking policies are not evaluated. |
| Privileged roles | ok | 3 | Privileged roles (see privileged_classification) at directory scope; a group assigned to a role counts as one assignment. Emergency access accounts are not identified (Graph has no reliable marker for them). Time limits of active assignments are not checked. |

## Findings

Evidence for every finding is in the JSON file next to this one.

### CRITICAL (9)

**Allan Deyoung** (Admin MFA)

- Risk: admin has no MFA method registered: a password alone signs in
- Recommendation: Register MFA for this admin now (a phishing-resistant method if possible) and enforce MFA for all admin roles with a Conditional Access policy.

**EntraGoat Administrator S2** (Admin MFA)

- Risk: admin has no MFA method registered: a password alone signs in
- Recommendation: Register MFA for this admin now (a phishing-resistant method if possible) and enforce MFA for all admin roles with a Conditional Access policy.

**Isaiah Langer** (Admin MFA)

- Risk: admin has no MFA method registered: a password alone signs in
- Recommendation: Register MFA for this admin now (a phishing-resistant method if possible) and enforce MFA for all admin roles with a Conditional Access policy.

**Lidia Holloway** (Admin MFA)

- Risk: admin has no MFA method registered: a password alone signs in
- Recommendation: Register MFA for this admin now (a phishing-resistant method if possible) and enforce MFA for all admin roles with a Conditional Access policy.

**Megan Bowen** (Admin MFA)

- Risk: admin has no MFA method registered: a password alone signs in
- Recommendation: Register MFA for this admin now (a phishing-resistant method if possible) and enforce MFA for all admin roles with a Conditional Access policy.

**Nestor Wilke** (Admin MFA)

- Risk: admin has no MFA method registered: a password alone signs in
- Recommendation: Register MFA for this admin now (a phishing-resistant method if possible) and enforce MFA for all admin roles with a Conditional Access policy.

**Corporate Finance Analytics** (Privileged service principals)

- Risk: AppRoleAssignment.ReadWrite.All: can grant itself any Graph permission, including RoleManagement.ReadWrite.Directory
- Recommendation: Ask the app owner why it needs these rights; remove the ones it does not need or replace write permissions with read-only ones.

**ProvisioningHealthPME** (Privileged service principals)

- Risk: RoleManagement.ReadWrite.Directory: can assign any Entra role, including Global Administrator, to itself; Entra role Global Administrator; Policy.ReadWrite.ConditionalAccess: can switch off Conditional Access policies; Policy.ReadWrite.AuthenticationMethod: can weaken the authentication methods policy; Mail.ReadWrite: can read and change every mailbox; User.ReadWrite.All: can change any user's properties; Directory.ReadWrite.All: broad write access to users, groups and other directory objects; Mail.Send: can send mail as any user
- Recommendation: Report only: this app runs the lab platform. Do not change it; raise the risk with the platform owner.

**managedenvironments-ar-tenant-connector-ame** (Privileged service principals)

- Risk: UserAuthenticationMethod.ReadWrite.All: can add sign-in methods (for example a Temporary Access Pass) to any user; RoleManagement.ReadWrite.Directory: can assign any Entra role, including Global Administrator, to itself; Entra role Global Administrator; Policy.ReadWrite.ConditionalAccess: can switch off Conditional Access policies; Policy.ReadWrite.AuthenticationMethod: can weaken the authentication methods policy; Mail.ReadWrite: can read and change every mailbox; User.ReadWrite.All: can change any user's properties; Directory.ReadWrite.All: broad write access to users, groups and other directory objects; Mail.Send: can send mail as any user
- Recommendation: Report only: this app runs the lab platform. Do not change it; raise the risk with the platform owner.

### HIGH (5)

**MOD Administrator** (Admin MFA)

- Risk: MFA is registered but no tenant policy enforces it (no security defaults, no CA policy requiring MFA)
- Recommendation: Enforce MFA for all admin roles with a Conditional Access policy (or turn on security defaults); exclude one break-glass account.

**Whole tenant** (Legacy authentication)

- Risk: legacy authentication is open: a stolen password works without MFA through old protocols
- Recommendation: Create a Conditional Access policy that blocks legacy authentication (client apps: Exchange ActiveSync clients and other clients) for all users; run it in report-only mode first and exclude one break-glass account.

**Global Administrator role** (Privileged roles)

- Risk: 7 people (plus 2 service principals) hold Global Administrator; Microsoft recommends fewer than five people
- Recommendation: Reduce Global Administrators to fewer than five people: give each admin the least-privileged role for the job (for example User Administrator) and keep two cloud-only emergency access accounts.

**ExchangeOnlineApp-26-04-15-01** (Privileged service principals)

- Risk: Entra role Exchange Administrator
- Recommendation: Ask the app owner why it needs these rights; remove the ones it does not need or replace write permissions with read-only ones.

**MOD Demo Platform UnifiedApiConsumer** (Privileged service principals)

- Risk: User.ReadWrite.All: can change any user's properties
- Recommendation: Ask the app owner why it needs these rights; remove the ones it does not need or replace write permissions with read-only ones.

### MEDIUM (4)

**Privileged Identity Management** (Privileged roles)

- Risk: all privileged access is standing: no privileged role is eligible through Privileged Identity Management
- Recommendation: Make admin roles eligible in Privileged Identity Management (activation on demand, with MFA and a time limit) instead of permanently active; keep only the emergency access accounts permanent.

**Privileged role assignments** (Privileged roles)

- Risk: 10 active assignments of privileged roles; Microsoft recommends fewer than ten
- Recommendation: Review the privileged role assignments and remove the ones that are not needed (target: fewer than ten).

**ME-SecurityScanner** (Privileged service principals)

- Risk: read permissions only: Directory.Read.All, Policy.Read.All, PrivilegedAccess.Read.AzureResources
- Recommendation: Confirm that these read permissions are still needed; remove unused ones.

**chat-with-your-entra-reader** (Privileged service principals)

- Risk: read permissions only: Application.Read.All, AuditLog.Read.All, Policy.Read.All, RoleManagement.Read.Directory, User.Read.All
- Recommendation: Confirm that these read permissions are still needed; remove unused ones.
