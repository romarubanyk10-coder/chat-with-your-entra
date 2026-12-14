# Chat with Your Entra - Entra ID security audit

- Tenant: Pearson lab tenant (Contoso demo)
- Generated (UTC): 2026-12-13T22:07:07Z
- Code version: `44d88e6+local-changes`

## Summary

| CRITICAL | HIGH | MEDIUM | LOW |
|---|---|---|---|
| 12 | 7 | 4 | 0 |

## Executive summary

_Written by the model gpt-5.4-mini, from the findings in this report; every finding below is decided in code._

Overall risk: CRITICAL. Findings by severity: 12 CRITICAL, 7 HIGH, 4 MEDIUM, 0 LOW. The most urgent issues are 9 admins without any MFA method registered, the DataSync-Production service principal with Organization.ReadWrite.All and an escalation path through Legacy-Automation-Service, and the two lab platform service principals ProvisioningHealthPME and managedenvironments-ar-tenant-connector-ame, which are reported but should not be changed. Other critical issues are the privileged service principals ProvisioningHealthPME and managedenvironments-ar-tenant-connector-ame themselves as lab platform items, plus the remaining critical admin and service principal findings in the audit data. First actions should be to register MFA for all admins and enforce it with Conditional Access, reduce exposure from the non-lab privileged service principals by removing unneeded rights and reviewing credentials, and address the tenant-wide legacy authentication gap. The audit also found 7 people plus 2 service principals holding Global Administrator, standing privileged access with no PIM eligibility, and 12 active privileged role assignments. Scope notes and failed checks: legacy authentication evidence is incomplete because the sign-in log could not be read; Exchange Online protocol settings and non-interactive sign-ins were not checked; delegated grants and permissions to other APIs beyond Microsoft Graph were not checked; per-user MFA settings, disabled accounts, emergency access account identification, and time limits of active assignments were not checked.

## Checks

| Check | Status | Findings | Scope and limits |
|---|---|---|---|
| Privileged service principals | ok | 9 | Checks Microsoft Graph application permissions and privileged Entra roles held by service principals. Permissions to other APIs (for example Exchange Online) and delegated grants are not checked. |
| Admin MFA | ok | 10 | Admins = users with any Entra admin role (isAdmin in the registration report). Legacy per-user MFA settings are not checked. Disabled accounts are not in the report. |
| Legacy authentication | partial | 1 | Exchange Online protocol settings (for example SMTP AUTH per mailbox) are not visible through Microsoft Graph. Sign-in log: interactive user sign-ins of the last 30 days; non-interactive sign-ins are not checked. Exclusions inside blocking policies are not evaluated. The sign-in log could not be read, so the evidence part of this check is missing. |
| Privileged roles | ok | 3 | Privileged roles (see privileged_classification) at directory scope; a group assigned to a role counts as one assignment. Emergency access accounts are not identified (Graph has no reliable marker for them). Time limits of active assignments are not checked. |

## Findings

Evidence for every finding is in the JSON file next to this one.

### CRITICAL (12)

**Alice Johnson** (Admin MFA)

- Risk: admin has no MFA method registered: a password alone signs in
- Recommendation: Register MFA for this admin now (a phishing-resistant method if possible) and enforce MFA for all admin roles with a Conditional Access policy.

**Allan Deyoung** (Admin MFA)

- Risk: admin has no MFA method registered: a password alone signs in
- Recommendation: Register MFA for this admin now (a phishing-resistant method if possible) and enforce MFA for all admin roles with a Conditional Access policy.

**Bob Smith** (Admin MFA)

- Risk: admin has no MFA method registered: a password alone signs in
- Recommendation: Register MFA for this admin now (a phishing-resistant method if possible) and enforce MFA for all admin roles with a Conditional Access policy.

**Carol Davis** (Admin MFA)

- Risk: admin has no MFA method registered: a password alone signs in
- Recommendation: Register MFA for this admin now (a phishing-resistant method if possible) and enforce MFA for all admin roles with a Conditional Access policy.

**EntraGoat Administrator S6** (Admin MFA)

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

**DataSync-Production** (Privileged service principals)

- Risk: Organization.ReadWrite.All: can add a trusted certificate authority for certificate-based sign-in and so sign in as any user; escalation path: another app owns it (Legacy-Automation-Service): whoever controls that app can add a credential here and act with this app's rights
- Recommendation: Remove the non-admin users and the apps that own this app and its app registration, then review its credentials.

**ProvisioningHealthPME** (Privileged service principals)

- Risk: RoleManagement.ReadWrite.Directory: can assign any Entra role, including Global Administrator, to itself; Entra role Global Administrator; Policy.ReadWrite.ConditionalAccess: can switch off Conditional Access policies; Policy.ReadWrite.AuthenticationMethod: can weaken the authentication methods policy; Mail.ReadWrite: can read and change every mailbox; User.ReadWrite.All: can change any user's properties; Directory.ReadWrite.All: broad write access to users, groups and other directory objects; Mail.Send: can send mail as any user; User.EnableDisableAccount.All: not a read-only permission and not on our risk lists, review it; User.Invite.All: not a read-only permission and not on our risk lists, review it; User-PasswordProfile.ReadWrite.All: not a read-only permission and not on our risk lists, review it; User.ManageIdentities.All: not a read-only permission and not on our risk lists, review it
- Recommendation: Report only: this app runs the lab platform. Do not change it; raise the risk with the platform owner.

**managedenvironments-ar-tenant-connector-ame** (Privileged service principals)

- Risk: UserAuthenticationMethod.ReadWrite.All: can add sign-in methods (for example a Temporary Access Pass) to any user; RoleManagement.ReadWrite.Directory: can assign any Entra role, including Global Administrator, to itself; Entra role Global Administrator; Policy.ReadWrite.ConditionalAccess: can switch off Conditional Access policies; Policy.ReadWrite.AuthenticationMethod: can weaken the authentication methods policy; Mail.ReadWrite: can read and change every mailbox; User.ReadWrite.All: can change any user's properties; Directory.ReadWrite.All: broad write access to users, groups and other directory objects; Mail.Send: can send mail as any user; User.EnableDisableAccount.All: not a read-only permission and not on our risk lists, review it; User.ManageIdentities.All: not a read-only permission and not on our risk lists, review it; CloudPC.ReadWrite.All: not a read-only permission and not on our risk lists, review it; Policy.ReadWrite.Authorization: not a read-only permission and not on our risk lists, review it
- Recommendation: Report only: this app runs the lab platform. Do not change it; raise the risk with the platform owner.

### HIGH (7)

**MOD Administrator** (Admin MFA)

- Risk: MFA is registered but no tenant policy enforces it (no security defaults, no CA policy requiring MFA)
- Recommendation: Enforce MFA for all admin roles with a Conditional Access policy (or turn on security defaults); exclude one break-glass account.

**Whole tenant** (Legacy authentication)

- Risk: legacy authentication is open: a stolen password works without MFA through old protocols; the sign-in log could not be read, so earlier legacy sign-ins (CRITICAL) are not ruled out
- Recommendation: Create a Conditional Access policy that blocks legacy authentication (client apps: Exchange ActiveSync clients and other clients) for all users; run it in report-only mode first and exclude one break-glass account.

**Global Administrator role** (Privileged roles)

- Risk: 7 people (plus 2 service principals) hold Global Administrator; Microsoft recommends fewer than five people
- Recommendation: Reduce Global Administrators to fewer than five people: give each admin the least-privileged role for the job (for example User Administrator) and keep two cloud-only emergency access accounts.

**ExchangeOnlineApp-26-04-15-01** (Privileged service principals)

- Risk: Entra role Exchange Administrator
- Recommendation: Ask the app owner why it needs these rights; remove the ones it does not need or replace write permissions with read-only ones.

**Legacy-Automation-Service** (Privileged service principals)

- Risk: Application.ReadWrite.OwnedBy: can add a credential to every app it owns and sign in as that app
- Recommendation: Ask the app owner why it needs these rights; remove the ones it does not need or replace write permissions with read-only ones.

**MOD Demo Platform UnifiedApiConsumer** (Privileged service principals)

- Risk: User.ReadWrite.All: can change any user's properties; SecurityActions.ReadWrite.All: not a read-only permission and not on our risk lists, review it; EduRoster.ReadWrite.All: not a read-only permission and not on our risk lists, review it; DeviceManagementServiceConfig.ReadWrite.All: not a read-only permission and not on our risk lists, review it; MailboxSettings.ReadWrite: not a read-only permission and not on our risk lists, review it; AdministrativeUnit.ReadWrite.All: not a read-only permission and not on our risk lists, review it; DeviceManagementConfiguration.ReadWrite.All: not a read-only permission and not on our risk lists, review it; CloudPC.ReadWrite.All: not a read-only permission and not on our risk lists, review it
- Recommendation: Ask the app owner why it needs these rights; remove the ones it does not need or replace write permissions with read-only ones.

**Organization-Config-Manager** (Privileged service principals)

- Risk: Policy.ReadWrite.AuthenticationMethod: can weaken the authentication methods policy
- Recommendation: Ask the app owner why it needs these rights; remove the ones it does not need or replace write permissions with read-only ones.

### MEDIUM (4)

**Privileged Identity Management** (Privileged roles)

- Risk: all privileged access is standing: no privileged role is eligible through Privileged Identity Management
- Recommendation: Make admin roles eligible in Privileged Identity Management (activation on demand, with MFA and a time limit) instead of permanently active; keep only the emergency access accounts permanent.

**Privileged role assignments** (Privileged roles)

- Risk: 12 active assignments of privileged roles; Microsoft recommends fewer than ten
- Recommendation: Review the privileged role assignments and remove the ones that are not needed (target: fewer than ten).

**ME-SecurityScanner** (Privileged service principals)

- Risk: other Graph permissions, not on our risk lists: Directory.Read.All, Policy.Read.All, PrivilegedAccess.Read.AzureResources
- Recommendation: Confirm that these read permissions are still needed; remove unused ones.

**chat-with-your-entra-reader** (Privileged service principals)

- Risk: other Graph permissions, not on our risk lists: Application.Read.All, AuditLog.Read.All, Policy.Read.All, RoleManagement.Read.Directory, User.Read.All
- Recommendation: Confirm that these read permissions are still needed; remove unused ones.
