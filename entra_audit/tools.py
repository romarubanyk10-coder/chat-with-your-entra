"""Stage 2 - the agent's tools: small, read-only questions to the Pearson tenant.

Every tool
- takes only simple arguments and validates them: what the model sends is untrusted input;
- returns compact JSON with only the fields an answer needs (data minimisation);
- reports Graph errors as data, so the model can say "I am not allowed to read that"
  instead of the program crashing.

The model only ever sees TOOLS (the menu). Only functions in ALLOWED_FUNCTIONS can run.
"""

import datetime as dt
import json
import os
import re
import sys
from functools import cache

from entra_audit.graph import GraphClient, GraphError

_graph: GraphClient | None = None


def graph() -> GraphClient:
    """One Graph connection for the whole session, created on first use."""
    global _graph
    if _graph is None:
        _graph = GraphClient()
    return _graph


def _principal_type(principal: dict) -> str:
    """'#microsoft.graph.servicePrincipal' -> 'servicePrincipal'."""
    return (principal or {}).get("@odata.type", "").removeprefix("#microsoft.graph.")


@cache
def _role_definitions() -> dict[str, dict]:
    """All Entra role definitions, keyed by lower-case name. Read once per session."""
    definitions = graph().get_all(
        "/roleManagement/directory/roleDefinitions", {"$select": "id,displayName,isPrivileged"}
    )
    return {d["displayName"].casefold(): d for d in definitions}


# --- 1. The real functions. Plain Python: the model never sees this code. ---------------


def get_tenant_overview() -> dict:
    users = graph().get_all("/users", {"$select": "userType,accountEnabled", "$top": "999"})
    policies = graph().get_all("/identity/conditionalAccess/policies", {"$select": "id"})
    security_defaults = graph().get("/policies/identitySecurityDefaultsEnforcementPolicy")
    return {
        "users_members": sum(u.get("userType") == "Member" for u in users),
        "users_guests": sum(u.get("userType") == "Guest" for u in users),
        "users_disabled": sum(u.get("accountEnabled") is False for u in users),
        "security_defaults_enabled": security_defaults.get("isEnabled"),
        "conditional_access_policies": len(policies),
    }


def list_role_members(role_name: str) -> dict:
    # The role is looked up in a list we downloaded ourselves. The model's text never
    # becomes part of a Graph query, so it cannot inject anything into one.
    definition = _role_definitions().get(role_name.strip().casefold())
    if definition is None:
        words = role_name.casefold().split()
        similar = [d["displayName"] for key, d in _role_definitions().items() if any(w in key for w in words)]
        return {"error": "unknown_role", "role_name": role_name, "similar_roles": sorted(similar)[:10]}

    assignments = graph().get_all(
        "/roleManagement/directory/roleAssignments",
        {"$filter": f"roleDefinitionId eq '{definition['id']}'", "$expand": "principal"},
    )
    members = [
        {"name": (a.get("principal") or {}).get("displayName") or "?", "type": _principal_type(a.get("principal"))}
        for a in assignments
    ]
    return {
        "role": definition["displayName"],
        "active_assignments": len(members),
        "members": sorted(members, key=lambda m: (m["type"], m["name"])),
        "note": "Active assignments only. Assignments that are only eligible through PIM are not included.",
    }


def list_conditional_access_policies() -> dict:
    policies = graph().get_all("/identity/conditionalAccess/policies", {"$select": "displayName,state,grantControls"})
    return {
        "count": len(policies),
        "policies": [
            {
                "name": p.get("displayName"),
                "state": p.get("state"),
                "grant_controls": (p.get("grantControls") or {}).get("builtInControls", []),
            }
            for p in policies
        ],
    }


NAME_PATTERN = re.compile(r"^[A-Za-z0-9 ._-]{1,64}$")  # letters, digits, space . _ - only


def find_users(name_starts_with: str) -> dict:
    # This text DOES go into a Graph filter, so it is checked first: no quotes, no brackets,
    # nothing that could change the meaning of the query (the OData version of SQL injection).
    if not NAME_PATTERN.match(name_starts_with):
        return {"error": "invalid_input", "allowed": "1-64 characters: letters, digits, space, . _ -"}
    users = graph().get_all(
        "/users",
        {
            "$filter": f"startswith(displayName,'{name_starts_with}')",
            "$select": "displayName,userType,accountEnabled,jobTitle,department",
            "$top": "10",
        },
    )
    return {
        "matches": [
            {
                "name": u.get("displayName"),
                "user_type": u.get("userType"),
                "account_enabled": u.get("accountEnabled"),
                "job_title": u.get("jobTitle"),
                "department": u.get("department"),
            }
            for u in users[:10]
        ]
    }


# --- Stage 3: audit checks. They return findings with a severity, not raw lists. ---------

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
GRAPH_APP_ID = "00000003-0000-0000-c000-000000000000"  # Microsoft Graph, the same in every tenant
MICROSOFT_TENANT_IDS = {  # tenants that own Microsoft's first-party apps
    "f8cdef31-a31e-4b4a-93e4-5f571e91255a",
    "72f988bf-86f1-41af-91ab-2d7cd011db47",
}
CRITICAL_ROLES = {"Global Administrator", "Privileged Role Administrator", "Privileged Authentication Administrator"}
# Used only if Graph does not classify roles (isPrivileged is null): high-impact built-in roles, our own choice.
FALLBACK_PRIVILEGED_ROLES = CRITICAL_ROLES | {
    "Application Administrator", "Authentication Administrator", "Authentication Policy Administrator",
    "Cloud Application Administrator", "Conditional Access Administrator", "Exchange Administrator",
    "Helpdesk Administrator", "Hybrid Identity Administrator", "Intune Administrator", "Password Administrator",
    "Security Administrator", "SharePoint Administrator", "User Administrator",
}

# Business context the model cannot know: apps that run the Pearson lab itself (baseline, 04.12.2026).
# They are reported like any other finding, but must never be changed by us.
LAB_PLATFORM_APPS = {"ProvisioningHealthPME", "managedenvironments-ar-tenant-connector-ame"}

# Graph application permissions, rated by what an attacker who controls the app could do.
# Sources: Microsoft Graph permissions reference; public privilege-escalation research
# (SpecterOps "Azure privilege escalation via service principal abuse", Semperis EntraGoat).
CRITICAL_GRAPH_PERMISSIONS = {
    "RoleManagement.ReadWrite.Directory": "can assign any Entra role, including Global Administrator, to itself",
    "AppRoleAssignment.ReadWrite.All": "can grant itself any Graph permission, including RoleManagement.ReadWrite.Directory",
    "Application.ReadWrite.All": "can add a credential to any app or service principal and sign in as it",
    "UserAuthenticationMethod.ReadWrite.All": "can add sign-in methods (for example a Temporary Access Pass) to any user",
    "Domain.ReadWrite.All": "can add and federate a domain and so forge sign-ins",
    "Organization.ReadWrite.All": "can add a trusted certificate authority for certificate-based sign-in and so sign in as any user",
}
HIGH_GRAPH_PERMISSIONS = {
    "Directory.ReadWrite.All": "broad write access to users, groups and other directory objects",
    "User.ReadWrite.All": "can change any user's properties",
    "Group.ReadWrite.All": "can change any group, its members and owners",
    "GroupMember.ReadWrite.All": "can add members to groups that grant access",
    "Policy.ReadWrite.ConditionalAccess": "can switch off Conditional Access policies",
    "Policy.ReadWrite.AuthenticationMethod": "can weaken the authentication methods policy",
    "Mail.ReadWrite": "can read and change every mailbox",
    "Mail.Send": "can send mail as any user",
    "Files.ReadWrite.All": "can read and change every file",
    "Sites.FullControl.All": "full control of every SharePoint site",
    "Application.ReadWrite.OwnedBy": "can add a credential to every app it owns and sign in as that app",
}
NOT_READ_WORDS = ("Write", "Update", "Create", "Delete")


def _is_read_only(permission):
    """True only for a clear read permission: Resource.Read..., e.g. Directory.Read.All or User.ReadBasic.All.

    Graph names are Resource.Operation[.Scope]. Only the operation part is checked, so a resource name
    such as RoleManagement or DeviceManagement cannot trigger a match. Anything we cannot read as
    "read" (Send, FullControl, Manage..., Invite, Create, an unknown shape) counts as not read-only.
    """
    parts = permission.split(".")
    if len(parts) < 2:
        return False
    operation = parts[1]
    return operation.startswith("Read") and not any(word in operation for word in NOT_READ_WORDS)


@cache
def _privileged_definitions() -> tuple[tuple[dict, ...], str]:
    """Privileged Entra roles and where that classification came from.

    Graph's isPrivileged flag is nullable: null means "classification unavailable", not "not privileged".
    If Graph flags no role at all, we fall back to our own list and say so, instead of silently
    concluding that nobody holds a privileged role.
    """
    definitions = list(_role_definitions().values())
    flagged = tuple(d for d in definitions if d.get("isPrivileged") is True)
    if flagged:
        return flagged, "isPrivileged flag from Microsoft Graph"
    fallback = tuple(d for d in definitions if d["displayName"] in FALLBACK_PRIVILEGED_ROLES)
    return fallback, "our fallback list of high-impact roles (Graph returned no isPrivileged classification)"


@cache
def _privileged_role_holders() -> dict[str, list]:
    """Active members of every privileged Entra role: {role name: [principal, ...]}."""
    holders = {}
    for definition in _privileged_definitions()[0]:
        assignments = graph().get_all(
            "/roleManagement/directory/roleAssignments",
            {"$filter": f"roleDefinitionId eq '{definition['id']}'", "$expand": "principal"},
        )
        principals = [a.get("principal") for a in assignments if a.get("principal")]
        if principals:
            holders[definition["displayName"]] = principals
    return holders


def _active_credentials(obj: dict) -> dict:
    """Count secrets and certificates that have not expired yet."""
    now = dt.datetime.now(dt.timezone.utc)

    def active(credentials):
        return sum(
            1 for c in credentials or []
            if c.get("endDateTime") and dt.datetime.fromisoformat(c["endDateTime"].replace("Z", "+00:00")) > now
        )

    return {"secrets": active(obj.get("passwordCredentials")), "certificates": active(obj.get("keyCredentials"))}


def _owners(path: str, admin_ids: set) -> list[dict]:
    owners = graph().get_all(path, {"$select": "id,displayName"})
    return [
        {"name": o.get("displayName") or "?", "type": _principal_type(o), "is_admin": o.get("id") in admin_ids}
        for o in owners
    ]


def _service_principal_fix(finding: dict) -> str:
    if finding["lab_platform_do_not_modify"]:
        return "Report only: this app runs the lab platform. Do not change it; raise the risk with the platform owner."
    if finding.get("escalation_path"):
        return ("Remove the non-admin users and the apps that own this app and its app registration, "
                "then review its credentials.")
    if finding["microsoft_first_party"]:
        return "Microsoft service: check that the service is in use before changing anything."
    if finding["severity"] in ("CRITICAL", "HIGH"):
        return ("Ask the app owner why it needs these rights; remove the ones it does not need "
                "or replace write permissions with read-only ones.")
    if finding["severity"] == "MEDIUM":
        return "Confirm that these read permissions are still needed; remove unused ones."
    return "No action needed; review in the next access review."


def audit_privileged_service_principals() -> dict:
    # 1. Which Graph application permissions has each service principal been granted?
    graph_sp = graph().get_all(
        "/servicePrincipals", {"$filter": f"appId eq '{GRAPH_APP_ID}'", "$select": "id,appRoles"}
    )[0]
    permission_names = {role["id"]: role["value"] for role in graph_sp.get("appRoles", [])}
    found: dict[str, dict] = {}
    for grant in graph().get_all(f"/servicePrincipals/{graph_sp['id']}/appRoleAssignedTo"):
        permission = permission_names.get(grant.get("appRoleId"))
        if permission and grant.get("principalType") == "ServicePrincipal":
            entry = found.setdefault(grant["principalId"], {"graph_permissions": [], "directory_roles": []})
            entry["graph_permissions"].append(permission)

    # 2. Which privileged Entra roles do service principals hold? Remember admin users too.
    admin_ids = set()
    for role, principals in _privileged_role_holders().items():
        for principal in principals:
            if _principal_type(principal) == "servicePrincipal":
                entry = found.setdefault(principal["id"], {"graph_permissions": [], "directory_roles": []})
                entry["directory_roles"].append(role)
            else:
                admin_ids.add(principal.get("id"))

    # 3. Rate each service principal and look at who could take it over (owners, credentials).
    tenant_id = os.environ.get("PEARSON_TENANT_ID")
    findings = []
    for sp_id, entry in found.items():
        sp = graph().get(
            f"/servicePrincipals/{sp_id}",
            {"$select": "displayName,appId,appOwnerOrganizationId,publisherName,passwordCredentials,keyCredentials"},
        )
        critical = [f"{p}: {CRITICAL_GRAPH_PERMISSIONS[p]}" for p in entry["graph_permissions"] if p in CRITICAL_GRAPH_PERMISSIONS]
        high = [f"{p}: {HIGH_GRAPH_PERMISSIONS[p]}" for p in entry["graph_permissions"] if p in HIGH_GRAPH_PERMISSIONS]
        critical += [f"Entra role {r}" for r in entry["directory_roles"] if r in CRITICAL_ROLES]
        high += [f"Entra role {r}" for r in entry["directory_roles"] if r not in CRITICAL_ROLES]
        # Fail-safe default: a permission missing from our lists counts as harmless only if it clearly just reads.
        unrated = [p for p in entry["graph_permissions"] if p not in CRITICAL_GRAPH_PERMISSIONS and p not in HIGH_GRAPH_PERMISSIONS]
        high += [f"{p}: not a read-only permission and not on our risk lists, review it" for p in unrated if not _is_read_only(p)]
        severity = "CRITICAL" if critical else "HIGH" if high else "MEDIUM" if entry["graph_permissions"] else "LOW"

        finding = {
            "service_principal": sp.get("displayName"),
            "severity": severity,
            "microsoft_first_party": sp.get("appOwnerOrganizationId") in MICROSOFT_TENANT_IDS,
            "publisher": sp.get("publisherName"),
            "lab_platform_do_not_modify": sp.get("displayName") in LAB_PLATFORM_APPS,
            "dangerous_rights": critical + high,
            "other_graph_permissions": sorted(p for p in unrated if _is_read_only(p)),
            "owners": _owners(f"/servicePrincipals/{sp_id}/owners", admin_ids),
            "active_credentials_on_service_principal": _active_credentials(sp),
        }
        if sp.get("appOwnerOrganizationId") == tenant_id:  # the app is registered in this tenant
            apps = graph().get_all(
                "/applications",
                {"$filter": f"appId eq '{sp['appId']}'", "$select": "id,passwordCredentials,keyCredentials"},
            )
            if apps:
                finding["app_registration_owners"] = _owners(f"/applications/{apps[0]['id']}/owners", admin_ids)
                finding["active_credentials_on_app_registration"] = _active_credentials(apps[0])

        # 4. Escalation path: a powerful app that a non-admin user or another app can control.
        all_owners = finding["owners"] + finding.get("app_registration_owners", [])
        paths = []
        if any(o["type"] == "user" and not o["is_admin"] for o in all_owners):
            paths.append("a non-admin owner can add a credential and act with this app's rights")
        owner_apps = sorted({o["name"] for o in all_owners if o["type"] == "servicePrincipal"})
        if owner_apps:
            paths.append(f"another app owns it ({', '.join(owner_apps)}): whoever controls that app can add a "
                         "credential here and act with this app's rights")
        if severity in ("CRITICAL", "HIGH") and paths:
            finding["escalation_path"] = "; ".join(paths)
            finding["severity"] = "CRITICAL"

        # 5. The fix is decided here, in code, not left to the model.
        finding["recommendation"] = _service_principal_fix(finding)
        findings.append(finding)

    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["service_principal"] or ""))
    return {
        "service_principals_checked": len(findings),
        "findings": findings,
        "scope_note": "Checks Microsoft Graph application permissions and privileged Entra roles held by service "
        "principals. Permissions to other APIs (for example Exchange Online) and delegated grants are not checked.",
    }


def audit_admin_mfa() -> dict:
    # 1. Is MFA enforced anywhere? Security defaults, or an enabled Conditional Access policy that requires it.
    security_defaults = graph().get("/policies/identitySecurityDefaultsEnforcementPolicy").get("isEnabled")
    policies = graph().get_all("/identity/conditionalAccess/policies", {"$select": "displayName,state,grantControls"})
    mfa_policies = [
        p.get("displayName") for p in policies
        if p.get("state") == "enabled"
        and ("mfa" in ((p.get("grantControls") or {}).get("builtInControls") or [])
             or (p.get("grantControls") or {}).get("authenticationStrength"))
    ]
    enforced = bool(security_defaults or mfa_policies)

    # 2. Which admins have registered a strong method? (Report needs Entra ID P1/P2 and AuditLog.Read.All.)
    details = graph().get_all("/reports/authenticationMethods/userRegistrationDetails")
    findings = []
    for user in (d for d in details if d.get("isAdmin")):
        registered = bool(user.get("isMfaRegistered"))
        if not registered:
            severity, risk = "CRITICAL", "admin has no MFA method registered: a password alone signs in"
            fix = ("Register MFA for this admin now (a phishing-resistant method if possible) and enforce MFA "
                   "for all admin roles with a Conditional Access policy.")
        elif not enforced:
            severity = "HIGH"
            risk = "MFA is registered but no tenant policy enforces it (no security defaults, no CA policy requiring MFA)"
            fix = ("Enforce MFA for all admin roles with a Conditional Access policy (or turn on security defaults); "
                   "exclude one break-glass account.")
        else:
            severity, risk = "LOW", "MFA registered and an enforcement policy exists (check that it covers this admin)"
            fix = "Confirm that the enforcing policy covers this admin."
        findings.append({
            "admin": user.get("userDisplayName"),
            "severity": severity,
            "risk": risk,
            "mfa_registered": registered,
            "mfa_capable": user.get("isMfaCapable"),
            "passwordless_capable": user.get("isPasswordlessCapable"),
            "methods_registered": user.get("methodsRegistered") or [],
            "recommendation": fix,
        })
    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["admin"] or ""))
    return {
        "mfa_enforcement": {
            "security_defaults_enabled": security_defaults,
            "conditional_access_policies_requiring_mfa": mfa_policies,
            "enforced": enforced,
        },
        "admins_checked": len(findings),
        "findings": findings,
        "scope_note": "Admins = users with any Entra admin role (isAdmin in the registration report). "
        "Legacy per-user MFA settings are not checked. Disabled accounts are not in the report.",
    }


# Sign-in log values for modern clients. Everything else (Exchange ActiveSync, IMAP, POP, SMTP,
# "Other clients", ...) is legacy authentication: an old protocol that cannot ask for a second factor.
MODERN_CLIENT_APPS = {"browser", "mobile apps and desktop clients", "modern clients"}
LEGACY_LOOKBACK_DAYS = 30  # Entra ID P1/P2 keeps sign-in logs for 30 days
# The sign-in log is the slowest Graph endpoint we use: ask for small pages, wait longer per page,
# and stop after the newest SIGN_IN_LIMIT entries (Graph returns them newest first).
SIGN_IN_PAGE_SIZE = 100
SIGN_IN_TIMEOUT = 60
SIGN_IN_LIMIT = 1000


def audit_legacy_authentication() -> dict:
    # 1. Is the old door locked? Security defaults, or an enabled CA policy that blocks legacy clients.
    security_defaults = graph().get("/policies/identitySecurityDefaultsEnforcementPolicy").get("isEnabled")
    policies = graph().get_all(
        "/identity/conditionalAccess/policies", {"$select": "displayName,state,conditions,grantControls"}
    )
    blocking_policies = []
    for policy in policies:
        conditions = policy.get("conditions") or {}
        client_types = set(conditions.get("clientAppTypes") or [])
        controls = (policy.get("grantControls") or {}).get("builtInControls") or []
        if "block" in controls and client_types & {"exchangeActiveSync", "other"}:
            blocking_policies.append({
                "name": policy.get("displayName"),
                "state": policy.get("state"),
                "all_users": "All" in ((conditions.get("users") or {}).get("includeUsers") or []),
            })
    blocked = bool(security_defaults) or any(p["state"] == "enabled" and p["all_users"] for p in blocking_policies)

    # 2. Did anyone actually come in through the old door? Read the sign-in log here, in our code,
    #    and send the model only counts and names - never IP addresses or locations.
    since = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=LEGACY_LOOKBACK_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ")
    sign_ins, limit_reached, log_error = [], False, None
    try:
        sign_ins, limit_reached = graph().get_limited(
            "/auditLogs/signIns",
            {"$filter": f"createdDateTime ge {since}", "$top": str(SIGN_IN_PAGE_SIZE)},
            max_items=SIGN_IN_LIMIT,
            timeout=SIGN_IN_TIMEOUT,
        )
    except GraphError as error:
        # The policy part is already known: report the missing evidence instead of failing the whole check.
        log_error = {"status": error.status, "code": error.code}
    legacy = [
        s for s in sign_ins
        if (s.get("clientAppUsed") or "").strip() and s["clientAppUsed"].strip().casefold() not in MODERN_CLIENT_APPS
    ]
    successful = [s for s in legacy if ((s.get("status") or {}).get("errorCode")) == 0]
    by_client: dict[str, int] = {}
    for s in legacy:
        by_client[s["clientAppUsed"]] = by_client.get(s["clientAppUsed"], 0) + 1

    # 3. Rate it. The fix is decided in code, not left to the model.
    if blocked:
        severity, risk = "LOW", "legacy authentication is blocked for all users"
    elif successful:
        severity, risk = "CRITICAL", "legacy authentication is open and accounts signed in through it (no MFA possible)"
    elif log_error:
        severity = "HIGH"
        risk = ("legacy authentication is open: a stolen password works without MFA through old protocols; "
                "the sign-in log could not be read, so earlier legacy sign-ins (CRITICAL) are not ruled out")
    else:
        severity, risk = "HIGH", "legacy authentication is open: a stolen password works without MFA through old protocols"

    scope = [
        "Exchange Online protocol settings (for example SMTP AUTH per mailbox) are not visible through Microsoft Graph.",
        f"Sign-in log: interactive user sign-ins of the last {LEGACY_LOOKBACK_DAYS} days; non-interactive sign-ins are not checked.",
        "Exclusions inside blocking policies are not evaluated.",
    ]
    if limit_reached:
        scope.append(f"Only the newest {SIGN_IN_LIMIT} sign-ins were checked.")
    if log_error:
        scope.append("The sign-in log could not be read, so the evidence part of this check is missing.")
    return {
        "severity": severity,
        "risk": risk,
        "legacy_authentication_blocked": blocked,
        "security_defaults_enabled": security_defaults,
        "blocking_policies": blocking_policies,
        "sign_in_log": {
            "read": log_error is None,
            "error": log_error,
            "period_days": LEGACY_LOOKBACK_DAYS,
            "sign_ins_checked": len(sign_ins),
            "limit_reached": limit_reached,
        },
        # None (not zeros) when the log was not read: "no evidence" must not look like "no legacy sign-ins".
        "legacy_sign_ins": None if log_error else {
            "total": len(legacy),
            "successful": len(successful),
            "failed": len(legacy) - len(successful),
            "by_client_app": by_client,
            "users": sorted({s.get("userDisplayName") or "?" for s in legacy})[:10],
        },
        "recommendation": "Create a Conditional Access policy that blocks legacy authentication "
        "(client apps: Exchange ActiveSync clients and other clients) for all users; "
        "run it in report-only mode first and exclude one break-glass account.",
        "scope_note": " ".join(scope),
    }


# Microsoft: "assign the Global Administrator role to fewer than five people" and
# "limit the number of privileged role assignments to less than 10" (Best practices for Microsoft Entra roles).
GA_MAX_PEOPLE = 4
PRIVILEGED_ASSIGNMENTS_MAX = 9


def audit_privileged_roles() -> dict:
    # 1. Who holds privileged roles right now (active assignments)?
    holders = _privileged_role_holders()  # {role name: [principal, ...]}, shared with the service principal check
    by_role = {role: len(principals) for role, principals in sorted(holders.items())}
    total_assignments = sum(by_role.values())
    global_admins = holders.get("Global Administrator", [])
    ga_people = sorted(p.get("displayName") or "?" for p in global_admins if _principal_type(p) == "user")
    ga_apps = sorted(p.get("displayName") or "?" for p in global_admins if _principal_type(p) == "servicePrincipal")

    # Sanity check: Entra never lets the last Global Administrator remove itself, so a tenant always has one.
    # Zero means our data is incomplete, not that the tenant is safe.
    impossible_zero = "global administrator" in _role_definitions() and not global_admins

    # 2. Just-in-time access: how many privileged roles are only *eligible* in Privileged Identity Management
    #    (the admin activates the role for a few hours when needed) instead of always active?
    privileged, classification = _privileged_definitions()
    privileged_ids = {d["id"] for d in privileged}
    eligible, pim_error = None, None
    try:
        instances = graph().get_all("/roleManagement/directory/roleEligibilityScheduleInstances")
        eligible = sum(1 for i in instances if i.get("roleDefinitionId") in privileged_ids)
    except GraphError as error:
        pim_error = {"status": error.status, "code": error.code}

    # 3. Compare with Microsoft's recommendations. The fix is decided here, in code.
    findings = []
    if len(ga_people) > GA_MAX_PEOPLE:
        findings.append({
            "finding": "too_many_global_admins",
            "severity": "HIGH",
            "risk": f"{len(ga_people)} people (plus {len(ga_apps)} service principals) hold Global Administrator; "
            "Microsoft recommends fewer than five people",
            "people": ga_people,
            "service_principals": ga_apps,
            "recommendation": "Reduce Global Administrators to fewer than five people: give each admin the "
            "least-privileged role for the job (for example User Administrator) and keep two cloud-only "
            "emergency access accounts.",
        })
    if total_assignments > PRIVILEGED_ASSIGNMENTS_MAX:
        findings.append({
            "finding": "too_many_privileged_assignments",
            "severity": "MEDIUM",
            "risk": f"{total_assignments} active assignments of privileged roles; Microsoft recommends fewer than ten",
            "by_role": by_role,
            "recommendation": "Review the privileged role assignments and remove the ones that are not needed "
            "(target: fewer than ten).",
        })
    if eligible == 0 and total_assignments:
        findings.append({
            "finding": "no_just_in_time_access",
            "severity": "MEDIUM",
            "risk": "all privileged access is standing: no privileged role is eligible through Privileged Identity Management",
            "recommendation": "Make admin roles eligible in Privileged Identity Management (activation on demand, "
            "with MFA and a time limit) instead of permanently active; keep only the emergency access accounts permanent.",
        })
    if impossible_zero:
        findings = []  # incomplete data: rate nothing rather than rate the wrong picture
    elif not findings:
        findings.append({
            "finding": "within_recommendations",
            "severity": "LOW",
            "risk": "privileged role assignments are within Microsoft's recommendations",
            "recommendation": "No action needed; review in the next access review.",
        })

    scope = [
        "Privileged roles (see privileged_classification) at directory scope; a group assigned to a role counts as one assignment.",
        "Emergency access accounts are not identified (Graph has no reliable marker for them).",
        "Time limits of active assignments are not checked.",
    ]
    if pim_error:
        scope.append("Privileged Identity Management eligibility could not be read, so just-in-time access was not rated.")
    if impossible_zero:
        scope.append("No Global Administrator was found, which is impossible in a real tenant: the role data is "
                     "incomplete, so this check gives no rating.")
    findings.sort(key=lambda f: SEVERITY_ORDER[f["severity"]])
    return {
        "complete": pim_error is None and not impossible_zero,
        "privileged_classification": classification,
        "global_admins": {"people": ga_people, "service_principals": ga_apps},
        "privileged_assignments": total_assignments,
        "eligible_privileged_assignments": eligible,
        "pim_error": pim_error,
        "findings": findings,
        "scope_note": " ".join(scope),
    }


# --- 2. The menu for the model: names, descriptions and argument schemas. ---------------

_NO_ARGUMENTS = {"type": "object", "properties": {}, "required": [], "additionalProperties": False}

TOOLS = [
    {
        "type": "function",
        "name": "get_tenant_overview",
        "description": "Counts of member, guest and disabled users; whether security defaults are enabled; "
        "number of Conditional Access policies.",
        "parameters": _NO_ARGUMENTS,
        "strict": True,
    },
    {
        "type": "function",
        "name": "list_role_members",
        "description": "Who holds a Microsoft Entra role (active assignments): name and type "
        "(user, servicePrincipal or group) of each member.",
        "parameters": {
            "type": "object",
            "properties": {
                "role_name": {
                    "type": "string",
                    "description": "Exact role name, for example Global Administrator or Privileged Role Administrator",
                }
            },
            "required": ["role_name"],
            "additionalProperties": False,
        },
        "strict": True,
    },
    {
        "type": "function",
        "name": "list_conditional_access_policies",
        "description": "All Conditional Access policies with their state and grant controls (for example mfa, block).",
        "parameters": _NO_ARGUMENTS,
        "strict": True,
    },
    {
        "type": "function",
        "name": "find_users",
        "description": "Find up to 10 users whose display name starts with the given text: "
        "user type, whether the account is enabled, job title, department.",
        "parameters": {
            "type": "object",
            "properties": {
                "name_starts_with": {
                    "type": "string",
                    "description": "Beginning of the display name, for example Megan",
                }
            },
            "required": ["name_starts_with"],
            "additionalProperties": False,
        },
        "strict": True,
    },
    {
        "type": "function",
        "name": "audit_privileged_service_principals",
        "description": "Audit check: service principals with dangerous Microsoft Graph application permissions or "
        "privileged Entra roles, rated CRITICAL/HIGH/MEDIUM/LOW, with their owners, active credentials and "
        "privilege-escalation paths (a non-admin owner of a powerful app).",
        "parameters": _NO_ARGUMENTS,
        "strict": True,
    },
    {
        "type": "function",
        "name": "audit_admin_mfa",
        "description": "Audit check: whether MFA is enforced (security defaults or Conditional Access) and which "
        "admins have registered MFA methods, rated CRITICAL/HIGH/LOW.",
        "parameters": _NO_ARGUMENTS,
        "strict": True,
    },
    {
        "type": "function",
        "name": "audit_legacy_authentication",
        "description": "Audit check: whether legacy authentication (old protocols such as IMAP, POP, SMTP, "
        "Exchange ActiveSync that cannot do MFA) is blocked, and whether anyone signed in through it in the "
        "last 30 days. Rated CRITICAL/HIGH/LOW.",
        "parameters": _NO_ARGUMENTS,
        "strict": True,
    },
    {
        "type": "function",
        "name": "audit_privileged_roles",
        "description": "Audit check: number of Global Administrators and of privileged role assignments compared "
        "with Microsoft's recommendations, and whether admin access is just-in-time (eligible in Privileged "
        "Identity Management) or standing. Rated HIGH/MEDIUM/LOW.",
        "parameters": _NO_ARGUMENTS,
        "strict": True,
    },
]

# --- 3. Allow-list: the ONLY functions our code will run, whatever the model asks for. ---

ALLOWED_FUNCTIONS = {
    "get_tenant_overview": get_tenant_overview,
    "list_role_members": list_role_members,
    "list_conditional_access_policies": list_conditional_access_policies,
    "find_users": find_users,
    "audit_privileged_service_principals": audit_privileged_service_principals,
    "audit_admin_mfa": audit_admin_mfa,
    "audit_legacy_authentication": audit_legacy_authentication,
    "audit_privileged_roles": audit_privileged_roles,
}


def run_tool(name: str, arguments_json: str) -> str:
    """Run one tool call requested by the model and return its result as JSON text."""
    function = ALLOWED_FUNCTIONS.get(name)
    if function is None:
        return json.dumps({"error": f"tool {name} is not allowed"})
    try:
        result = function(**json.loads(arguments_json))
    except GraphError as error:
        result = {"error": "graph_error", "status": error.status, "code": error.code}
    except (TypeError, ValueError):
        result = {"error": "bad_arguments", "arguments": arguments_json}
    except Exception as error:  # last line of defence: one failing tool must not crash the whole agent
        print(f"  [tool error] {name}: {type(error).__name__}", file=sys.stderr)
        result = {"error": "tool_failed", "type": type(error).__name__}
    return json.dumps(result, ensure_ascii=False)
