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
}


@cache
def _privileged_role_holders() -> dict[str, list]:
    """Active members of every privileged Entra role: {role name: [principal, ...]}."""
    holders = {}
    for definition in _role_definitions().values():
        if not definition.get("isPrivileged"):
            continue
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
        severity = "CRITICAL" if critical else "HIGH" if high else "MEDIUM" if entry["graph_permissions"] else "LOW"

        finding = {
            "service_principal": sp.get("displayName"),
            "severity": severity,
            "microsoft_first_party": sp.get("appOwnerOrganizationId") in MICROSOFT_TENANT_IDS,
            "publisher": sp.get("publisherName"),
            "lab_platform_do_not_modify": sp.get("displayName") in LAB_PLATFORM_APPS,
            "dangerous_rights": critical + high,
            "other_graph_permissions": sorted(
                p for p in entry["graph_permissions"] if p not in CRITICAL_GRAPH_PERMISSIONS and p not in HIGH_GRAPH_PERMISSIONS
            ),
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

        # 4. Escalation path: a powerful app that a non-admin can control.
        all_owners = finding["owners"] + finding.get("app_registration_owners", [])
        if severity in ("CRITICAL", "HIGH") and any(o["type"] == "user" and not o["is_admin"] for o in all_owners):
            finding["escalation_path"] = "a non-admin owner can add a credential and act with this app's rights"
            finding["severity"] = "CRITICAL"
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
        elif not enforced:
            severity = "HIGH"
            risk = "MFA is registered but no tenant policy enforces it (no security defaults, no CA policy requiring MFA)"
        else:
            severity, risk = "LOW", "MFA registered and an enforcement policy exists (check that it covers this admin)"
        findings.append({
            "admin": user.get("userDisplayName"),
            "severity": severity,
            "risk": risk,
            "mfa_registered": registered,
            "mfa_capable": user.get("isMfaCapable"),
            "passwordless_capable": user.get("isPasswordlessCapable"),
            "methods_registered": user.get("methodsRegistered") or [],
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
]

# --- 3. Allow-list: the ONLY functions our code will run, whatever the model asks for. ---

ALLOWED_FUNCTIONS = {
    "get_tenant_overview": get_tenant_overview,
    "list_role_members": list_role_members,
    "list_conditional_access_policies": list_conditional_access_policies,
    "find_users": find_users,
    "audit_privileged_service_principals": audit_privileged_service_principals,
    "audit_admin_mfa": audit_admin_mfa,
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
    return json.dumps(result, ensure_ascii=False)
