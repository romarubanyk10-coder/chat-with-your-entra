"""Stage 2 - the agent's tools: small, read-only questions to the Pearson tenant.

Every tool
- takes only simple arguments and validates them: what the model sends is untrusted input;
- returns compact JSON with only the fields an answer needs (data minimisation);
- reports Graph errors as data, so the model can say "I am not allowed to read that"
  instead of the program crashing.

The model only ever sees TOOLS (the menu). Only functions in ALLOWED_FUNCTIONS can run.
"""

import json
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
    definitions = graph().get_all("/roleManagement/directory/roleDefinitions", {"$select": "id,displayName"})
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
]

# --- 3. Allow-list: the ONLY functions our code will run, whatever the model asks for. ---

ALLOWED_FUNCTIONS = {
    "get_tenant_overview": get_tenant_overview,
    "list_role_members": list_role_members,
    "list_conditional_access_policies": list_conditional_access_policies,
    "find_users": find_users,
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
