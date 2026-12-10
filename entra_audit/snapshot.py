"""Stage 1 - read users, Global Administrators and Conditional Access from the Pearson tenant.

Every number is compared with the manual baseline taken in the portal on 04.12.2026
(Technical Writeup, section 1.1). If script and portal disagree, one of them is wrong,
and we have to find out which before any agent relies on this data.

Usage (from the repository root, with the virtual environment active):
    python -m entra_audit.snapshot
"""

from entra_audit.graph import GraphClient, GraphError

GLOBAL_ADMIN_TEMPLATE_ID = "62e90394-69f5-4237-9190-012177145e10"  # the same in every tenant
OUR_APP = "chat-with-your-entra-reader"  # created by us after the baseline, so it is excluded

# Manual baseline from the Entra admin center, 04.12.2026.
BASELINE = {
    "Users: members": 34,  # 33 in the portal on 04.12 + 1 test user added by the operator (not a finding)
    "Users: guests": 0,
    "Global Administrators": 8,
    "  of them service principals": 2,
    "Conditional Access policies": 0,
    "Security defaults enabled": False,
    "App registrations (without ours)": 5,
}


def principal_type(assignment: dict) -> str:
    """'#microsoft.graph.servicePrincipal' -> 'servicePrincipal'."""
    return (assignment.get("principal") or {}).get("@odata.type", "").removeprefix("#microsoft.graph.")


def principal_name(assignment: dict) -> str:
    return (assignment.get("principal") or {}).get("displayName") or "?"


def main() -> int:
    graph = GraphClient()

    # 1. Read: five GET requests, one per question we answered by hand in the portal.
    users = graph.get_all("/users", {"$select": "displayName,userType,accountEnabled", "$top": "999"})
    admins = graph.get_all(
        "/roleManagement/directory/roleAssignments",
        {"$filter": f"roleDefinitionId eq '{GLOBAL_ADMIN_TEMPLATE_ID}'", "$expand": "principal"},
    )
    policies = graph.get_all("/identity/conditionalAccess/policies", {"$select": "displayName,state"})
    security_defaults = graph.get("/policies/identitySecurityDefaultsEnforcementPolicy")
    apps = graph.get_all("/applications", {"$select": "displayName"})

    # 2. Count the same things we counted by hand.
    actual = {
        "Users: members": sum(u.get("userType") == "Member" for u in users),
        "Users: guests": sum(u.get("userType") == "Guest" for u in users),
        "Global Administrators": len(admins),
        "  of them service principals": sum(principal_type(a) == "servicePrincipal" for a in admins),
        "Conditional Access policies": len(policies),
        "Security defaults enabled": security_defaults.get("isEnabled"),
        "App registrations (without ours)": sum(a.get("displayName") != OUR_APP for a in apps),
    }

    # 3. Compare with the baseline.
    print(f"{'Check':<36}{'Script':>8}{'Portal':>9}  Match")
    for check, expected in BASELINE.items():
        value = actual[check]
        print(f"{check:<36}{value!s:>8}{expected!s:>9}  {'✅' if value == expected else '❌'}")

    print("\nGlobal Administrators (active assignments):")
    for assignment in sorted(admins, key=lambda a: (principal_type(a), principal_name(a))):
        print(f"  - [{principal_type(assignment)}] {principal_name(assignment)}")

    # 4. Least-privilege proof: groups are NOT among our five permissions, so Graph must refuse.
    try:
        graph.get("/groups", {"$top": "1"})
        print("\nLeast privilege: GET /groups -> 200  ❌ UNEXPECTED: the app can read groups")
    except GraphError as error:
        print(f"\nLeast privilege: GET /groups -> {error.status} {error.code}  ✅ refused as expected")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
