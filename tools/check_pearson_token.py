"""Stage 1 - prove the Pearson credential works, without reading any tenant data.

Signs in as the app registration with the certificate from the macOS Keychain, asks for an
app-only Microsoft Graph token and prints what is INSIDE it: which app, which permissions
(the "roles" claim), and that no user is involved. The token itself and all IDs are never
printed; IDs are only compared with .env.

Usage (from the repository root, with the virtual environment active):
    python tools/check_pearson_token.py
"""

import base64
import datetime as dt
import json
import os
import sys

import keyring
from azure.identity import CertificateCredential
from dotenv import load_dotenv

KEYCHAIN_SERVICE = "chat-with-your-entra"  # same labels as tools/make_cert.py
KEYCHAIN_ACCOUNT = "pearson-reader-certificate"
GRAPH_SCOPE = "https://graph.microsoft.com/.default"  # = "all application permissions granted to me"


def token_claims(jwt: str) -> dict:
    """Read the middle part of a JWT (the claims). Display only: no signature check needed here."""
    payload = jwt.split(".")[1]
    payload += "=" * (-len(payload) % 4)  # base64url without padding -> add padding back
    return json.loads(base64.urlsafe_b64decode(payload))


def main() -> int:
    # 1. Configuration: tenant and client IDs of the Pearson app registration (not secrets).
    load_dotenv()
    tenant_id = os.environ["PEARSON_TENANT_ID"]
    client_id = os.environ["PEARSON_CLIENT_ID"]

    # 2. The private key comes from the Keychain straight into memory.
    certificate_pem = keyring.get_password(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT)
    if certificate_pem is None:
        print("No certificate in the Keychain. Run: python tools/make_cert.py")
        return 1

    # 3. Explicit credential for the Pearson tenant (never DefaultAzureCredential: two tenants).
    with CertificateCredential(tenant_id, client_id, certificate_data=certificate_pem.encode()) as credential:
        access_token = credential.get_token(GRAPH_SCOPE)

    # 4. Show what the token says about us.
    claims = token_claims(access_token.token)
    expires = dt.datetime.fromtimestamp(access_token.expires_on, dt.timezone.utc)
    app_only = "roles" in claims and "scp" not in claims  # scp would mean a signed-in user

    print(f"App in the token:      {claims.get('app_displayname')}")
    print(f"Tenant matches .env:   {claims.get('tid') == tenant_id}")
    print(f"App ID matches .env:   {claims.get('appid') == client_id}")
    print(f"Token type:            {'app-only (no user involved)' if app_only else 'UNEXPECTED - check permissions'}")
    print(f"Token expires (UTC):   {expires:%H:%M}")
    print("Permissions in the token (roles):")
    for role in sorted(claims.get("roles", [])):
        print(f"  - {role}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
