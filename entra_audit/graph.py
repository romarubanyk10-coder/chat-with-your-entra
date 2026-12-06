"""Minimal read-only Microsoft Graph client for the Pearson (target) tenant.

One identity, one way in: the app registration chat-with-your-entra-reader signs in with
its certificate from the macOS Keychain. This module only sends GET requests, and the app's
Graph permissions are read-only, so nothing here can change the tenant.
"""

import os
import time
from urllib.parse import quote, urlencode

import keyring
import requests
from azure.identity import CertificateCredential
from dotenv import load_dotenv

GRAPH_BASE = "https://graph.microsoft.com/v1.0"
GRAPH_SCOPE = "https://graph.microsoft.com/.default"  # = "all application permissions granted to me"
KEYCHAIN_SERVICE = "chat-with-your-entra"  # same labels as tools/make_cert.py
KEYCHAIN_ACCOUNT = "pearson-reader-certificate"


class GraphError(Exception):
    """A Graph request failed. Carries the HTTP status and Graph's own error code."""

    def __init__(self, status: int, code: str, message: str):
        super().__init__(f"{status} {code}: {message}")
        self.status = status
        self.code = code


class GraphClient:
    """Signs in as the reader app and sends GET requests to Microsoft Graph."""

    def __init__(self) -> None:
        # 1. Configuration: tenant and client IDs of the Pearson app registration (not secrets).
        load_dotenv()
        # 2. The private key goes from the Keychain straight into memory.
        certificate_pem = keyring.get_password(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT)
        if certificate_pem is None:
            raise SystemExit("No certificate in the Keychain. Run: python tools/make_cert.py")
        # 3. Explicit credential for the Pearson tenant (never DefaultAzureCredential: two tenants).
        self._credential = CertificateCredential(
            os.environ["PEARSON_TENANT_ID"],
            os.environ["PEARSON_CLIENT_ID"],
            certificate_data=certificate_pem.encode(),
        )
        self._session = requests.Session()

    def get(self, path: str, params: dict | None = None) -> dict:
        """One GET request, e.g. get("/policies/identitySecurityDefaultsEnforcementPolicy")."""
        url = f"{GRAPH_BASE}{path}"
        if params:
            # Spaces become %20 and "$" stays as is: the form Graph's OData parser expects.
            url += "?" + urlencode(params, quote_via=quote, safe="$,")
        return self._request(url)

    def get_all(self, path: str, params: dict | None = None) -> list[dict]:
        """GET a collection and follow @odata.nextLink until every page has been read."""
        page = self.get(path, params)
        items = list(page.get("value", []))
        while next_link := page.get("@odata.nextLink"):
            page = self._request(next_link)  # the link already carries all query parameters
            items.extend(page.get("value", []))
        return items

    def _request(self, url: str) -> dict:
        for attempt in range(3):
            # The SDK caches the token and renews it shortly before it expires.
            token = self._credential.get_token(GRAPH_SCOPE).token
            response = self._session.get(
                url,
                headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
                timeout=30,
            )
            if response.status_code == 429 and attempt < 2:
                # Throttled: wait as long as Graph asks, then try again.
                time.sleep(int(response.headers.get("Retry-After", "5")))
                continue
            if response.status_code >= 400:
                try:
                    error = response.json().get("error", {})
                except ValueError:
                    error = {}
                raise GraphError(response.status_code, error.get("code", ""), error.get("message", ""))
            return response.json()
        raise GraphError(429, "TooManyRequests", "still throttled after 3 attempts")
