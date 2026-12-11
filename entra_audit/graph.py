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
DEFAULT_TIMEOUT = 30  # seconds to wait for one Graph answer; slow endpoints pass a longer value


class GraphError(Exception):
    """A Graph request failed. Carries the HTTP status and Graph's own error code."""

    def __init__(self, status: int, code: str, message: str):
        super().__init__(f"{status} {code}: {message}")
        self.status = status
        self.code = code


def _retry_after(response: requests.Response) -> int:
    """Seconds Graph asks us to wait (Retry-After header), 5 if missing, at most 30."""
    try:
        return min(int(response.headers.get("Retry-After", "5")), 30)
    except ValueError:
        return 5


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

    def get(self, path: str, params: dict | None = None, timeout: int = DEFAULT_TIMEOUT) -> dict:
        """One GET request, e.g. get("/policies/identitySecurityDefaultsEnforcementPolicy")."""
        url = f"{GRAPH_BASE}{path}"
        if params:
            # Spaces become %20 and "$" stays as is: the form Graph's OData parser expects.
            url += "?" + urlencode(params, quote_via=quote, safe="$,")
        return self._request(url, timeout)

    def get_all(self, path: str, params: dict | None = None, timeout: int = DEFAULT_TIMEOUT) -> list[dict]:
        """GET a collection and follow @odata.nextLink until every page has been read."""
        items, _ = self.get_limited(path, params, max_items=None, timeout=timeout)
        return items

    def get_limited(
        self, path: str, params: dict | None, max_items: int | None, timeout: int = DEFAULT_TIMEOUT
    ) -> tuple[list[dict], bool]:
        """Like get_all, but stops once max_items are collected (in Graph's order).

        Returns (items, more_available): more_available=True means the limit was reached
        and Graph still had further pages, so the result is not the whole collection.
        """
        page = self.get(path, params, timeout)
        items = list(page.get("value", []))
        while next_link := page.get("@odata.nextLink"):
            if max_items is not None and len(items) >= max_items:
                return items[:max_items], True
            page = self._request(next_link, timeout)  # the link already carries all query parameters
            items.extend(page.get("value", []))
        if max_items is not None and len(items) > max_items:
            return items[:max_items], True
        return items, False

    def _request(self, url: str, timeout: int = DEFAULT_TIMEOUT) -> dict:
        for attempt in range(3):
            # The SDK caches the token and renews it shortly before it expires.
            token = self._credential.get_token(GRAPH_SCOPE).token
            try:
                response = self._session.get(
                    url,
                    headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
                    timeout=timeout,
                )
            except requests.exceptions.Timeout:
                # Graph took the request but did not answer in time: try once more, then give up
                # with a GraphError, so the tool can report it as data instead of crashing the agent.
                if attempt == 0:
                    continue
                raise GraphError(0, "Timeout", f"no answer from Graph within {timeout} s (2 attempts)")
            except requests.exceptions.ConnectionError:
                if attempt < 2:
                    time.sleep(2)
                    continue
                raise GraphError(0, "ConnectionError", "could not reach graph.microsoft.com")
            if response.status_code in (429, 503, 504) and attempt < 2:
                # Throttled (429) or Graph busy (503/504): wait as long as Graph asks, then try again.
                time.sleep(_retry_after(response))
                continue
            if response.status_code >= 400:
                try:
                    error = response.json().get("error", {})
                except ValueError:
                    error = {}
                raise GraphError(response.status_code, error.get("code", ""), error.get("message", ""))
            return response.json()
        raise GraphError(429, "TooManyRequests", "still throttled after 3 attempts")
