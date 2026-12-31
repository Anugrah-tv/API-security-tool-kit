"""Authentication Security Testing module.

Tests for missing auth, invalid/expired tokens, JWT issues,
bypass indicators, RBAC, and authorization checks.
"""

from __future__ import annotations

import base64
import json
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin

import requests

from .config import DEFAULT_TIMEOUT, DEFAULT_USER_AGENT, DEFAULT_VERIFY_SSL, CONCURRENT_REQUESTS
from .discovery import Endpoint


@dataclass
class AuthFinding:
    test: str
    endpoint: str
    method: str
    vulnerable: bool
    detail: str
    severity: str = "medium"

    def to_dict(self) -> dict[str, Any]:
        return {
            "test": self.test,
            "endpoint": self.endpoint,
            "method": self.method,
            "vulnerable": self.vulnerable,
            "detail": self.detail,
            "severity": self.severity,
        }


class AuthSecurityTester:
    def __init__(self, base_url: str, timeout: int = DEFAULT_TIMEOUT,
                 verify_ssl: bool = DEFAULT_VERIFY_SSL,
                 user_agent: str = DEFAULT_USER_AGENT,
                 token: str | None = None):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.verify_ssl = verify_ssl
        self.user_agent = user_agent
        self.token = token
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": user_agent})
        self.findings: list[AuthFinding] = []

    def _headers(self, token: str | None = None) -> dict[str, str]:
        headers = {}
        if token or self.token:
            headers["Authorization"] = f"Bearer {token or self.token}"
        return headers

    def _request(self, method: str, url: str, headers: dict[str, str] | None = None,
                 **kwargs) -> requests.Response | None:
        try:
            return self.session.request(method, url, timeout=self.timeout,
                                        verify=self.verify_ssl,
                                        headers=headers or {},
                                        **kwargs)
        except requests.RequestException:
            return None

    def test_missing_authentication(self, endpoint: Endpoint) -> AuthFinding:
        """Check if an endpoint that claims auth is reachable without credentials."""
        url = urljoin(self.base_url + "/", endpoint.path.lstrip("/")) if not endpoint.url.startswith("http") else endpoint.url
        resp = self._request(endpoint.method, url)
        vulnerable = resp is not None and resp.status_code not in {401, 403}
        detail = f"Status {resp.status_code}" if resp else "No response"
        if vulnerable:
            detail += " - accessible without authentication"
        finding = AuthFinding(
            test="Missing Authentication",
            endpoint=endpoint.url,
            method=endpoint.method,
            vulnerable=vulnerable,
            detail=detail,
            severity="high" if vulnerable else "info",
        )
        self.findings.append(finding)
        return finding

    def test_invalid_token(self, endpoint: Endpoint, invalid_token: str = "invalid.token.value") -> AuthFinding:
        url = endpoint.url
        resp = self._request(endpoint.method, url, headers=self._headers(invalid_token))
        vulnerable = resp is not None and resp.status_code not in {401, 403}
        detail = f"Status {resp.status_code}" if resp else "No response"
        if vulnerable:
            detail += " - invalid token accepted"
        finding = AuthFinding(
            test="Invalid Token",
            endpoint=url,
            method=endpoint.method,
            vulnerable=vulnerable,
            detail=detail,
            severity="high" if vulnerable else "info",
        )
        self.findings.append(finding)
        return finding

    def test_expired_token(self, endpoint: Endpoint, expired_token: str | None = None) -> AuthFinding:
        """Use a clearly expired JWT or a token marked expired."""
        token = expired_token or ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
                                  "eyJleHAiOjB9."
                                  "signature")
        url = endpoint.url
        resp = self._request(endpoint.method, url, headers=self._headers(token))
        vulnerable = resp is not None and resp.status_code not in {401, 403}
        detail = f"Status {resp.status_code}" if resp else "No response"
        if vulnerable:
            detail += " - expired token accepted"
        finding = AuthFinding(
            test="Expired Token",
            endpoint=url,
            method=endpoint.method,
            vulnerable=vulnerable,
            detail=detail,
            severity="high" if vulnerable else "info",
        )
        self.findings.append(finding)
        return finding

    def test_jwt_security(self, endpoint: Endpoint, token: str | None = None) -> AuthFinding:
        """Basic JWT algorithm and signature checks."""
        tok = token or self.token
        if not tok:
            finding = AuthFinding(
                test="JWT Security Configuration",
                endpoint=endpoint.url,
                method=endpoint.method,
                vulnerable=False,
                detail="No token provided to analyze",
                severity="info",
            )
            self.findings.append(finding)
            return finding

        parts = tok.split(".")
        vulnerable = False
        details = []

        if len(parts) != 3:
            details.append("Not a standard JWT (not 3 parts)")
            vulnerable = True
        else:
            header_b64 = parts[0] + "=" * (-len(parts[0]) % 4)
            try:
                header = json.loads(base64.urlsafe_b64decode(header_b64))
                alg = header.get("alg", "none")
                if alg.lower() == "none":
                    details.append("JWT algorithm is 'none'")
                    vulnerable = True
                else:
                    details.append(f"JWT algorithm: {alg}")
            except Exception as e:
                details.append(f"Could not decode JWT header: {e}")
                vulnerable = True

        finding = AuthFinding(
            test="JWT Security Configuration",
            endpoint=endpoint.url,
            method=endpoint.method,
            vulnerable=vulnerable,
            detail="; ".join(details) or "JWT appears structurally valid",
            severity="high" if vulnerable else "info",
        )
        self.findings.append(finding)
        return finding

    def test_auth_bypass(self, endpoint: Endpoint) -> AuthFinding:
        """Common auth bypass indicators: URL manipulation, method override."""
        url = endpoint.url
        bypass_variants = [
            url + "/../admin",
            url + ";admin",
            url + "?role=admin",
            url + "?admin=true",
        ]
        vulnerable = False
        details = []
        for variant in bypass_variants:
            resp = self._request(endpoint.method, variant)
            if resp is not None and resp.status_code == 200:
                vulnerable = True
                details.append(f"Bypass variant returned 200: {variant}")
        detail = "; ".join(details) if details else "No bypass indicators found"
        finding = AuthFinding(
            test="Authentication Bypass",
            endpoint=url,
            method=endpoint.method,
            vulnerable=vulnerable,
            detail=detail,
            severity="critical" if vulnerable else "info",
        )
        self.findings.append(finding)
        return finding

    def test_rbac(self, endpoint: Endpoint, user_token: str | None = None,
                  admin_token: str | None = None) -> AuthFinding:
        """Check role-based access control between user and admin tokens."""
        url = endpoint.url
        results = []
        for label, token in [("user", user_token), ("admin", admin_token)]:
            if not token:
                continue
            resp = self._request(endpoint.method, url, headers=self._headers(token))
            results.append(f"{label}: {resp.status_code}" if resp else f"{label}: no response")

        vulnerable = False
        detail = "; ".join(results) if results else "No tokens provided"
        # If both user and admin get 200 on an admin-only path, flag potential over-privilege
        if user_token and admin_token:
            resp_u = self._request(endpoint.method, url, headers=self._headers(user_token))
            resp_a = self._request(endpoint.method, url, headers=self._headers(admin_token))
            if resp_u and resp_a and resp_u.status_code == 200 and resp_a.status_code == 200:
                vulnerable = True
                detail += " - user and admin both received 200 (possible over-privilege)"

        finding = AuthFinding(
            test="Role-Based Access Control",
            endpoint=url,
            method=endpoint.method,
            vulnerable=vulnerable,
            detail=detail,
            severity="high" if vulnerable else "info",
        )
        self.findings.append(finding)
        return finding

    def run_all(self, endpoints: list[Endpoint], user_token: str | None = None,
                admin_token: str | None = None) -> list[AuthFinding]:
        def test_one(ep: Endpoint) -> None:
            if ep.requires_auth:
                self.test_missing_authentication(ep)
                self.test_invalid_token(ep)
                self.test_expired_token(ep)
                self.test_jwt_security(ep)
                self.test_auth_bypass(ep)
                self.test_rbac(ep, user_token=user_token, admin_token=admin_token)
            else:
                self.test_missing_authentication(ep)

        with ThreadPoolExecutor(max_workers=CONCURRENT_REQUESTS) as executor:
            futures = {executor.submit(test_one, ep): ep for ep in endpoints}
            for future in as_completed(futures):
                future.result()
        return self.findings

    def print_findings(self) -> None:
        from rich.console import Console
        from rich.table import Table
        console = Console()
        table = Table(title="Authentication Security Findings")
        table.add_column("Test", style="cyan")
        table.add_column("Endpoint", style="magenta")
        table.add_column("Method", style="green")
        table.add_column("Vulnerable", style="red")
        table.add_column("Severity", style="yellow")
        table.add_column("Detail", style="white")

        for f in self.findings:
            table.add_row(
                f.test,
                f.endpoint,
                f.method,
                "Yes" if f.vulnerable else "No",
                f.severity,
                f.detail,
            )
        console.print(table)
