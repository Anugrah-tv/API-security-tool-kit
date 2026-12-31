"""OWASP API Security Top 10 Checklist module.

Comprehensive checklist-based security assessment.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class ChecklistItem:
    category: str
    check: str
    status: str  # pass / fail / n/a
    evidence: str = ""
    remediation: str = ""


class APISecurityChecklist:
    def __init__(self):
        self.items: list[ChecklistItem] = []

    def _add(self, category: str, check: str, status: str,
             evidence: str = "", remediation: str = "") -> ChecklistItem:
        item = ChecklistItem(category=category, check=check, status=status,
                             evidence=evidence, remediation=remediation)
        self.items.append(item)
        return item

    def assess_https(self, base_url: str) -> ChecklistItem:
        enforced = base_url.startswith("https://")
        return self._add(
            "Security Misconfiguration",
            "HTTPS enforcement",
            "pass" if enforced else "fail",
            evidence=f"Base URL: {base_url}",
            remediation="Enforce HTTPS/TLS for all API traffic",
        )

    def assess_cors(self, allow_origin: str | None = None,
                    allow_credentials: bool = False) -> ChecklistItem:
        issues = []
        if allow_origin == "*":
            issues.append("Wildcard CORS origin")
        if allow_origin == "*" and allow_credentials:
            issues.append("Wildcard origin with credentials")
        status = "fail" if issues else "pass"
        return self._add(
            "Security Misconfiguration",
            "CORS configuration",
            status,
            evidence="; ".join(issues) if issues else "CORS appears restrictive",
            remediation="Restrict CORS to specific trusted origins",
        )

    def assess_security_headers(self, headers: dict[str, str]) -> ChecklistItem:
        required = ["x-content-type-options", "x-frame-options",
                    "content-security-policy", "strict-transport-security"]
        present = [h for h in required if h.lower() in {k.lower() for k in headers}]
        missing = [h for h in required if h not in present]
        status = "pass" if not missing else "fail"
        return self._add(
            "Security Misconfiguration",
            "Security headers",
            status,
            evidence=f"Present: {', '.join(present) or 'none'}; Missing: {', '.join(missing) or 'none'}",
            remediation="Add missing security headers",
        )

    def assess_sensitive_info(self, responses: list[dict]) -> ChecklistItem:
        """Scan response bodies/headers for sensitive info exposure."""
        patterns = ["password", "secret", "api_key", "apikey", "token", "credit_card", "ssn"]
        exposed = []
        for resp in responses:
            body = str(resp.get("body", ""))
            for p in patterns:
                if p in body.lower():
                    exposed.append(p)
        status = "fail" if exposed else "pass"
        return self._add(
            "Sensitive Information Exposure",
            "Sensitive information exposure",
            status,
            evidence=f"Patterns found: {', '.join(set(exposed)) or 'none'}",
            remediation="Remove sensitive data from API responses",
        )

    def assess_input_validation(self, endpoints_with_validation: int,
                                total_endpoints: int) -> ChecklistItem:
        status = "pass" if endpoints_with_validation == total_endpoints else "fail"
        return self._add(
            "Input validation",
            "Input validation",
            status,
            evidence=f"{endpoints_with_validation}/{total_endpoints} endpoints validate input",
            remediation="Implement input validation on all endpoints",
        )

    def assess_error_handling(self, detailed_errors: bool) -> ChecklistItem:
        status = "fail" if detailed_errors else "pass"
        return self._add(
            "Error handling",
            "Error handling",
            status,
            evidence="Detailed error messages exposed" if detailed_errors else "Errors are generic",
            remediation="Return generic error messages to clients",
        )

    def assess_bola(self, protected: bool) -> ChecklistItem:
        return self._add(
            "API1:2023 Broken Object Level Authorization",
            "BOLA - object-level authorization checks",
            "pass" if protected else "fail",
            evidence="Object-level authorization enforced" if protected else "No object-level authorization",
            remediation="Check object ownership on every request",
        )

    def assess_auth(self, strong_auth: bool) -> ChecklistItem:
        return self._add(
            "API2:2023 Broken Authentication",
            "Authentication strength",
            "pass" if strong_auth else "fail",
            evidence="Strong authentication in place" if strong_auth else "Weak or missing authentication",
            remediation="Implement strong authentication (MFA, strong passwords)",
        )

    def assess_bfla(self, protected: bool) -> ChecklistItem:
        return self._add(
            "API5:2023 Broken Function Level Authorization",
            "Function-level authorization checks",
            "pass" if protected else "fail",
            evidence="Function-level authorization enforced" if protected else "No function-level authorization",
            remediation="Enforce RBAC on all functions",
        )

    def assess_inventory(self, documented: int, total: int) -> ChecklistItem:
        status = "pass" if documented == total else "fail"
        return self._add(
            "API9:2023 Improper Inventory Management",
            "API inventory documentation",
            status,
            evidence=f"{documented}/{total} endpoints documented",
            remediation="Maintain up-to-date API inventory",
        )

    def assess_ssrf(self, protected: bool) -> ChecklistItem:
        return self._add(
            "API7:2023 Server-Side Request Forgery",
            "SSRF protection",
            "pass" if protected else "fail",
            evidence="SSRF protections in place" if protected else "No SSRF protections detected",
            remediation="Validate and sanitize user-supplied URLs",
        )

    def summary(self) -> dict[str, Any]:
        total = len(self.items)
        passed = sum(1 for i in self.items if i.status == "pass")
        failed = sum(1 for i in self.items if i.status == "fail")
        na = sum(1 for i in self.items if i.status == "n/a")
        return {
            "total": total,
            "passed": passed,
            "failed": failed,
            "na": na,
            "score": round((passed / total) * 100, 2) if total else 0.0,
        }

    def print_report(self) -> None:
        from rich.console import Console
        from rich.table import Table
        console = Console()
        table = Table(title="OWASP API Security Top 10 Checklist")
        table.add_column("Category", style="cyan")
        table.add_column("Check", style="magenta")
        table.add_column("Status", style="green")
        table.add_column("Evidence", style="white")
        table.add_column("Remediation", style="yellow")

        for item in self.items:
            status_style = "green" if item.status == "pass" else ("red" if item.status == "fail" else "white")
            table.add_row(
                item.category,
                item.check,
                f"[{status_style}]{item.status}[/{status_style}]",
                item.evidence,
                item.remediation,
            )
        console.print(table)
        summ = self.summary()
        console.print(f"\n[bold]Score: {summ['score']}%  "
                      f"Passed: {summ['passed']}  Failed: {summ['failed']}  N/A: {summ['na']}[/bold]")
