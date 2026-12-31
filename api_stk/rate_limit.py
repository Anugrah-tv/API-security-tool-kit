"""Rate Limiting Testing module.

Tests whether APIs restrict excessive requests using controlled burst volume.
Only for use on authorized environments.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin

import requests

from .config import BURST_DELAY, BURST_REQUEST_COUNT, DEFAULT_TIMEOUT, DEFAULT_USER_AGENT, DEFAULT_VERIFY_SSL, CONCURRENT_REQUESTS, RATE_LIMIT_STATUS_CODE
from .discovery import Endpoint


@dataclass
class RateLimitResult:
    endpoint: str
    method: str
    requests_sent: int
    status_codes: dict[int, int]
    rate_limited: bool
    limit_headers: dict[str, str] = field(default_factory=dict)
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "endpoint": self.endpoint,
            "method": self.method,
            "requests_sent": self.requests_sent,
            "status_codes": {str(k): v for k, v in self.status_codes.items()},
            "rate_limited": self.rate_limited,
            "limit_headers": self.limit_headers,
            "detail": self.detail,
        }


class RateLimitTester:
    def __init__(self, base_url: str, timeout: int = DEFAULT_TIMEOUT,
                 verify_ssl: bool = DEFAULT_VERIFY_SSL,
                 user_agent: str = DEFAULT_USER_AGENT,
                 burst_count: int = BURST_REQUEST_COUNT,
                 delay: float = BURST_DELAY):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.verify_ssl = verify_ssl
        self.user_agent = user_agent
        self.burst_count = burst_count
        self.delay = delay
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": user_agent})
        self.results: list[RateLimitResult] = []

    def _request(self, method: str, url: str) -> requests.Response | None:
        try:
            return self.session.request(method, url, timeout=self.timeout,
                                        verify=self.verify_ssl)
        except requests.RequestException:
            return None

    def test_endpoint(self, endpoint: Endpoint) -> RateLimitResult:
        url = endpoint.url
        status_codes: dict[int, int] = {}
        limit_headers: dict[str, str] = {}
        rate_limited = False
        first_429_at: int | None = None

        limit_headers_lock = __import__("threading").Lock()
        status_lock = __import__("threading").Lock()

        def send_request(i: int) -> tuple[int, dict[str, str] | None, int | None]:
            resp = self._request(endpoint.method, url)
            if resp is None:
                return i, None, None
            headers = {}
            for h in ("ratelimit-limit", "ratelimit-remaining", "ratelimit-reset",
                      "retry-after", "x-ratelimit-limit", "x-ratelimit-remaining",
                      "x-ratelimit-reset"):
                if h in resp.headers:
                    headers[h] = resp.headers[h]
            return i, resp.status_code, headers

        with ThreadPoolExecutor(max_workers=CONCURRENT_REQUESTS) as executor:
            futures = {executor.submit(send_request, i): i for i in range(self.burst_count)}
            for future in as_completed(futures):
                i, status_code, headers = future.result()
                if status_code is None:
                    continue
                with status_lock:
                    status_codes[status_code] = status_codes.get(status_code, 0) + 1
                if headers:
                    with limit_headers_lock:
                        limit_headers.update(headers)
                if status_code == RATE_LIMIT_STATUS_CODE:
                    rate_limited = True
                    if first_429_at is None or i + 1 < first_429_at:
                        first_429_at = i + 1

        if rate_limited:
            detail = f"Rate limited after {first_429_at} requests (HTTP 429 observed)"
        elif RATE_LIMIT_STATUS_CODE not in status_codes:
            detail = "No rate limit detected (no HTTP 429 during burst)"
        else:
            detail = "Rate limit behavior unclear"

        result = RateLimitResult(
            endpoint=url,
            method=endpoint.method,
            requests_sent=sum(status_codes.values()),
            status_codes=status_codes,
            rate_limited=rate_limited,
            limit_headers=limit_headers,
            detail=detail,
        )
        self.results.append(result)
        return result

    def run_all(self, endpoints: list[Endpoint]) -> list[RateLimitResult]:
        for ep in endpoints:
            self.test_endpoint(ep)
        return self.results

    def print_results(self) -> None:
        from rich.console import Console
        from rich.table import Table
        console = Console()
        table = Table(title="Rate Limiting Test Results")
        table.add_column("Endpoint", style="magenta")
        table.add_column("Method", style="green")
        table.add_column("Requests", style="cyan")
        table.add_column("Rate Limited", style="red")
        table.add_column("Limit Headers", style="blue")
        table.add_column("Detail", style="white")

        for r in self.results:
            table.add_row(
                r.endpoint,
                r.method,
                str(r.requests_sent),
                "Yes" if r.rate_limited else "No",
                ", ".join(r.limit_headers.keys()) or "-",
                r.detail,
            )
        console.print(table)
