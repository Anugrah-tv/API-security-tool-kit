"""API Endpoint Discovery module.

Discovers API endpoints from OpenAPI/Swagger specs and via crawling.
"""

from __future__ import annotations

import json
import re
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Optional
from urllib.parse import urljoin, urlparse

import requests
import yaml
from rich.table import Table

from .config import DEFAULT_TIMEOUT, DEFAULT_USER_AGENT, DEFAULT_VERIFY_SSL, MAX_CRAWL_DEPTH, MAX_CRAWL_PAGES


@dataclass
class Endpoint:
    url: str
    method: str
    path: str
    parameters: list[str] = field(default_factory=list)
    requires_auth: bool = False
    category: str = "unknown"
    source: str = "unknown"
    status_code: Optional[int] = None
    response_headers: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "method": self.method,
            "path": self.path,
            "parameters": self.parameters,
            "requires_auth": self.requires_auth,
            "category": self.category,
            "source": self.source,
            "status_code": self.status_code,
            "response_headers": self.response_headers,
        }


class EndpointDiscovery:
    def __init__(self, base_url: str, timeout: int = DEFAULT_TIMEOUT,
                 verify_ssl: bool = DEFAULT_VERIFY_SSL,
                 user_agent: str = DEFAULT_USER_AGENT):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.verify_ssl = verify_ssl
        self.user_agent = user_agent
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": user_agent})
        self.endpoints: list[Endpoint] = []
        self.visited_urls: set[str] = set()

    def _fetch(self, url: str, method: str = "GET", **kwargs) -> Optional[requests.Response]:
        try:
            resp = self.session.request(method, url, timeout=self.timeout,
                                        verify=self.verify_ssl, **kwargs)
            return resp
        except requests.RequestException:
            return None

    def import_openapi(self, spec_path: str | None = None,
                       spec_url: str | None = None) -> list[Endpoint]:
        """Import endpoints from an OpenAPI/Swagger JSON or YAML file or URL."""
        spec: dict[str, Any] = {}

        if spec_path:
            with open(spec_path, "r", encoding="utf-8") as f:
                if spec_path.lower().endswith((".yaml", ".yml")):
                    spec = yaml.safe_load(f) or {}
                else:
                    spec = json.load(f)
        elif spec_url:
            resp = self._fetch(spec_url)
            if resp is None:
                return []
            content_type = resp.headers.get("Content-Type", "")
            if "yaml" in content_type or spec_url.lower().endswith((".yaml", ".yml")):
                spec = yaml.safe_load(resp.text) or {}
            else:
                spec = resp.json()

        servers = spec.get("servers", [])
        server_url = servers[0].get("url", self.base_url) if servers else self.base_url
        server_url = server_url.rstrip("/")

        paths = spec.get("paths", {})
        discovered: list[Endpoint] = []

        for path, methods in paths.items():
            if not isinstance(methods, dict):
                continue
            for method, details in methods.items():
                if method.lower() not in {"get", "post", "put", "patch", "delete", "head", "options"}:
                    continue
                if not isinstance(details, dict):
                    continue

                full_url = urljoin(server_url + "/", path.lstrip("/"))
                params: list[str] = []

                # Path parameters
                path_params = re.findall(r"\{(\w+)\}", path)
                params.extend(path_params)

                # Query parameters from parameters list
                for param in details.get("parameters", []):
                    if isinstance(param, dict):
                        pname = param.get("name", "")
                        if param.get("in") == "query" and pname:
                            params.append(pname)

                # Security requirement -> auth
                security = details.get("security")
                requires_auth = bool(security)

                # Category from tags
                tags = details.get("tags", [])
                category = tags[0] if tags else "uncategorized"

                ep = Endpoint(
                    url=full_url,
                    method=method.upper(),
                    path=path,
                    parameters=list(dict.fromkeys(params)),
                    requires_auth=requires_auth,
                    category=category,
                    source="openapi",
                )
                discovered.append(ep)
                self.endpoints.append(ep)

        return discovered

    def crawl(self, start_url: str | None = None, max_depth: int = MAX_CRAWL_DEPTH,
              max_pages: int = MAX_CRAWL_PAGES) -> list[Endpoint]:
        """Crawl the target to discover endpoints (authorized use only)."""
        start = start_url or self.base_url
        to_crawl = deque([(start, 0)])
        discovered: list[Endpoint] = []

        while to_crawl and len(self.visited_urls) < max_pages:
            url, depth = to_crawl.popleft()
            if url in self.visited_urls or depth > max_depth:
                continue
            self.visited_urls.add(url)

            resp = self._fetch(url)
            if resp is None:
                continue

            # Extract links that look like API endpoints
            links = re.findall(r'href=["\']([^"\']+)["\']', resp.text)
            for link in links:
                absolute = urljoin(url, link)
                parsed = urlparse(absolute)
                if parsed.netloc != urlparse(self.base_url).netloc:
                    continue
                if absolute in self.visited_urls:
                    continue
                to_crawl.append((absolute, depth + 1))

            # Guess method by attempting OPTIONS or just record GET
            ep = Endpoint(
                url=url,
                method="GET",
                path=urlparse(url).path,
                parameters=[],
                requires_auth=False,
                category="crawled",
                source="crawl",
                status_code=resp.status_code,
                response_headers=dict(resp.headers),
            )
            discovered.append(ep)
            self.endpoints.append(ep)

        return discovered

    def detect_auth_requirement(self, endpoint: Endpoint) -> bool:
        """Probe an endpoint without credentials to see if auth is required."""
        resp = self._fetch(endpoint.url, method=endpoint.method)
        if resp is None:
            return False
        if resp.status_code in {401, 403}:
            endpoint.requires_auth = True
            return True
        endpoint.requires_auth = False
        return False

    def categorize(self) -> dict[str, list[Endpoint]]:
        cats: dict[str, list[Endpoint]] = {}
        for ep in self.endpoints:
            cats.setdefault(ep.category, []).append(ep)
        return cats

    def print_table(self) -> None:
        table = Table(title="Discovered API Endpoints")
        table.add_column("Method", style="cyan")
        table.add_column("URL", style="magenta")
        table.add_column("Parameters", style="green")
        table.add_column("Auth Required", style="yellow")
        table.add_column("Category", style="blue")
        table.add_column("Source", style="white")

        for ep in self.endpoints:
            table.add_row(
                ep.method,
                ep.url,
                ", ".join(ep.parameters) or "-",
                "Yes" if ep.requires_auth else "No",
                ep.category,
                ep.source,
            )
        from rich.console import Console
        Console().print(table)
