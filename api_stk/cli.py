"""CLI entry point for the API Security Testing Toolkit."""

from __future__ import annotations

import json
import os
import sys

import click

from . import config
from .auth_testing import AuthSecurityTester
from .checklist import APISecurityChecklist
from .discovery import EndpointDiscovery
from .rate_limit import RateLimitTester
from .reporter import build_report, write_json, write_pdf

STATE_FILE = ".api_stk_state.json"


def _load_state() -> dict:
    if os.path.exists(STATE_FILE):
        try:
            with open(STATE_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except (json.JSONDecodeError, OSError):
            return {}
    return {}


def _save_state(state: dict) -> None:
    with open(STATE_FILE, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2)


@click.group()
@click.option("--target", "-t", "target", help="Base URL of the target API")
@click.option("--timeout", default=config.DEFAULT_TIMEOUT, show_default=True,
              help="Request timeout in seconds")
@click.option("--no-verify-ssl", is_flag=True, default=False,
              help="Disable SSL certificate verification")
@click.option("--state", default=STATE_FILE, show_default=True,
              help="State file for persisting results across commands")
@click.pass_context
def cli(ctx, target, timeout, no_verify_ssl, state):
    """API Security Testing Toolkit."""
    ctx.ensure_object(dict)
    ctx.obj["target"] = target
    ctx.obj["timeout"] = timeout
    ctx.obj["verify_ssl"] = not no_verify_ssl
    ctx.obj["state"] = state
    ctx.obj["_state"] = _load_state()
    if target:
        ctx.obj["_state"]["target"] = target


def _commit(ctx):
    _save_state(ctx.obj["_state"])


@cli.command()
@click.option("--spec", help="Path to OpenAPI/Swagger JSON or YAML file")
@click.option("--spec-url", help="URL to OpenAPI/Swagger JSON or YAML")
@click.option("--crawl", is_flag=True, default=False, help="Crawl target for endpoints")
@click.option("--max-depth", default=config.MAX_CRAWL_DEPTH, show_default=True)
@click.option("--max-pages", default=config.MAX_CRAWL_PAGES, show_default=True)
@click.pass_context
def discover(ctx, spec, spec_url, crawl, max_depth, max_pages):
    """Discover API endpoints from OpenAPI specs or crawling."""
    target = ctx.obj["target"]
    if not target:
        click.echo("Error: --target is required", err=True)
        sys.exit(1)

    disc = EndpointDiscovery(target, timeout=ctx.obj["timeout"],
                             verify_ssl=ctx.obj["verify_ssl"])

    if spec or spec_url:
        disc.import_openapi(spec_path=spec, spec_url=spec_url)
    if crawl:
        disc.crawl(max_depth=max_depth, max_pages=max_pages)

    disc.print_table()
    endpoints = [e.to_dict() for e in disc.endpoints]
    ctx.obj["_state"]["endpoints"] = endpoints
    _commit(ctx)
    click.echo(f"\n{len(endpoints)} endpoints discovered. State saved.")


@cli.command()
@click.option("--token", help="Bearer token for authenticated tests")
@click.option("--user-token", help="User role token for RBAC tests")
@click.option("--admin-token", help="Admin role token for RBAC tests")
@click.pass_context
def auth(ctx, token, user_token, admin_token):
    """Run authentication security tests."""
    target = ctx.obj["target"]
    if not target:
        click.echo("Error: --target is required", err=True)
        sys.exit(1)

    endpoints = [dict(e) for e in ctx.obj["_state"].get("endpoints", [])]
    endpoint_objs = []
    from .discovery import Endpoint
    for e in endpoints:
        endpoint_objs.append(Endpoint(
            url=e["url"], method=e["method"], path=e.get("path", ""),
            parameters=e.get("parameters", []),
            requires_auth=e.get("requires_auth", False),
            category=e.get("category", "unknown"),
            source=e.get("source", "unknown"),
        ))

    tester = AuthSecurityTester(target, timeout=ctx.obj["timeout"],
                                verify_ssl=ctx.obj["verify_ssl"], token=token)
    tester.run_all(endpoint_objs, user_token=user_token, admin_token=admin_token)
    tester.print_findings()
    ctx.obj["_state"]["auth_findings"] = [f.to_dict() for f in tester.findings]
    _commit(ctx)
    click.echo(f"\n{len(tester.findings)} auth checks completed. State saved.")


@cli.command()
@click.option("--burst-count", default=config.BURST_REQUEST_COUNT, show_default=True,
              help="Number of requests in burst")
@click.option("--delay", default=config.BURST_DELAY, show_default=True,
              help="Delay between requests (seconds)")
@click.pass_context
def ratelimit(ctx, burst_count, delay):
    """Run rate limiting tests on discovered endpoints."""
    target = ctx.obj["target"]
    if not target:
        click.echo("Error: --target is required", err=True)
        sys.exit(1)

    endpoints = [dict(e) for e in ctx.obj["_state"].get("endpoints", [])]
    from .discovery import Endpoint
    endpoint_objs = []
    for e in endpoints:
        endpoint_objs.append(Endpoint(
            url=e["url"], method=e["method"], path=e.get("path", ""),
            parameters=e.get("parameters", []),
            requires_auth=e.get("requires_auth", False),
            category=e.get("category", "unknown"),
            source=e.get("source", "unknown"),
        ))

    tester = RateLimitTester(target, timeout=ctx.obj["timeout"],
                             verify_ssl=ctx.obj["verify_ssl"],
                             burst_count=burst_count, delay=delay)
    tester.run_all(endpoint_objs)
    tester.print_results()
    ctx.obj["_state"]["rate_results"] = [r.to_dict() for r in tester.results]
    _commit(ctx)
    click.echo(f"\n{len(tester.results)} rate limit tests completed. State saved.")


@cli.command()
@click.option("--https/--no-https", default=True, help="Check HTTPS enforcement")
@click.option("--cors-origin", help="Cors Allow-Origin value observed")
@click.option("--cors-credentials", is_flag=True, default=False,
              help="Cors Allow-Credentials is true")
@click.option("--security-headers", help="Comma-separated header names observed")
@click.option("--sensitive-info", is_flag=True, default=False,
              help="Flag sensitive info exposure check")
@click.option("--input-validation", type=(int, int),
              help="Validated endpoints and total endpoints (e.g. 5 10)")
@click.option("--detailed-errors", is_flag=True, default=False,
              help="Detailed error messages are exposed")
@click.option("--bola", type=click.Choice(["pass", "fail"]),
              help="BOLA check result")
@click.option("--auth-strength", type=click.Choice(["pass", "fail"]),
              help="Authentication strength check result")
@click.option("--bfla", type=click.Choice(["pass", "fail"]),
              help="Function-level authorization check result")
@click.option("--ssrf", type=click.Choice(["pass", "fail"]),
              help="SSRF protection check result")
@click.option("--inventory", type=(int, int),
              help="Documented and total endpoints (e.g. 8 10)")
@click.pass_context
def checklist(ctx, https, cors_origin, cors_credentials, security_headers,
              sensitive_info, input_validation, detailed_errors, bola,
              auth_strength, bfla, ssrf, inventory):
    """Run OWASP API Security Top 10 checklist assessment."""
    target = ctx.obj["target"]
    cl = APISecurityChecklist()

    if https:
        cl.assess_https(target)

    if cors_origin is not None:
        cl.assess_cors(allow_origin=cors_origin,
                       allow_credentials=cors_credentials)

    headers = {}
    if security_headers:
        for h in security_headers.split(","):
            headers[h.strip()] = "present"
    if headers:
        cl.assess_security_headers(headers)

    if sensitive_info:
        cl.assess_sensitive_info([])

    if input_validation:
        validated, total = input_validation
        cl.assess_input_validation(validated, total)

    cl.assess_error_handling(detailed_errors)

    if bola:
        cl.assess_bola(bola == "pass")
    if auth_strength:
        cl.assess_auth(auth_strength == "pass")
    if bfla:
        cl.assess_bfla(bfla == "pass")
    if ssrf:
        cl.assess_ssrf(ssrf == "pass")
    if inventory:
        documented, total = inventory
        cl.assess_inventory(documented, total)

    cl.print_report()
    ctx.obj["_state"]["checklist_summary"] = cl.summary()
    ctx.obj["_state"]["checklist_items"] = [i.__dict__ for i in cl.items]
    _commit(ctx)
    click.echo("\nChecklist assessment saved to state.")


@cli.command()
@click.option("--output", "-o", help="Write JSON report to file")
@click.option("--pdf", help="Write PDF report to file")
@click.pass_context
def report(ctx, output, pdf):
    """Write combined JSON/PDF report to output file from persisted state."""
    state = ctx.obj["_state"]

    report = build_report(
        target=state.get("target", ""),
        endpoints=state.get("endpoints", []),
        auth_findings=state.get("auth_findings", []),
        rate_results=state.get("rate_results", []),
        checklist_summary=state.get("checklist_summary", {}),
        checklist_items=state.get("checklist_items", []),
    )

    if output:
        write_json(report, output)
        click.echo(f"JSON report written to {output}")

    if pdf:
        write_pdf(report, pdf)
        click.echo(f"PDF report written to {pdf}")

    if not output and not pdf:
        click.echo("Error: --output or --pdf is required", err=True)
        sys.exit(1)


def main():
    cli()


if __name__ == "__main__":
    main()
