"""Flask web wrapper for the API Security Testing Toolkit."""

from __future__ import annotations

import json
import os
import threading
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from flask import Flask, render_template, request, redirect, url_for, session, jsonify, flash

from api_stk import config
from api_stk.discovery import EndpointDiscovery, Endpoint
from api_stk.auth_testing import AuthSecurityTester
from api_stk.rate_limit import RateLimitTester
from api_stk.checklist import APISecurityChecklist
from api_stk.reporter import build_report, write_json, write_pdf

app = Flask(__name__)
app.secret_key = os.environ.get("APISTK_SECRET_KEY", "dev-secret-change-me")

import os

STATE_DIR = "/tmp/web_state"

os.makedirs(STATE_DIR, exist_ok=True)

_jobs: dict[str, dict] = {}
_jobs_lock = threading.Lock()


def _state_path(job_id: str) -> str:
    return os.path.join(STATE_DIR, f"{job_id}.json")


def _load_job(job_id: str) -> dict:
    path = _state_path(job_id)
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    return {}


def _save_job(job_id: str, data: dict) -> None:
    path = _state_path(job_id)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def _ensure_job() -> str:
    job_id = session.get("job_id")
    if not job_id:
        job_id = str(uuid4())
        session["job_id"] = job_id
        _save_job(job_id, {"target": "", "endpoints": [], "auth_findings": [],
                           "rate_results": [], "checklist_summary": {},
                           "checklist_items": []})
    return job_id


def _endpoint_objs_from_state(state: dict) -> list[Endpoint]:
    objs: list[Endpoint] = []
    for e in state.get("endpoints", []):
        objs.append(Endpoint(
            url=e["url"], method=e.get("method", "GET"),
            path=e.get("path", ""), parameters=e.get("parameters", []),
            requires_auth=e.get("requires_auth", False),
            category=e.get("category", "unknown"), source=e.get("source", "unknown"),
        ))
    return objs


@app.route("/")
def index():
    job_id = _ensure_job()
    state = _load_job(job_id)
    state["vuln_count"] = sum(1 for f in state.get("auth_findings", []) if f.get("vulnerable"))
    return render_template("index.html", state=state)


@app.route("/discover", methods=["GET", "POST"])
def discover():
    job_id = _ensure_job()
    state = _load_job(job_id)

    if request.method == "POST":
        target = request.form.get("target", "").strip().rstrip("/")
        spec_file = request.files.get("spec_file")
        spec_url = request.form.get("spec_url", "").strip()
        crawl = request.form.get("crawl") == "on"
        max_depth = int(request.form.get("max_depth", config.MAX_CRAWL_DEPTH))
        max_pages = int(request.form.get("max_pages", config.MAX_CRAWL_PAGES))

        if not target:
            flash("Target URL is required", "error")
            return render_template("discover.html", state=state)

        state["target"] = target
        disc = EndpointDiscovery(target, timeout=config.DEFAULT_TIMEOUT,
                                 verify_ssl=False)

        if spec_file and spec_file.filename:
            tmp_path = os.path.join(STATE_DIR, f"{job_id}_spec.{spec_file.filename.rsplit('.', 1)[-1]}")
            spec_file.save(tmp_path)
            disc.import_openapi(spec_path=tmp_path)
        elif spec_url:
            disc.import_openapi(spec_url=spec_url)

        if crawl:
            disc.crawl(max_depth=max_depth, max_pages=max_pages)

        endpoints = [e.to_dict() for e in disc.endpoints]
        state["endpoints"] = endpoints
        _save_job(job_id, state)
        flash(f"{len(endpoints)} endpoints discovered", "success")
        return redirect(url_for("index"))

    return render_template("discover.html", state=state)


@app.route("/auth", methods=["GET", "POST"])
def auth():
    job_id = _ensure_job()
    state = _load_job(job_id)

    if request.method == "POST":
        token = request.form.get("token", "").strip() or None
        user_token = request.form.get("user_token", "").strip() or None
        admin_token = request.form.get("admin_token", "").strip() or None

        if not state.get("target"):
            flash("No target set. Run discovery first", "error")
            return redirect(url_for("discover"))

        tester = AuthSecurityTester(state["target"], timeout=config.DEFAULT_TIMEOUT,
                                    verify_ssl=False, token=token)
        tester.run_all(_endpoint_objs_from_state(state),
                       user_token=user_token, admin_token=admin_token)
        state["auth_findings"] = [f.to_dict() for f in tester.findings]
        _save_job(job_id, state)
        flash(f"{len(tester.findings)} authentication checks completed", "success")
        return redirect(url_for("index"))

    return render_template("auth.html", state=state)


@app.route("/ratelimit", methods=["GET", "POST"])
def ratelimit():
    job_id = _ensure_job()
    state = _load_job(job_id)

    if request.method == "POST":
        burst_count = int(request.form.get("burst_count", config.BURST_REQUEST_COUNT))
        delay = float(request.form.get("delay", config.BURST_DELAY))

        if not state.get("target"):
            flash("No target set. Run discovery first", "error")
            return redirect(url_for("discover"))

        tester = RateLimitTester(state["target"], timeout=config.DEFAULT_TIMEOUT,
                                 verify_ssl=False, burst_count=burst_count, delay=delay)
        tester.run_all(_endpoint_objs_from_state(state))
        state["rate_results"] = [r.to_dict() for r in tester.results]
        _save_job(job_id, state)
        flash(f"{len(tester.results)} rate limit tests completed", "success")
        return redirect(url_for("index"))

    return render_template("ratelimit.html", state=state)


@app.route("/checklist", methods=["GET", "POST"])
def checklist():
    job_id = _ensure_job()
    state = _load_job(job_id)

    if request.method == "POST":
        cl = APISecurityChecklist()
        target = state.get("target", "")

        if request.form.get("https") == "on":
            cl.assess_https(target)

        cors_origin = request.form.get("cors_origin", "").strip() or None
        if cors_origin:
            cl.assess_cors(allow_origin=cors_origin,
                           allow_credentials=request.form.get("cors_credentials") == "on")

        sec_headers = request.form.get("security_headers", "").strip()
        if sec_headers:
            headers = {h.strip(): "present" for h in sec_headers.split(",") if h.strip()}
            cl.assess_security_headers(headers)

        if request.form.get("sensitive_info") == "on":
            cl.assess_sensitive_info([])

        val = request.form.get("input_validation", "").strip()
        if val:
            parts = val.split()
            if len(parts) == 2:
                cl.assess_input_validation(int(parts[0]), int(parts[1]))

        if request.form.get("detailed_errors") == "on":
            cl.assess_error_handling(True)

        for field, method in [("bola", cl.assess_bola), ("auth_strength", cl.assess_auth),
                              ("bfla", cl.assess_bfla), ("ssrf", cl.assess_ssrf)]:
            val = request.form.get(field)
            if val:
                method(val == "pass")

        inv = request.form.get("inventory", "").strip()
        if inv:
            parts = inv.split()
            if len(parts) == 2:
                cl.assess_inventory(int(parts[0]), int(parts[1]))

        cl.print_report()
        state["checklist_summary"] = cl.summary()
        state["checklist_items"] = [i.__dict__ for i in cl.items]
        _save_job(job_id, state)
        flash("Checklist assessment completed", "success")
        return redirect(url_for("index"))

    return render_template("checklist.html", state=state)


@app.route("/report")
def report():
    job_id = _ensure_job()
    state = _load_job(job_id)
    report_data = build_report(
        target=state.get("target", ""),
        endpoints=state.get("endpoints", []),
        auth_findings=state.get("auth_findings", []),
        rate_results=state.get("rate_results", []),
        checklist_summary=state.get("checklist_summary", {}),
        checklist_items=state.get("checklist_items", []),
    )
    return render_template("report.html", report=report_data)


@app.route("/report/download")
def report_download():
    job_id = session.get("job_id")
    state = _load_job(job_id)
    report_data = build_report(
        target=state.get("target", ""),
        endpoints=state.get("endpoints", []),
        auth_findings=state.get("auth_findings", []),
        rate_results=state.get("rate_results", []),
        checklist_summary=state.get("checklist_summary", {}),
        checklist_items=state.get("checklist_items", []),
    )
    out_path = os.path.join(STATE_DIR, f"{job_id}_report.json")
    write_json(report_data, out_path)
    from flask import send_file
    return send_file(out_path, as_attachment=True, download_name="api_security_report.json")


@app.route("/report/download/pdf")
def report_download_pdf():
    job_id = session.get("job_id")
    state = _load_job(job_id)
    report_data = build_report(
        target=state.get("target", ""),
        endpoints=state.get("endpoints", []),
        auth_findings=state.get("auth_findings", []),
        rate_results=state.get("rate_results", []),
        checklist_summary=state.get("checklist_summary", {}),
        checklist_items=state.get("checklist_items", []),
    )
    out_path = os.path.join(STATE_DIR, f"{job_id}_report.pdf")
    write_pdf(report_data, out_path)
    from flask import send_file
    return send_file(out_path, as_attachment=True, download_name="api_security_report.pdf")


@app.route("/api/status")
def api_status():
    job_id = session.get("job_id")
    if not job_id:
        return jsonify({"has_state": False})
    state = _load_job(job_id)
    return jsonify({
        "has_state": True,
        "target": state.get("target", ""),
        "endpoints_count": len(state.get("endpoints", [])),
        "auth_findings_count": len(state.get("auth_findings", [])),
        "rate_results_count": len(state.get("rate_results", [])),
        "checklist_score": state.get("checklist_summary", {}).get("score", 0),
    })


@app.route("/reset")
def reset():
    job_id = session.get("job_id")
    if job_id:
        path = _state_path(job_id)
        if os.path.exists(path):
            os.remove(path)
    session.pop("job_id", None)
    flash("Session reset", "info")
    return redirect(url_for("index"))


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True, threaded=True)
