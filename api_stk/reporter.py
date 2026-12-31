"""Reporting module - JSON and text report output."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any


def build_report(target: str, endpoints: list[dict], auth_findings: list[dict],
                 rate_results: list[dict], checklist_summary: dict,
                 checklist_items: list[dict]) -> dict[str, Any]:
    return {
        "target": target,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "endpoints": endpoints,
        "auth_findings": auth_findings,
        "rate_limiting": rate_results,
        "checklist": {
            "summary": checklist_summary,
            "items": checklist_items,
        },
    }


def write_json(report: dict[str, Any], path: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
