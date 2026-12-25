"""PipelineGuardian — Offline GitHub Actions Workflow Policy Reviewer."""
import re
from pathlib import Path
from typing import Any, Dict, List
from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

app = FastAPI(title="PipelineGuardian API", version="1.0.0")
UI_PATH = Path(__file__).parent / "ui.html"


def review_workflow(content: str) -> Dict[str, Any]:
    findings: List[Dict[str, str]] = []
    if not re.search(r"^\s*permissions\s*:", content, re.M):
        findings.append({"rule": "PG-001", "severity": "medium", "issue": "Missing explicit top-level or job permissions block", "remediation": "Define least-privilege permissions (e.g., contents: read)."})
    if re.search(r"permissions\s*:\s*write-all", content, re.I):
        findings.append({"rule": "PG-002", "severity": "critical", "issue": "Overly permissive 'write-all' token scope", "remediation": "Restrict permissions strictly to needed scopes."})
    for m in re.finditer(r"uses:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)@([^\s]+)", content):
        action, ref = m.group(1), m.group(2)
        if ref in {"main", "master"}:
            findings.append({"rule": "PG-003", "severity": "high", "issue": f"Action {action}@{ref} pinned to mutable branch", "remediation": "Pin to a full commit SHA or immutable release tag."})
    if "pull_request_target" in content:
        findings.append({"rule": "PG-004", "severity": "high", "issue": "Uses pull_request_target trigger", "remediation": "Review carefully to avoid executing untrusted fork code with secrets."})
    if not re.search(r"timeout-minutes\s*:", content):
        findings.append({"rule": "PG-005", "severity": "low", "issue": "No timeout-minutes configured on jobs", "remediation": "Set explicit timeout-minutes to avoid hung runners."})

    deduction = sum({"critical": 30, "high": 20, "medium": 10, "low": 5}[f["severity"]] for f in findings)
    return {"score": max(0, 100 - deduction), "findings": findings, "finding_count": len(findings), "note": "Static offline review only — workflow files are never executed."}


class ReviewReq(BaseModel):
    workflow_yaml: str = Field(..., min_length=4, max_length=200000)


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def index():
    return HTMLResponse(UI_PATH.read_text(encoding="utf-8"))


@app.get("/api/health")
def health():
    return {"status": "healthy", "service": "PipelineGuardian", "version": "1.0.0"}


@app.post("/api/review")
def review(req: ReviewReq):
    return review_workflow(req.workflow_yaml)
