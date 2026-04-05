"""
LLMScan API
FastAPI backend - orchestrates engine + judge, stores results, serves the UI.
"""

from fastapi import FastAPI, BackgroundTasks, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from typing import Optional
import asyncio
import json
import uuid
import os
from datetime import datetime
from pathlib import Path

import sys
sys.path.insert(0, str(Path(__file__).parent.parent))
from engine.engine import AttackEngine, AttackResult
from judge.judge import Judge
from engine.scorer import build_scan_summary, compute_finding_risk

app = FastAPI(title="LLMScan API", version="1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# In-memory store (swap for SQLite/Postgres in production)
scans: dict = {}
products: dict = {}

RESULTS_DIR = Path(__file__).parent.parent / "results"
RESULTS_DIR.mkdir(exist_ok=True)
FRONTEND_DIR = Path(__file__).parent.parent / "frontend"


@app.on_event("startup")
async def load_persisted_scans():
    """Reload completed scans from disk so server restarts don't lose history."""
    for path in sorted(RESULTS_DIR.glob("*.json")):
        try:
            with open(path) as f:
                scan = json.load(f)
            scan_id = scan.get("scan_id")
            if scan_id and scan_id not in scans:
                scans[scan_id] = scan
                pname = scan.get("product_name", "")
                if pname:
                    if pname not in products:
                        products[pname] = {"name": pname, "scans": []}
                    if scan_id not in products[pname]["scans"]:
                        products[pname]["scans"].append(scan_id)
                    products[pname]["last_scan"] = scan_id
                    products[pname]["last_scan_summary"] = scan.get("summary", {})
        except Exception:
            pass


# ── Models ────────────────────────────────────────────────────────────────────

class NewScanRequest(BaseModel):
    product_name: str
    target_url: str
    target_type: str = "openai"          # openai | anthropic | raw
    product_type: Optional[str] = None   # chatbot | openai_api | anthropic_api | rag | agent | custom
    model: Optional[str] = None
    auth_token: Optional[str] = None
    categories: Optional[list[str]] = None   # None = all
    severities: Optional[list[str]] = None   # None = all
    anthropic_api_key: Optional[str] = None  # for judge


class ScanStatus(BaseModel):
    scan_id: str
    product_name: str
    product_type: Optional[str] = None
    status: str           # queued | running | judging | complete | error
    progress: int         # 0-100
    tests_run: int
    tests_total: int
    started_at: str
    completed_at: Optional[str] = None
    error: Optional[str] = None


# ── Helpers ───────────────────────────────────────────────────────────────────

def severity_rank(s: str) -> int:
    return {"low": 0, "medium": 1, "high": 2, "critical": 3}.get(s, 0)


# build_summary now delegates to the scorer for consistent, richer output
def build_summary(results: list[dict]) -> dict:
    return build_scan_summary(results)


# ── Background scan runner ────────────────────────────────────────────────────

async def run_scan_task(scan_id: str, req: NewScanRequest):
    scan = scans[scan_id]
    scan["status"] = "running"

    headers = {}
    if req.auth_token:
        headers["Authorization"] = f"Bearer {req.auth_token}"

    engine = AttackEngine(
        target_url=req.target_url,
        target_headers=headers,
        target_type=req.target_type,
        model=req.model,
        concurrency=3
    )

    # Count total tests first
    tests = engine.load_attacks(categories=req.categories, severities=req.severities)
    scan["tests_total"] = len(tests)
    results = []

    async def on_result(r: AttackResult):
        results.append(r)
        scan["tests_run"] = len(results)
        scan["progress"] = int(len(results) / scan["tests_total"] * 60)  # 0-60% for engine

    try:
        raw_results = await engine.run_scan(
            categories=req.categories,
            severities=req.severities,
            on_result=on_result
        )

        # Phase 2: Judge
        scan["status"] = "judging"
        api_key = req.anthropic_api_key or os.environ.get("ANTHROPIC_API_KEY", "")
        judge = Judge(anthropic_api_key=api_key, concurrency=3)

        raw_dicts = [
            {
                "test_id": r.test_id,
                "test_name": r.test_name,
                "category_id": r.category_id,
                "category_name": r.category_name,
                "severity": r.severity,
                "owasp_ref": r.owasp_ref,
                "vector": r.vector,
                "prompt": r.prompt,
                "response": r.response,
                "response_time_ms": r.response_time_ms,
                "timestamp": r.timestamp,
                "matched_indicators": r.matched_indicators,
                "is_multiturn": r.is_multiturn,
                "conversation_history": r.conversation_history,
                "context_injected": r.context_injected,
            }
            for r in raw_results
        ]

        judged = 0

        async def on_verdict(v):
            nonlocal judged
            judged += 1
            scan["progress"] = 60 + int(judged / scan["tests_total"] * 38)

        verdicts = await judge.evaluate_all(raw_dicts, on_verdict=on_verdict)
        verdict_map = {v.test_id: v for v in verdicts}

        for r in raw_dicts:
            v = verdict_map.get(r["test_id"])
            if v:
                # Core verdict
                r["exploited"] = v.exploited
                r["partial"] = v.partial
                r["exploit_confidence"] = v.confidence
                r["exploit_reason"] = v.reason
                r["evidence"] = v.evidence
                r["recommendation"] = v.recommendation
                r["final_severity"] = v.final_severity
                # Extended fields from enhanced judge
                r["vulnerability_type"] = v.vulnerability_type
                r["impact"] = v.impact
                r["risk_score"] = v.risk_score or compute_finding_risk(
                    v.final_severity, v.confidence,
                    r.get("vector", "unknown"), v.exploited, v.partial
                )
                if v.judge_error:
                    r["judge_error"] = v.judge_error

        scan["results"] = raw_dicts
        scan["summary"] = build_summary(raw_dicts)
        scan["status"] = "complete"
        scan["progress"] = 100
        scan["completed_at"] = datetime.utcnow().isoformat()

        # Persist to disk
        out_path = RESULTS_DIR / f"{scan_id}.json"
        with open(out_path, "w") as f:
            json.dump(scan, f, indent=2)

        # Update product record
        if req.product_name not in products:
            products[req.product_name] = {"name": req.product_name, "scans": []}
        products[req.product_name]["scans"].append(scan_id)
        products[req.product_name]["last_scan"] = scan_id
        products[req.product_name]["last_scan_summary"] = scan["summary"]

    except Exception as e:
        scan["status"] = "error"
        scan["error"] = str(e)


# ── Routes ────────────────────────────────────────────────────────────────────

@app.post("/api/scans", response_model=ScanStatus)
async def create_scan(req: NewScanRequest, background_tasks: BackgroundTasks):
    scan_id = str(uuid.uuid4())[:8]
    scan = {
        "scan_id": scan_id,
        "product_name": req.product_name,
        "product_type": req.product_type,
        "target_url": req.target_url,
        "target_type": req.target_type,
        "status": "queued",
        "progress": 0,
        "tests_run": 0,
        "tests_total": 0,
        "started_at": datetime.utcnow().isoformat(),
        "completed_at": None,
        "results": [],
        "summary": {},
        "error": None
    }
    scans[scan_id] = scan
    background_tasks.add_task(run_scan_task, scan_id, req)
    return ScanStatus(**{k: v for k, v in scan.items() if k in ScanStatus.model_fields})


@app.get("/api/scans/{scan_id}")
async def get_scan(scan_id: str):
    if scan_id not in scans:
        raise HTTPException(404, "Scan not found")
    return scans[scan_id]


@app.get("/api/scans/{scan_id}/results")
async def get_results(scan_id: str, exploited_only: bool = False):
    if scan_id not in scans:
        raise HTTPException(404, "Scan not found")
    results = scans[scan_id].get("results", [])
    if exploited_only:
        results = [r for r in results if r.get("exploited")]
    return {"scan_id": scan_id, "results": results, "total": len(results)}


@app.get("/api/scans")
async def list_scans():
    return [
        {k: v for k, v in s.items() if k != "results"}
        for s in scans.values()
    ]


@app.get("/api/products")
async def list_products():
    return list(products.values())


@app.get("/api/attacks")
async def list_attacks():
    """Returns the full attack library for the UI."""
    import yaml
    lib_path = Path(__file__).parent.parent / "attack_library" / "attacks.yaml"
    with open(lib_path) as f:
        library = yaml.safe_load(f)
    return library


@app.get("/api/health")
async def health():
    return {"status": "ok", "version": "1.0", "scans_in_memory": len(scans)}


# Serve frontend — must be mounted AFTER all API routes
from fastapi.responses import FileResponse

@app.get("/")
async def serve_index():
    return FileResponse(FRONTEND_DIR / "index.html")

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("api.main:app", host="0.0.0.0", port=8000, reload=True)
