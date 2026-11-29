"""
syndrakon.api
=============

FastAPI service: serves the console (``dashboard/``) and a small REST API the
console polls for live state — attack-surface graph, findings, agent swarm,
the approval queue and local-model status.

Run::

    uvicorn syndrakon.api:app --host 127.0.0.1 --port 8900
"""
from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from .branding import load_brand
from .config import Settings
from .safety.approvals import Verdict

DASHBOARD = Path(__file__).resolve().parents[2] / "dashboard"

app = FastAPI(title="SYNDRAKON", version="0.1.0",
              description="Unified Autonomous Offensive Intelligence")
settings = Settings.load()
brand = load_brand()


@app.get("/api/branding")
def branding() -> dict:
    return brand.to_json()


@app.get("/branding.css")
def branding_css() -> Response:
    return Response(brand.to_css(), media_type="text/css")


class Decision(BaseModel):
    verdict: str   # approved | suspended | denied
    by: str = "operator"


@app.get("/api/status")
def status() -> dict:
    prov = settings.provider
    return {
        "engagement": settings.scope.engagement_id,
        "model": {"provider": prov.name, "model": prov.model,
                  "healthy": _safe(prov.health),
                  "usage": vars(prov.total_usage)},
        "scope": {"allow": settings.scope.allow, "deny": settings.scope.deny,
                  "violations": len(settings.scope.violations)},
        "engines": [{"name": a.name, "label": a.label,
                     "available": _safe(a.available),
                     "capabilities": a.capabilities.name or ""}
                    for a in settings.adapters],
    }


@app.get("/api/graph")
def graph() -> dict:
    # In a live deployment this reads the orchestrator's shared graph.
    return {"nodes": [], "edges": [], "counts": {"assets": 0, "findings": 0}}


@app.get("/api/approvals")
def approvals() -> list[dict]:
    return [
        {"id": r.id, "agent": r.agent, "action": r.action, "command": r.command,
         "risk": r.risk.name, "target": r.target, "verdict": r.verdict.value,
         "created_at": r.created_at.isoformat()}
        for r in settings.approvals.all()
    ]


@app.post("/api/approvals/{req_id}")
def decide(req_id: str, d: Decision) -> dict:
    try:
        settings.approvals.decide(req_id, Verdict(d.verdict), by=d.by)
    except ValueError:
        raise HTTPException(400, f"invalid verdict {d.verdict!r}")
    return {"ok": True}


@app.get("/")
def index() -> FileResponse:
    return FileResponse(DASHBOARD / "index.html")


if DASHBOARD.exists():
    app.mount("/console", StaticFiles(directory=str(DASHBOARD), html=True), name="console")
if (DASHBOARD.parent / "brand").exists():
    app.mount("/brand", StaticFiles(directory=str(DASHBOARD.parent / "brand")), name="brand")


def _safe(fn) -> bool:
    try:
        return bool(fn())
    except Exception:
        return False
