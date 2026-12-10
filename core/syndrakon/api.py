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

import base64
import json
import os
from collections import Counter
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import __version__
from .auth import PERMS, AuthConfig
from .branding import load_brand
from .config import Settings
from .defense import DetectionEngine, analyze_beacons
from .defense.attack_mapping import technique_for_finding
from .defense.malware import analyze as malware_analyze
from .defense.models import Event
from .defense.scanners import SCANNERS, get_scanner
from .defense.siem import EventStore
from .defense.siem_apps import SearchApp
from .safety.approvals import Verdict
from .safety.scope import Scope
from .store import Store
from .tools.registry import ToolRegistry

DASHBOARD = Path(__file__).resolve().parents[2] / "dashboard"

app = FastAPI(title="SYNDRAKON", version=__version__,
              description="Unified Autonomous Offensive Intelligence")
settings = Settings.load()
brand = load_brand()
store = Store(os.environ.get("SYNDRAKON_DB", "runs/console.db"))
try:
    store.save_engagement(settings.scope)   # la console reflète toujours le périmètre actif
except Exception:
    pass
auth_cfg = AuthConfig.load()
_req_counter: Counter = Counter()


def _token(request: Request) -> str | None:
    h = request.headers.get("authorization", "")
    if h.lower().startswith("bearer "):
        return h[7:].strip()
    return request.headers.get("x-api-key")


@app.middleware("http")
async def _auth(request: Request, call_next):
    p = request.url.path
    _req_counter[p] += 1
    # auth only when configured; /api/branding stays open for pre-login UI
    if auth_cfg.enabled and p.startswith("/api/") and p not in ("/api/branding", "/api/whoami"):
        perm = ("approve" if request.method == "POST" and p.startswith("/api/approvals")
                else "run" if request.method == "POST" else "read")
        user = auth_cfg.principal(_token(request))
        if user is None:
            return JSONResponse({"detail": "authentification requise"}, status_code=401)
        if perm not in PERMS.get(user.role, set()):
            return JSONResponse({"detail": "permission insuffisante"}, status_code=403)
    return await call_next(request)


def _finding(f) -> dict:
    tech = technique_for_finding(f)
    return {"id": f.id, "title": f.title, "severity": f.severity.label,
            "status": f.status.value, "target": f.target, "source": f.source,
            "cvss": f.cvss, "cwe": f.cwe, "confidence": f.confidence,
            "technique": tech[0] if tech else None}


def _scope_of(eid: str) -> Scope:
    for e in store.engagements():
        if e["id"] == eid:
            return Scope(eid, allow=json.loads(e["allow"] or "[]"),
                         deny=json.loads(e["deny"] or "[]"))
    return Scope(eid, allow=[])


@app.get("/api/branding")
def branding() -> dict:
    return brand.to_json()


@app.get("/api/whoami")
def whoami(request: Request) -> dict:
    if not auth_cfg.enabled:
        return {"auth_enabled": False, "role": "admin"}
    u = auth_cfg.principal(_token(request))
    return ({"auth_enabled": True, "name": u.name, "role": u.role} if u
            else {"auth_enabled": True, "role": None})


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


@app.get("/api/engagements")
def engagements() -> list[dict]:
    return store.engagements()


@app.get("/api/engagements/{eid}/findings")
def findings(eid: str) -> list[dict]:
    return [_finding(f) for f in store.findings(eid)]


@app.get("/api/engagements/{eid}/graph")
def engagement_graph(eid: str) -> dict:
    return store.load_graph(eid).to_json()


@app.get("/api/engagements/{eid}/report")
def report(eid: str, format: str = "json", kind: str = "engagement") -> Response:
    if format not in ("md", "json", "sarif", "html"):
        raise HTTPException(400, "format: md|json|sarif|html")
    if kind not in ("engagement", "compliance", "executive"):
        raise HTTPException(400, "kind: engagement|compliance|executive")
    from . import reporting_docs
    body = reporting_docs.render_doc(kind, store.load_graph(eid), _scope_of(eid), fmt=format)
    media = {"md": "text/markdown", "json": "application/json",
             "sarif": "application/json", "html": "text/html"}[format]
    return Response(body, media_type=media)


@app.get("/api/overview")
def overview() -> dict:
    """Instantané RÉEL consolidé pour la Vue d'ensemble (aucune donnée factice)."""
    from .graph.attack_surface import AttackSurfaceGraph
    engs = store.engagements()
    g = store.load_graph(engs[0]["id"]) if engs else AttackSurfaceGraph()
    c = g.counts()
    sev = c["severity"]
    findings = list(g.findings.values())
    total = len(findings)
    remediated = sum(1 for f in findings
                     if f.status.name in ("REMEDIATION_READY", "FALSE_POSITIVE"))
    cov_pct = round(100 * remediated / total) if total else 0
    try:
        pending = sum(1 for r in settings.approvals.all() if r.verdict.name == "PENDING")
    except Exception:
        pending = 0
    engines = [{"name": a.name, "label": a.label, "up": _safe(a.available)}
               for a in settings.adapters]
    up = sum(1 for e in engines if e["up"])
    prov = settings.provider
    healthy = _safe(prov.health)
    hist = store.history_stats()
    hby = hist["by_sev"]
    hrows = store.recent_history(8)
    acts = [{"level": "ok" if up else "warn",
             "text": f"console en ligne · {up}/{len(engines)} moteurs UP · "
                     f"modèle {'joignable' if healthy else 'injoignable'}"}]
    if settings.scope.violations:
        nv = len(settings.scope.violations)
        acts.append({"level": "err",
                     "text": f"{nv} tentative(s) hors périmètre bloquée(s)"})
    for h in hrows:
        lvl = ("err" if h["severity"] in ("CRITICAL", "HIGH")
               else "warn" if h["severity"] == "MEDIUM" else "ok")
        suffix = f" · {h['count']} détection(s)" if h["count"] else ""
        acts.append({"level": lvl, "ts": (h["ts"] or "")[11:19],
                     "text": f"{h['kind']} · {h['title']} [{h['severity']}]{suffix}"})
    for f in sorted(findings, key=lambda x: x.severity.value, reverse=True)[:4]:
        lvl = ("err" if f.severity.name in ("CRITICAL", "HIGH")
               else "warn" if f.severity.name == "MEDIUM" else "ok")
        acts.append({"level": lvl,
                     "text": f"{(f.source or 'finding').lower()} · {f.title} "
                             f"[{f.severity.name}] {f.target}"})
    if not findings and not hrows:
        acts.append({"level": "muted",
                     "text": "aucune activité — lancez un scan, une analyse ou une procédure"})
    return {
        "engagement": engs[0]["id"] if engs else None,
        "kpis": {"assets": c["assets"],
                 "critical": sev.get("critical", 0) + hby.get("CRITICAL", 0),
                 "high": sev.get("high", 0) + hby.get("HIGH", 0),
                 "findings": total, "analyses": hist["total"],
                 "approvals_pending": pending, "coverage_pct": cov_pct,
                 "engines_up": up, "engines_total": len(engines)},
        "engines": engines,
        "model": {"provider": prov.name, "model": prov.model, "healthy": healthy},
        "scope": {"allow": settings.scope.allow,
                  "engagement": engs[0]["id"] if engs else None},
        "graph": g.to_json(),
        "activity": acts,
    }


@app.get("/api/history")
def history(limit: int = 50) -> dict:
    """Historique persistant de toutes les analyses, chasses et procédures."""
    rows = store.recent_history(max(1, min(limit, 500)))
    return {"total": store.history_stats()["total"], "items": rows}


class WazuhConfigReq(BaseModel):
    api_url: str = ""
    indexer_url: str = ""
    user: str = ""
    password: str = ""
    indexer_user: str = ""
    indexer_password: str = ""
    auto_sync: bool = False
    interval_min: int = 15
    push_rules: bool = False


@app.get("/api/integrations/wazuh")
def wazuh_get() -> dict:
    from .integrations.wazuh import public_config
    return public_config()


@app.post("/api/integrations/wazuh")
def wazuh_set(req: WazuhConfigReq) -> dict:
    from .integrations.wazuh import load_config, public_config, save_config
    cur = load_config()
    cfg = {"api_url": req.api_url.strip(), "indexer_url": req.indexer_url.strip(),
           "user": req.user.strip(), "indexer_user": req.indexer_user.strip(),
           # garde les anciens mots de passe si le champ est laissé vide
           "password": req.password or cur.get("password", ""),
           "indexer_password": req.indexer_password or cur.get("indexer_password", ""),
           "auto_sync": bool(req.auto_sync), "interval_min": max(1, int(req.interval_min)),
           "push_rules": bool(req.push_rules)}
    save_config(cfg)
    if cfg["auto_sync"]:
        _ensure_autosync()
    return public_config()


@app.post("/api/integrations/wazuh/test")
def wazuh_test() -> dict:
    from .integrations.wazuh import WazuhClient
    cli = WazuhClient.from_config()
    if not cli:
        raise HTTPException(400, "Wazuh non configuré")
    return cli.health()


_SIEM_LABEL = "SENTINEL-AGENTIC-SOC"


def _sentinel_sync_now() -> dict:
    """Importe vulnérabilités + alertes depuis SENTINEL-AGENTIC-SOC (moteur Wazuh)."""
    from .graph.attack_surface import AttackSurfaceGraph
    from .integrations.wazuh import (
        WazuhClient,
        mitre_coverage,
        parse_alerts,
        parse_vulnerabilities,
        vulns_to_findings,
    )
    from .safety.scope import Scope
    cli = WazuhClient.from_config()
    if not cli:
        return {"available": False, "note": "SENTINEL non configuré"}
    try:
        vulns = parse_vulnerabilities(cli.fetch_vulnerabilities())
        alerts = parse_alerts(cli.fetch_alerts())
    except Exception as e:
        return {"available": False, "note": str(e)[:180]}
    findings = vulns_to_findings(vulns)
    eng = "SENTINEL"
    store.save_engagement(Scope(engagement_id=eng, allow=["*"]))
    g = AttackSurfaceGraph()
    for f in findings:
        store.save_finding(eng, f)
        g.add_finding(f)
    store.save_graph(eng, g)
    sevc: dict = {}
    for f in findings:
        sevc[f.severity.name] = sevc.get(f.severity.name, 0) + 1
    top_sev = ("CRITICAL" if sevc.get("CRITICAL") else "HIGH" if sevc.get("HIGH")
               else "MEDIUM" if findings else "INFO")
    _record("vulnérabilités", f"Import {_SIEM_LABEL} — {len(findings)} vulnérabilité(s)",
            severity=top_sev, detail="states-vulnerabilities", count=len(findings))
    if alerts:
        _record("siem", f"Import {_SIEM_LABEL} — {len(alerts)} alerte(s) ATT&CK",
                severity="HIGH", detail="alerts", count=len(alerts))
    return {"available": True, "vulnerabilities": len(findings), "alerts": len(alerts),
            "mitre": mitre_coverage(alerts)[:20], "severity": sevc}


_AUTOSYNC = {"thread": None, "last": 0.0}


def _autosync_loop() -> None:
    import time

    from .integrations.wazuh import load_config
    while True:
        try:
            c = load_config()
            if c.get("auto_sync") and c.get("api_url"):
                iv = max(1, int(c.get("interval_min", 15))) * 60
                if time.time() - _AUTOSYNC["last"] >= iv:
                    _sentinel_sync_now()
                    if c.get("push_rules"):
                        _push_rules_now()
                    _AUTOSYNC["last"] = time.time()
        except Exception:
            pass
        time.sleep(30)


def _ensure_autosync() -> None:
    import threading
    if _AUTOSYNC["thread"] is None:
        t = threading.Thread(target=_autosync_loop, daemon=True)
        t.start()
        _AUTOSYNC["thread"] = t


@app.post("/api/integrations/wazuh/sync")
def wazuh_sync() -> dict:
    res = _sentinel_sync_now()
    if not res.get("available") and res.get("note") == "SENTINEL non configuré":
        raise HTTPException(400, "SENTINEL-AGENTIC-SOC non configuré")
    return res


def _push_rules_now() -> dict:
    from .deploy_rules import rules_xml
    from .integrations.wazuh import WazuhClient
    cli = WazuhClient.from_config()
    if not cli:
        return {"available": False, "note": "SENTINEL non configuré"}
    res = cli.push_rules_file("0999-syndrakon_rules.xml", rules_xml())
    if res.get("available"):
        res["restarted"] = cli.restart_manager()
        _record("détection", "Push des règles de détection vers SENTINEL-AGENTIC-SOC",
                severity="INFO", detail="rules/files", count=1)
    return res


@app.post("/api/integrations/wazuh/push-rules")
def wazuh_push_rules() -> dict:
    res = _push_rules_now()
    if not res.get("available") and res.get("note") == "SENTINEL non configuré":
        raise HTTPException(400, "SENTINEL-AGENTIC-SOC non configuré")
    return res


@app.get("/api/detect/export")
def detect_export() -> dict:
    from .deploy_rules import deploy_bundle
    return {"files": deploy_bundle()}


@app.post("/api/hunting/sentinel")
def hunting_sentinel() -> dict:
    """Chasse live : alertes récentes + couverture ATT&CK depuis SENTINEL."""
    from collections import Counter

    from .integrations.wazuh import WazuhClient, mitre_coverage, parse_alerts
    cli = WazuhClient.from_config()
    if not cli:
        raise HTTPException(400, "SENTINEL-AGENTIC-SOC non configuré")
    try:
        alerts = parse_alerts(cli.fetch_alerts())
    except Exception as e:
        return {"available": False, "note": str(e)[:180]}
    rc = Counter(a["rule"] for a in alerts if a["rule"])
    _record("chasse", f"Chasse live SENTINEL — {len(alerts)} alerte(s)",
            severity="HIGH" if alerts else "INFO", detail="alerts", count=len(alerts))
    return {"available": True, "alerts": len(alerts),
            "mitre": mitre_coverage(alerts)[:24],
            "top_rules": [{"rule": r, "count": n} for r, n in rc.most_common(10)],
            "recent": [{"rule": a["rule"], "level": a["level"], "mitre": a["mitre"],
                        "agent": a["agent"], "ts": a["ts"]} for a in alerts[:15]]}


class SigmaHuntReq(BaseModel):
    events: str = ""
    rules: str = ""


class SigmaConvertReq(BaseModel):
    sigma: str = ""
    target: str = "opensearch"


@app.get("/api/detect/sigma/rules")
def detect_sigma_rules() -> dict:
    from .defense.ruleset import all_sigma
    return {"sigma": all_sigma()}


@app.post("/api/detect/sigma")
def detect_sigma(req: SigmaHuntReq) -> dict:
    from .defense.ruleset import all_sigma
    from .detection_tools import run_hunt
    res = run_hunt(req.events, req.rules.strip() or all_sigma())
    if res["alerts"]:
        order = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
        top = max((a["level"] for a in res["alerts"]), key=lambda s: order.get(s, 0))
        _record("chasse", f"Chasse Sigma hors-ligne — {len(res['alerts'])} alerte(s)",
                severity=top, detail="sigma-offline", count=len(res["alerts"]))
    return res


@app.post("/api/detect/sigma/convert")
def detect_convert(req: SigmaConvertReq) -> dict:
    from .detection_tools import sigma_convert
    return {"results": sigma_convert(req.sigma, req.target)}


class SigmaGenReq(BaseModel):
    events: str = ""
    title: str = "Règle générée (SYNDRAKON)"
    level: str = "high"


@app.post("/api/detect/sigma/generate")
def detect_generate(req: SigmaGenReq) -> dict:
    from .detection_tools import generate_sigma
    return {"sigma": generate_sigma(req.events, req.title or "Règle générée (SYNDRAKON)",
                                    req.level or "high")}


@app.get("/api/graph")
def graph() -> dict:
    engs = store.engagements()
    return store.load_graph(engs[0]["id"]).to_json() if engs else \
        {"nodes": [], "edges": [], "counts": {"assets": 0, "findings": 0}}


@app.get("/api/tools")
def tools() -> list[dict]:
    reg = ToolRegistry({a.name for a in settings.adapters})
    return [{"key": t.key, "name": t.name, "category": t.category,
             "engines": list(t.engines), "requires_approval": t.requires_approval}
            for t in reg.all()]


@app.get("/api/scanners")
def scanners() -> list[dict]:
    out = []
    for name in SCANNERS:
        sc = get_scanner(name)
        out.append({"name": name, "binary": sc.binary, "available": _safe(sc.available)})
    return out


@app.get("/api/defense")
def defense() -> dict:
    eng = DetectionEngine()
    return {"detections": len(eng.detections),
            "attack_coverage": sorted(eng.coverage())}


class BeaconReq(BaseModel):
    connections: list[dict]


@app.post("/api/hunting/beacons")
def hunting_beacons(req: BeaconReq) -> list[dict]:
    rows = [{"src": b.src, "dst": b.dst, "interval_s": b.interval_s,
             "jitter": b.jitter, "score": b.score, "is_beacon": b.is_beacon}
            for b in analyze_beacons(req.connections)]
    nb = sum(1 for r in rows if r["is_beacon"])
    if rows:
        _record("chasse", "Détection de balises C2 (beaconing)",
                severity="HIGH" if nb else "LOW", technique="T1071",
                detail=f"{nb} balise(s) sur {len(rows)} flux", count=nb)
    return rows


class SearchReq(BaseModel):
    events: list[dict] = []
    query: str = ""


@app.post("/api/siem/search")
def siem_search(req: SearchReq) -> dict:
    es = EventStore()
    for e in req.events:
        es.ingest(Event(e.get("source", "web"), {k: v for k, v in e.items() if k != "source"}))
    app_ = SearchApp(es)
    results = app_.search(req.query) if req.query else es.query()
    return {"count": len(results),
            "events": [{"source": ev.source, **ev.fields} for ev in results[:200]]}


class ScanReq(BaseModel):
    scanner: str
    target: str


@app.post("/api/engagements/{eid}/scan")
def run_scan(eid: str, req: ScanReq) -> dict:
    from . import pipeline
    if req.scanner not in SCANNERS:
        raise HTTPException(400, f"scanner inconnu: {req.scanner}")
    g = store.load_graph(eid)
    res, _ = pipeline.run_scan(req.scanner, req.target, engagement=eid, graph=g, store=store)
    return {"scanner": res.scanner, "target": res.target, "available": res.available,
            "findings": len(res.findings), "note": res.note}


@app.get("/api/engagements/{eid}/vulnmgmt")
def vulnmgmt(eid: str) -> list[dict]:
    from . import pipeline
    vm = pipeline.backlog(store, eid)
    return [{"id": v.finding.id, "title": v.finding.title,
             "severity": v.finding.severity.label, "priority": v.priority,
             "state": v.state.value, "sla_due": v.sla_due.isoformat(),
             "overdue": v.overdue} for v in vm.backlog()]


class MalwareReq(BaseModel):
    data_b64: str
    filename: str | None = None
    dynamic: dict | None = None        # rapport de sandbox inline (Cuckoo/CAPE ou SYNDRAKON)
    sandbox_b64: str | None = None     # ou le même rapport, en JSON encodé base64


def _dyn_from_req(req: "MalwareReq") -> dict | None:
    """Résout le rapport de sandbox éventuel d'une requête (inline ou base64)."""
    if getattr(req, "dynamic", None):
        return req.dynamic
    if getattr(req, "sandbox_b64", None):
        import json as _json
        try:
            return _json.loads(base64.b64decode(req.sandbox_b64).decode("utf-8", "replace"))
        except Exception:
            raise HTTPException(400, "sandbox_b64 invalide (JSON attendu)")
    return None


_SEV_ORD = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}


def _run_severity(res: dict) -> str:
    if res.get("severity"):
        return str(res["severity"])
    f = res.get("findings")
    if f:
        return max((x.get("severity", "INFO") for x in f), key=lambda s: _SEV_ORD.get(s, 0))
    if res.get("rows") is not None:
        return "HIGH" if any(b.get("is_beacon") for b in res["rows"]) else "LOW"
    return "INFO"


def _record(kind: str, title: str, *, severity: str = "INFO", technique: str = "",
            detail: str = "", count: int = 0) -> None:
    try:
        store.add_history(kind, title, severity=severity, technique=technique,
                          detail=detail, count=count)
    except Exception:
        pass


@app.post("/api/malware/analyze")
def malware(req: MalwareReq) -> dict:
    try:
        data = base64.b64decode(req.data_b64)
    except Exception:
        raise HTTPException(400, "data_b64 invalide")
    res = malware_analyze(data, dynamic=_dyn_from_req(req))
    t = res["triage"]
    t["severity"] = t["severity"].name if hasattr(t["severity"], "name") else t["severity"]
    sc = res.get("scoring") or {}
    atk = (res.get("attack") or [{}])[0].get("id", "") if res.get("attack") else ""
    _record("analyse", req.filename or f"Analyse {res.get('type', '')}",
            severity=sc.get("severity") or t["severity"], technique=atk,
            detail=t.get("sha256", "")[:16], count=len(sc.get("indicators") or []))
    return res


class YaraScanReq(BaseModel):
    data_b64: str
    filename: str | None = None
    rules: str | None = None          # texte YARA (un ou plusieurs .yar concaténés)
    rules_b64: list[str] | None = None  # ou chaque .yar encodé base64


@app.post("/api/malware/yara-scan")
def malware_yara_scan(req: YaraScanReq) -> dict:
    """Scanne un fichier avec des règles YARA fournies (ou le répertoire SYNDRAKON_YARA_RULES)."""
    import os
    from pathlib import Path

    from .defense.malware import combine_rules, scan_detail
    try:
        data = base64.b64decode(req.data_b64)
    except Exception:
        raise HTTPException(400, "data_b64 invalide")
    texts: list[str] = []
    if req.rules:
        texts.append(req.rules)
    for rb in (req.rules_b64 or []):
        try:
            texts.append(base64.b64decode(rb).decode("utf-8", "replace"))
        except Exception:
            raise HTTPException(400, "rules_b64 invalide")
    rules_dir = os.environ.get("SYNDRAKON_YARA_RULES")
    if not texts and rules_dir and Path(rules_dir).is_dir():
        for p in sorted(Path(rules_dir).glob("*.yar")) + sorted(Path(rules_dir).glob("*.yara")):
            texts.append(p.read_text(errors="replace"))
    if not texts:
        raise HTTPException(400, "Fournir des règles (rules / rules_b64) ou SYNDRAKON_YARA_RULES.")
    res = scan_detail(data, combine_rules(texts))
    res["filename"] = req.filename or "échantillon"
    res["rule_files"] = len(texts)
    return res


@app.post("/api/malware/dynamic")
def malware_dynamic(req: MalwareReq) -> dict:
    """Ingestion d'un rapport de sandbox (Cuckoo/CAPE ou SYNDRAKON) → analyse dynamique."""
    from .defense.malware.dynamic import analyze_dynamic
    report = _dyn_from_req(req)
    if report is None:
        raise HTTPException(400, "Fournir 'dynamic' (JSON) ou 'sandbox_b64'.")
    return analyze_dynamic(report)


@app.post("/api/malware/detonate")
def malware_detonate(req: MalwareReq) -> dict:
    """Runner honnête : soumet à la sandbox configurée par l'opérateur (SYNDRAKON_SANDBOX_URL)."""
    from .defense.malware.dynamic import detonate
    try:
        data = base64.b64decode(req.data_b64)
    except Exception:
        raise HTTPException(400, "data_b64 invalide")
    return detonate(data, filename=req.filename or "sample")


@app.get("/api/labs")
def labs() -> dict:
    """Catalogue des 36 labs BTL2 intégrés (objectif, commande, ATT&CK, formulaire)."""
    from .labs import CATALOG, by_domain, lab_params, lab_steps
    enriched = [{**lab, "params": lab_params(lab), "steps": lab_steps(lab)} for lab in CATALOG]
    return {"domains": list(by_domain().keys()), "labs": enriched}


_RUN_KIND = {"malware": "analyse", "defense": "chasse", "beacons": "chasse",
             "siem": "recherche", "scan": "scan"}


def _record_lab(n: int, res: dict) -> None:
    f = res.get("findings")
    cnt = len(f) if f is not None else len(res.get("rows", []) or [])
    _record(_RUN_KIND.get(res.get("kind", ""), "procédure"),
            f"P{n:02d} · {res.get('title', 'Procédure')}",
            severity=_run_severity(res), technique=res.get("attack", "") or "",
            detail=str(res.get("input", ""))[:120], count=cnt)


@app.get("/api/labs/{n}/run")
def labs_run(n: int) -> dict:
    """Exécute le test du lab n avec ses paramètres par défaut."""
    from .labs import run_lab
    res = run_lab(n)
    _record_lab(n, res)
    return res


class LabRunReq(BaseModel):
    params: dict = {}


@app.post("/api/labs/{n}/run")
def labs_run_params(n: int, req: LabRunReq) -> dict:
    """Exécute réellement le test du lab n avec les paramètres du formulaire."""
    from .labs import run_lab
    res = run_lab(n, params=req.params)
    _record_lab(n, res)
    return res


@app.post("/api/labs/{n}/workflow")
def labs_workflow(n: int, req: LabRunReq) -> dict:
    """Workflow SOC complet du lab n (malware : riche ; autres : générique)."""
    from .labs import lab_workflow
    return lab_workflow(n, params=req.params)


def _report_response(html: str, fmt: str, filename: str) -> Response:
    """Renvoie le rapport en HTML (défaut) ou en PDF téléchargeable."""
    if fmt == "pdf":
        from .report_pdf import html_to_pdf
        pdf = html_to_pdf(html)
        if pdf is None:
            raise HTTPException(
                501, "Génération PDF indisponible sur l'hôte "
                     "(installez chromium, ou `pip install syndrakon-core[pdf]`).")
        return Response(pdf, media_type="application/pdf",
                        headers={"Content-Disposition": f'attachment; filename="{filename}.pdf"'})
    return Response(html, media_type="text/html")


@app.post("/api/labs/{n}/report")
def labs_report(n: int, req: LabRunReq, format: str = "html") -> Response:
    """Rapport de la procédure n (HTML, ou PDF téléchargeable via ?format=pdf)."""
    from . import reporting_docs
    from .labs import get, lab_workflow, run_lab
    lab = get(n)
    if not lab:
        raise HTTPException(404, "procédure introuvable")
    res = run_lab(n, params=req.params)
    wf = lab_workflow(n, params=req.params)
    if isinstance(wf, dict) and wf.get("error"):
        wf = None
    html = reporting_docs.report_for(lab, res, wf)
    return _report_response(html, format, f"syndrakon-procedure-{n:02d}")


@app.post("/api/labs/{n}/case")
def labs_case(n: int, req: LabRunReq) -> Response:
    """Dossier de lab (ZIP) : rapport, run, workflow, détections, manifeste."""
    from .labs import build_lab_case
    name, data = build_lab_case(n, params=req.params)
    return Response(data, media_type="application/zip",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})


@app.post("/api/malware/workflow")
def malware_workflow(req: MalwareReq) -> dict:
    """Workflow SOC complet (JSON) depuis un fichier base64."""
    try:
        data = base64.b64decode(req.data_b64)
    except Exception:
        raise HTTPException(400, "data_b64 invalide")
    from .defense.malware.workflow import build_workflow
    return build_workflow(data, filename=req.filename or "échantillon", dynamic=_dyn_from_req(req))


@app.post("/api/malware/workflow/report")
def malware_workflow_report(req: MalwareReq, format: str = "html") -> Response:
    """Rapport SOC du workflow complet (HTML, ou PDF via ?format=pdf)."""
    try:
        data = base64.b64decode(req.data_b64)
    except Exception:
        raise HTTPException(400, "data_b64 invalide")
    from . import reporting_docs
    from .defense.malware.workflow import build_workflow
    wf = build_workflow(data, filename=req.filename or "échantillon", dynamic=_dyn_from_req(req))
    html = reporting_docs.malware_workflow_report(wf)
    return _report_response(html, format, "syndrakon-dossier-soc")


@app.post("/api/malware/report")
def malware_report(req: MalwareReq, format: str = "html") -> Response:
    """Rapport d'analyse BTL2 (HTML) depuis un fichier base64."""
    try:
        data = base64.b64decode(req.data_b64)
    except Exception:
        raise HTTPException(400, "data_b64 invalide")
    from . import reporting_docs
    html = reporting_docs.malware_analysis_report(
        malware_analyze(data, dynamic=_dyn_from_req(req)), fmt="html",
        filename=getattr(req, "filename", None) or "échantillon")
    return _report_response(html, format, "syndrakon-rapport-btl2")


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


@app.get("/healthz")
def healthz() -> dict:
    return {"status": "ok", "version": __version__,
            "engagements": len(store.engagements()),
            "auth_enabled": auth_cfg.enabled}


@app.get("/metrics")
def metrics() -> PlainTextResponse:
    engs = store.engagements()
    sev: Counter = Counter()
    assets = 0
    for e in engs:
        c = store.counts(e["id"])
        assets += c["assets"]
        for k, v in c["severity"].items():
            sev[k] += v
    lines = [
        "# HELP syndrakon_build_info Build information",
        "# TYPE syndrakon_build_info gauge",
        f'syndrakon_build_info{{version="{__version__}"}} 1',
        f"syndrakon_engagements {len(engs)}",
        f"syndrakon_assets_total {assets}",
        "# TYPE syndrakon_findings_total gauge",
    ]
    for k, v in sev.items():
        lines.append(f'syndrakon_findings_total{{severity="{k}"}} {v}')
    lines.append("# TYPE syndrakon_requests_total counter")
    for path, n in sorted(_req_counter.items()):
        lines.append(f'syndrakon_requests_total{{path="{path}"}} {n}')
    return PlainTextResponse("\n".join(lines) + "\n")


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


# Reprise de la synchronisation automatique SENTINEL-AGENTIC-SOC au démarrage
try:
    from .integrations.wazuh import load_config as _lc

    if _lc().get("auto_sync") and _lc().get("api_url"):
        _ensure_autosync()
except Exception:
    pass


# Démarre les moteurs de référence locaux (DRAKE/AUGUR/WRAITH) au boot, pour que
# tous les moteurs soient UP sans service séparé. Les adaptateurs par défaut
# pointent vers 127.0.0.1 ; on ne lie les ports que si leur URL est locale.
def _autostart_engines() -> None:
    import os as _os
    if _os.environ.get("SYNDRAKON_DB", "runs/console.db") == ":memory:":
        return                                   # pas en test
    if _os.environ.get("SYNDRAKON_NO_ENGINES") == "1":
        return
    local = all("127.0.0.1" in (_os.environ.get(v, "127.0.0.1") or "") or
                "localhost" in (_os.environ.get(v, "127.0.0.1") or "")
                for v in ("DRAKE_URL", "AUGUR_URL", "WRAITH_URL"))
    if not local:
        return                                   # URLs distantes : vrais moteurs
    try:
        from .engines.reference import serve_background
        serve_background()
    except Exception:
        pass


_autostart_engines()
