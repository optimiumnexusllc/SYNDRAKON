"""
SYNDRAKON command-line entrypoint.

    syndrakon check                       # environment, engines & local-model health
    syndrakon tools                       # list the unified tool catalog
    syndrakon run --objective "..."       # run an authorized engagement
    syndrakon report [--format md|json]   # show the latest engagement report
    syndrakon serve                       # launch the console API
    syndrakon mcp                         # expose the unified tools over MCP (stdio)

Everything runs against the local model configured in config/syndrakon.yaml.
"""
from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from . import __version__, reporting
from .config import Settings
from .orchestrator import Orchestrator


def _hdr() -> None:
    print(f"SYNDRAKON v{__version__} — Unified Autonomous Offensive Intelligence")
    print("Authorized engagements only. Targets must be in the configured scope.\n")


def _ok(fn) -> bool:
    try:
        return bool(fn())
    except Exception:
        return False


def cmd_check(s: Settings) -> int:
    excl = " (AGPL engines excluded)" if s.profile == "no-agpl" else ""
    print(f"Profile    : {s.profile}{excl}")
    print(f"Engagement : {s.scope.engagement_id}")
    print(f"Scope allow: {s.scope.allow or '(empty!)'}")
    print(f"Scope deny : {s.scope.deny}")
    print(f"Model      : {s.provider.name} · {s.provider.model} · healthy={_ok(s.provider.health)}")
    print(f"Approvals  : gate at risk >= {s.approvals.auto_below.name}")
    print("Engines    :")
    for a in s.adapters:
        up = "UP" if _ok(a.available) else ".."
        print(f"   - {a.label:7s} {up:3s} caps={a.capabilities.name}")
    if not s.scope.allow:
        print("\n! No scope configured — refusing to run. Edit config/syndrakon.yaml.")
        return 2
    return 0


def cmd_tools(s: Settings) -> int:
    from .tools.registry import ToolRegistry
    reg = ToolRegistry({a.name for a in s.adapters})
    print("Catalogue d'outils unifié :\n")
    for cat in reg.categories():
        print(f"  [{cat}]")
        for t in reg.by_category(cat):
            gate = " (approbation)" if t.requires_approval else ""
            print(f"    - {t.key:22s} {t.name}{gate}  → {', '.join(t.engines)}")
    return 0


def cmd_defense() -> int:
    from .defense import DetectionEngine
    eng = DetectionEngine()
    print("Posture défensive (blue team) — tier 1\n")
    print(f"Détections chargées : {len(eng.detections)}")
    print(f"Couverture ATT&CK   : {', '.join(sorted(eng.coverage())) or '—'}\n")
    for d in eng.detections:
        print(f"   [{d.severity.name:8s}] {d.technique:10s} {d.name}")
    return 0


def _report_dir(s: Settings) -> Path:
    return Path("runs") / s.scope.engagement_id


def cmd_run(s: Settings, objective: str, waves: int) -> int:
    if not s.scope.allow:
        print("Refusing to run: empty scope.", file=sys.stderr)
        return 2
    from .safety.audit import AuditLog
    d = _report_dir(s)
    d.mkdir(parents=True, exist_ok=True)
    audit = AuditLog(d / "audit.jsonl")
    orch = Orchestrator(s.adapters, s.provider, s.scope, s.approvals, audit=audit)
    orch.config_model = {"base_url": s.model_cfg.get("base_url"), "name": s.model_cfg.get("model")}
    print(f"Objective: {objective}\nTargets  : {s.scope.allow}\n")
    graph = orch.run_engagement(objective, waves=waves)
    c = graph.counts()
    # persist report
    (d / "report.md").write_text(reporting.render(graph, s.scope, "md"), encoding="utf-8")
    (d / "report.json").write_text(reporting.render(graph, s.scope, "json"), encoding="utf-8")
    print(f"\nDone. assets={c['assets']} findings={c['findings']} severity={c['severity']}")
    print(f"Report : {d/'report.md'}")
    return 0


def cmd_report(s: Settings, fmt: str) -> int:
    f = _report_dir(s) / ("report.json" if fmt == "json" else "report.md")
    if not f.exists():
        # fall back to the most recent report anywhere under runs/
        ext = "json" if fmt == "json" else "md"
        cands = (sorted(Path("runs").glob(f"*/report.{ext}"),
                        key=lambda p: p.stat().st_mtime, reverse=True)
                 if Path("runs").exists() else [])
        if not cands:
            print("Aucun rapport. Lancez d'abord : syndrakon run --objective \"...\"")
            return 1
        f = cands[0]
    print(f.read_text(encoding="utf-8"))
    return 0


def cmd_serve(host: str, port: int) -> int:
    import uvicorn
    uvicorn.run("syndrakon.api:app", host=host, port=port)
    return 0


def cmd_mcp(config: str | None, profile: str | None) -> int:
    from . import mcp_server
    return mcp_server.serve(config, profile)


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    p = argparse.ArgumentParser(prog="syndrakon")
    p.add_argument("-c", "--config", default=None)
    p.add_argument("-p", "--profile", choices=["full", "no-agpl"], default=None,
                   help="no-agpl drops copyleft (AGPL) engines")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("check")
    sub.add_parser("tools")
    sub.add_parser("defense")
    pr = sub.add_parser("run")
    pr.add_argument("--objective", required=True)
    pr.add_argument("--waves", type=int, default=3)
    prep = sub.add_parser("report")
    prep.add_argument("--format", choices=["md", "json"], default="md")
    ps = sub.add_parser("serve")
    ps.add_argument("--host", default="127.0.0.1")
    ps.add_argument("--port", type=int, default=8900)
    sub.add_parser("mcp")
    args = p.parse_args(argv)

    if args.cmd == "serve":
        _hdr()
        return cmd_serve(args.host, args.port)
    if args.cmd == "mcp":
        return cmd_mcp(args.config, args.profile)
    if args.cmd == "defense":
        _hdr()
        return cmd_defense()

    _hdr()
    s = Settings.load(args.config, profile=args.profile)
    return {
        "check": lambda: cmd_check(s),
        "tools": lambda: cmd_tools(s),
        "run": lambda: cmd_run(s, args.objective, args.waves),
        "report": lambda: cmd_report(s, args.format),
    }[args.cmd]()


if __name__ == "__main__":
    raise SystemExit(main())
