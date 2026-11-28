"""
SYNDRAKON command-line entrypoint.

    syndrakon check                       # environment & adapter/model health
    syndrakon run --objective "..."       # run an authorized engagement
    syndrakon serve                       # launch the console API

Everything runs against the local model configured in config/syndrakon.yaml.
"""
from __future__ import annotations

import argparse
import logging
import sys

from . import __version__
from .config import Settings
from .orchestrator import Orchestrator


def _print_header() -> None:
    print(f"SYNDRAKON v{__version__} — Unified Autonomous Offensive Intelligence")
    print("Authorized engagements only. Targets must be in the configured scope.\n")


def cmd_check(s: Settings) -> int:
    print(f"Engagement : {s.scope.engagement_id}")
    print(f"Scope allow: {s.scope.allow or '(empty!)'}")
    print(f"Scope deny : {s.scope.deny}")
    print(f"Model      : {s.provider.name} · {s.provider.model} · "
          f"healthy={_ok(s.provider.health)}")
    print(f"Approvals  : gate at risk >= {s.approvals.auto_below.name}")
    print("Adapters   :")
    for a in s.adapters:
        print(f"   - {a.label:9s} {('UP' if _ok(a.available) else '..'):3s} "
              f"caps={a.capabilities.name}")
    if not s.scope.allow:
        print("\n! No scope configured — refusing to run. Edit config/syndrakon.yaml.")
        return 2
    return 0


def cmd_run(s: Settings, objective: str, waves: int) -> int:
    if not s.scope.allow:
        print("Refusing to run: empty scope.", file=sys.stderr)
        return 2
    orch = Orchestrator(s.adapters, s.provider, s.scope, s.approvals)
    orch.config_model = {"base_url": s.model_cfg.get("base_url"),
                         "name": s.model_cfg.get("model")}
    print(f"Objective: {objective}\nTargets  : {s.scope.allow}\n")
    graph = orch.run_engagement(objective, waves=waves)
    c = graph.counts()
    print(f"\nDone. assets={c['assets']} findings={c['findings']} severity={c['severity']}")
    return 0


def cmd_serve(s: Settings, host: str, port: int) -> int:
    import uvicorn
    uvicorn.run("syndrakon.api:app", host=host, port=port)
    return 0


def _ok(fn) -> bool:
    try:
        return bool(fn())
    except Exception:
        return False


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    p = argparse.ArgumentParser(prog="syndrakon")
    p.add_argument("-c", "--config", default=None)
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("check")
    pr = sub.add_parser("run"); pr.add_argument("--objective", required=True); pr.add_argument("--waves", type=int, default=3)
    ps = sub.add_parser("serve"); ps.add_argument("--host", default="127.0.0.1"); ps.add_argument("--port", type=int, default=8900)
    args = p.parse_args(argv)

    _print_header()
    s = Settings.load(args.config)
    if args.cmd == "check":
        return cmd_check(s)
    if args.cmd == "run":
        return cmd_run(s, args.objective, args.waves)
    if args.cmd == "serve":
        return cmd_serve(s, args.host, args.port)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
