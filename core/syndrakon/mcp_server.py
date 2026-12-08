"""
syndrakon.mcp_server
====================

Expose SYNDRAKON's unified tool surface over MCP (Model Context Protocol), so the
platform can be driven from any MCP client — scope-guarded, with the same
approval gates as the console.

This is a dependency-free, stdio JSON-RPC implementation of the MCP core methods
(`initialize`, `tools/list`, `tools/call`). Every tool call is checked against
the engagement scope before dispatch; high-impact tools still require approval.

Run:  syndrakon mcp        (or: python -m syndrakon.mcp_server)
"""
from __future__ import annotations

import json
import sys

from .adapters.base import Task
from .config import Settings
from .orchestrator import Orchestrator
from .safety.scope import ScopeViolation
from .tools.registry import ToolRegistry

PROTO = "2024-11-05"


def _tools_payload(reg: ToolRegistry) -> list[dict]:
    out = []
    for t in reg.all():
        out.append({
            "name": t.key,
            "description": f"{t.name} — {t.description}"
                           + (" [approbation requise]" if t.requires_approval else ""),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": {"type": "string",
                               "description": "Cible (doit être dans le périmètre autorisé)"},
                    "intent": {"type": "string", "description": "Objectif en langage naturel"},
                },
                "required": ["target"],
            },
        })
    return out


class MCPServer:
    def __init__(self, settings: Settings) -> None:
        self.s = settings
        self.reg = ToolRegistry({a.name for a in settings.adapters})
        self.orch = Orchestrator(settings.adapters, settings.provider,
                                 settings.scope, settings.approvals)

    def handle(self, req: dict) -> dict | None:
        mid, method, params = req.get("id"), req.get("method"), req.get("params", {})
        if method == "initialize":
            return self._ok(mid, {
                "protocolVersion": PROTO,
                "serverInfo": {"name": "SYNDRAKON", "version": "0.36.1"},
                "capabilities": {"tools": {}},
            })
        if method == "notifications/initialized":
            return None
        if method == "tools/list":
            return self._ok(mid, {"tools": _tools_payload(self.reg)})
        if method == "tools/call":
            return self._call(mid, params)
        return self._err(mid, -32601, f"method not found: {method}")

    def _call(self, mid, params: dict) -> dict:
        name = params.get("name", "")
        args = params.get("arguments", {})
        spec = self.reg.get(name)
        if not spec:
            return self._err(mid, -32602, f"unknown tool: {name}")
        target = args.get("target", "")
        try:
            self.s.scope.enforce(target)           # scope-guard
        except ScopeViolation as e:
            return self._text(mid, f"⛔ refusé par scope-guard : {e}", error=True)
        task = Task(capability=spec.capability, target=target,
                    intent=args.get("intent", spec.name))
        result = self.orch.dispatch(task)          # approval gate inside
        summary = {
            "tool": name, "engine": spec.engines[0] if spec.engines else None,
            "assets": len(result.assets), "findings": len(result.findings),
            "log": result.log[-12:],
        }
        return self._text(mid, json.dumps(summary, ensure_ascii=False, indent=2))

    # --- JSON-RPC helpers ---
    def _ok(self, mid, result) -> dict:
        return {"jsonrpc": "2.0", "id": mid, "result": result}

    def _err(self, mid, code, msg) -> dict:
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": code, "message": msg}}

    def _text(self, mid, text, error=False) -> dict:
        return self._ok(mid, {"content": [{"type": "text", "text": text}], "isError": error})


def serve(config: str | None = None, profile: str | None = None) -> int:
    settings = Settings.load(config, profile=profile)
    srv = MCPServer(settings)
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            continue
        resp = srv.handle(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(serve())
