"""
ARTEX adapter — dual-graph planner/worker exploration with full traffic capture.

Upstream: https://github.com/jiwoochris/artex-global  (AGPL-3.0, English edition
of the original Autumn-27/ARTEX, whose upstream repo was taken down in Oct 2026).

Strengths merged into SYNDRAKON:
* the **dual-graph** architecture — per-task exploration graph anchored to a
  globally shared asset graph — which inspires the platform's own graph model,
* workers that search each other's execution transcripts to avoid duplicate work
  on parallel branches,
* a mitmproxy-based recording shim so every request/response is captured.

ARTEX is a Go binary with an embedded Next.js UI and PostgreSQL state (default
console :8787). This adapter drives it through its HTTP API.

LICENCE NOTE: ARTEX is AGPL-3.0. Keeping it as a vendored submodule invoked over
its network API preserves separation; see ``NOTICE`` for distribution terms.
"""
from __future__ import annotations

import httpx

from .base import (AdapterResult, Asset, Capability, Finding, FindingStatus,
                   Severity, Task, ToolAdapter)

_SEV = {"critical": Severity.CRITICAL, "high": Severity.HIGH,
        "medium": Severity.MEDIUM, "low": Severity.LOW, "info": Severity.INFO}


class ArtexAdapter(ToolAdapter):
    name = "artex"
    label = "ARTEX"
    upstream = "https://github.com/jiwoochris/artex-global"
    capabilities = Capability.RECON | Capability.EXPLOIT | Capability.TRAFFIC

    @property
    def base_url(self) -> str:
        return self.config.get("artex_url", "http://127.0.0.1:8787").rstrip("/")

    def available(self) -> bool:
        try:
            with httpx.Client(timeout=4.0) as c:
                return c.get(f"{self.base_url}/api/status").status_code < 500
        except Exception:
            return False

    def run(self, task: Task) -> AdapterResult:
        res = AdapterResult()
        body = {
            "objective": task.intent or f"assess {task.target}",
            "target": task.target,
            "workers": task.params.get("workers", 3),
            "capture_traffic": True,
            **task.params,
        }
        res.log.append(f"[artex] create task → {task.target} (workers={body['workers']})")
        try:
            with httpx.Client(timeout=task.params.get("timeout", 7200)) as c:
                r = c.post(f"{self.base_url}/api/tasks", json=body)
                r.raise_for_status()
                self._ingest(r.json(), res)
        except Exception as e:
            res.log.append(f"[artex] error: {e}")
            res.raw["error"] = str(e)
        return res

    def _ingest(self, data: dict, res: AdapterResult) -> None:
        # dual-graph: pull nodes from the shared asset graph
        for n in data.get("asset_graph", {}).get("nodes", []):
            res.assets.append(Asset(kind=n.get("kind", "host"),
                                    value=n.get("label", ""), source=self.label))
        for f in data.get("findings", []):
            res.findings.append(Finding(
                title=f.get("title", "finding"),
                severity=_SEV.get(str(f.get("severity", "info")).lower(), Severity.INFO),
                target=f.get("target", ""), source=self.label,
                cvss=f.get("cvss"), evidence=f.get("transcript", "")[:4000],
                status=(FindingStatus.VALIDATED if f.get("confirmed")
                        else FindingStatus.VALIDATING),
            ))
