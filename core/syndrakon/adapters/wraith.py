"""
WRAITH engine — dual-graph exploration with full traffic capture.

WRAITH is SYNDRAKON's stealth explorer. It uses a dual-graph model — a per-task
exploration graph anchored to the globally shared asset graph — so parallel
workers can consult each other's transcripts and avoid duplicate work, and it
records every request/response for the audit trail. Driven over its REST API
(default :8787).
"""
from __future__ import annotations

import httpx

from .base import (
    AdapterResult,
    Asset,
    Capability,
    Finding,
    FindingStatus,
    Severity,
    Task,
    ToolAdapter,
)

_SEV = {"critical": Severity.CRITICAL, "high": Severity.HIGH,
        "medium": Severity.MEDIUM, "low": Severity.LOW, "info": Severity.INFO}


class WraithEngine(ToolAdapter):
    name = "wraith"
    label = "WRAITH"
    capabilities = Capability.RECON | Capability.EXPLOIT | Capability.TRAFFIC

    @property
    def base_url(self) -> str:
        import os
        return (self.config.get("wraith_url") or os.environ.get("WRAITH_URL") or "http://127.0.0.1:8787").rstrip("/")

    def available(self) -> bool:
        try:
            with httpx.Client(timeout=4.0) as c:
                return c.get(f"{self.base_url}/api/status").status_code < 500
        except Exception:
            return False

    def run(self, task: Task) -> AdapterResult:
        res = AdapterResult()
        body = {"objective": task.intent or f"assess {task.target}",
                "target": task.target, "workers": task.params.get("workers", 3),
                "capture_traffic": True, **task.params}
        res.log.append(f"[wraith] create task → {task.target} (workers={body['workers']})")
        try:
            with httpx.Client(timeout=task.params.get("timeout", 7200)) as c:
                r = c.post(f"{self.base_url}/api/tasks", json=body)
                r.raise_for_status()
                self._ingest(r.json(), res)
        except Exception as e:
            res.log.append(f"[wraith] error: {e}")
            res.raw["error"] = str(e)
        return res

    def _ingest(self, data: dict, res: AdapterResult) -> None:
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
                        else FindingStatus.VALIDATING)))
