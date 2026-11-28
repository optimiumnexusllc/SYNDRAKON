"""
PentAGI adapter — general-purpose autonomous engagement & pivoting.

Upstream: https://github.com/vxcontrol/pentagi
Strengths merged into SYNDRAKON: the most complete self-hostable harness — a
multi-agent system that plans, researches and executes across the full kill
chain with on-prem LLMs, strong tool chaining and report automation. Within
SYNDRAKON it owns the generalist network engagement and post-exploitation /
pivoting role, and can run fully air-gapped.

PentAGI runs as a Docker stack with a GraphQL/REST API (default :8080).
"""
from __future__ import annotations

import httpx

from .base import (AdapterResult, Asset, Capability, Finding, FindingStatus,
                   Severity, Task, ToolAdapter)

_SEV = {"critical": Severity.CRITICAL, "high": Severity.HIGH,
        "medium": Severity.MEDIUM, "low": Severity.LOW, "info": Severity.INFO}


class PentAGIAdapter(ToolAdapter):
    name = "pentagi"
    label = "PentAGI"
    upstream = "https://github.com/vxcontrol/pentagi"
    capabilities = (Capability.RECON | Capability.EXPLOIT |
                    Capability.POST_EXPLOIT | Capability.SCAN)

    @property
    def base_url(self) -> str:
        return self.config.get("pentagi_url", "http://127.0.0.1:8080").rstrip("/")

    def available(self) -> bool:
        try:
            with httpx.Client(timeout=4.0) as c:
                return c.get(f"{self.base_url}/api/v1/health").status_code < 500
        except Exception:
            return False

    def run(self, task: Task) -> AdapterResult:
        res = AdapterResult()
        body = {"input": task.intent or f"assess {task.target}",
                "target": task.target, **task.params}
        res.log.append(f"[pentagi] new flow → {task.target}")
        try:
            with httpx.Client(timeout=task.params.get("timeout", 7200)) as c:
                r = c.post(f"{self.base_url}/api/v1/flows", json=body)
                r.raise_for_status()
                self._ingest(r.json(), res)
        except Exception as e:
            res.log.append(f"[pentagi] error: {e}")
            res.raw["error"] = str(e)
        return res

    def _ingest(self, data: dict, res: AdapterResult) -> None:
        for a in data.get("assets", []):
            res.assets.append(Asset(kind=a.get("kind", "host"),
                                    value=a.get("value", ""), source=self.label))
        for f in data.get("findings", []):
            res.findings.append(Finding(
                title=f.get("title", "finding"),
                severity=_SEV.get(str(f.get("severity", "info")).lower(), Severity.INFO),
                target=f.get("target", ""), source=self.label,
                cvss=f.get("cvss"), evidence=f.get("evidence", "")[:4000],
                status=FindingStatus.OPEN))
