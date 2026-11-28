"""
RedAmon adapter — recon → exploitation → remediation, with CypherFix PRs.

Upstream: https://github.com/samugit83/redamon (MIT)
Strengths merged into SYNDRAKON:
* multi-phase recon engine feeding a Neo4j attack-surface graph (the model we
  adopt as the platform's shared graph),
* 100+ security tools (Nmap, Nuclei, SQLMap, Hydra, OpenVAS, Metasploit),
* secret hunting in public repos,
* **CypherFix**: correlate graph findings, clone the repo, implement fixes and
  open a GitHub pull request — the platform's remediation path.

RedAmon runs as a Docker stack with a REST/MCP API (default :3000). It exposes
48 permission-scoped MCP tools; this adapter prefers the MCP bridge and falls
back to REST.
"""
from __future__ import annotations

import httpx

from .base import (AdapterResult, Asset, Capability, Finding, FindingStatus,
                   Severity, Task, ToolAdapter)

_SEV = {"critical": Severity.CRITICAL, "high": Severity.HIGH,
        "medium": Severity.MEDIUM, "low": Severity.LOW, "info": Severity.INFO}


class RedAmonAdapter(ToolAdapter):
    name = "redamon"
    label = "RedAmon"
    upstream = "https://github.com/samugit83/redamon"
    capabilities = (Capability.RECON | Capability.SCAN | Capability.SECRETS |
                    Capability.POST_EXPLOIT | Capability.REMEDIATE)

    @property
    def base_url(self) -> str:
        return self.config.get("redamon_url", "http://127.0.0.1:3000").rstrip("/")

    def available(self) -> bool:
        try:
            with httpx.Client(timeout=4.0) as c:
                return c.get(f"{self.base_url}/api/health").status_code < 500
        except Exception:
            return False

    def run(self, task: Task) -> AdapterResult:
        res = AdapterResult()
        # Map SYNDRAKON capabilities onto RedAmon operations.
        op = {
            Capability.RECON: "recon",
            Capability.SCAN: "scan",
            Capability.SECRETS: "secret-hunt",
            Capability.POST_EXPLOIT: "post-exploit",
            Capability.REMEDIATE: "cypherfix",
        }.get(task.capability, "recon")
        payload = {"target": task.target, "operation": op,
                   "intent": task.intent, **task.params}
        res.log.append(f"[redamon] POST /api/operations op={op} target={task.target}")
        try:
            with httpx.Client(timeout=task.params.get("timeout", 7200)) as c:
                r = c.post(f"{self.base_url}/api/operations", json=payload)
                r.raise_for_status()
                self._ingest(r.json(), res)
        except Exception as e:  # keep the engagement alive; surface the error
            res.log.append(f"[redamon] error: {e}")
            res.raw["error"] = str(e)
        return res

    def _ingest(self, data: dict, res: AdapterResult) -> None:
        for n in data.get("graph", {}).get("nodes", []):
            res.assets.append(Asset(kind=n.get("type", "host"),
                                    value=n.get("value", ""), source=self.label,
                                    attrs=n.get("props", {})))
        for f in data.get("findings", []):
            res.findings.append(Finding(
                title=f.get("title", "finding"),
                severity=_SEV.get(str(f.get("severity", "info")).lower(), Severity.INFO),
                target=f.get("target", ""), source=self.label,
                cvss=f.get("cvss"), cwe=f.get("cwe"),
                evidence=f.get("evidence", "")[:4000],
                remediation=f.get("remediation", ""),
                status=(FindingStatus.REMEDIATION_READY if f.get("pr_url")
                        else FindingStatus.OPEN),
            ))
