"""
ARTEMIS adapter — human-level depth on real-world engagements.

Upstream: https://github.com/Stanford-Trinity/ARTEMIS (Stanford Trinity)
Strength merged into SYNDRAKON: ARTEMIS is the research harness that, in a
December 2025 real-world study, matched or beat most human penetration testers
on vulnerability discovery. SYNDRAKON uses it as the "deep tester" — dispatched
when a target needs careful, context-specific reasoning rather than breadth.

ARTEMIS is a Python agent harness. This adapter runs it as a module against a
single target with the engagement's local model and parses its report.
"""
from __future__ import annotations

import json
from pathlib import Path

from .base import (AdapterResult, Asset, Capability, Finding, FindingStatus,
                   Severity, Task, ToolAdapter)
from ._util import run_cmd, vendored

_SEV = {"critical": Severity.CRITICAL, "high": Severity.HIGH,
        "medium": Severity.MEDIUM, "low": Severity.LOW, "info": Severity.INFO}


class ArtemisAdapter(ToolAdapter):
    name = "artemis"
    label = "ARTEMIS"
    upstream = "https://github.com/Stanford-Trinity/ARTEMIS"
    capabilities = Capability.RECON | Capability.WEBAPP | Capability.EXPLOIT

    def available(self) -> bool:
        return (vendored("artemis") / "pyproject.toml").exists() or \
               (vendored("artemis") / "setup.py").exists()

    def run(self, task: Task) -> AdapterResult:
        res = AdapterResult()
        out_dir = Path("runs") / f"artemis-{task.id}"
        out_dir.mkdir(parents=True, exist_ok=True)
        m = self.config.get("model", {})
        cmd = ["python", "-m", "artemis.run",
               "--target", task.target,
               "--objective", task.intent or "find and validate vulnerabilities",
               "--model-base-url", m.get("base_url", "http://127.0.0.1:8000/v1"),
               "--model", m.get("name", "local"),
               "--output", str(out_dir)]
        res.log.append(f"[artemis] $ {' '.join(cmd)}")
        code, out = run_cmd(cmd, cwd=vendored("artemis"),
                            timeout=task.params.get("timeout", 10800))
        res.log.extend(out.splitlines()[-40:])
        report = out_dir / "report.json"
        if report.exists():
            self._ingest(json.loads(report.read_text()), res)
        return res

    def _ingest(self, data: dict, res: AdapterResult) -> None:
        for f in data.get("vulnerabilities", []):
            res.findings.append(Finding(
                title=f.get("name", "vulnerability"),
                severity=_SEV.get(str(f.get("severity", "info")).lower(), Severity.INFO),
                target=f.get("location", ""), source=self.label,
                cvss=f.get("cvss"), cwe=f.get("cwe"),
                evidence=f.get("reasoning", "")[:4000],
                status=(FindingStatus.VALIDATED if f.get("verified")
                        else FindingStatus.VALIDATING)))
        for a in data.get("attack_surface", []):
            res.assets.append(Asset(kind=a.get("kind", "endpoint"),
                                    value=a.get("value", ""), source=self.label))
