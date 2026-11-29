"""
ORACLE engine — human-level depth on hard targets.

ORACLE is SYNDRAKON's deep tester: dispatched when a target needs careful,
context-specific reasoning rather than breadth. It runs as a local Python
harness against a single target with the engagement's local model and produces
a structured report the platform ingests.
"""
from __future__ import annotations

import json
from pathlib import Path

from ._util import run_cmd, vendored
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


class OracleEngine(ToolAdapter):
    name = "oracle"
    label = "ORACLE"
    capabilities = Capability.RECON | Capability.WEBAPP | Capability.EXPLOIT

    def available(self) -> bool:
        base = vendored("oracle")
        return (base / "pyproject.toml").exists() or (base / "setup.py").exists()

    def run(self, task: Task) -> AdapterResult:
        res = AdapterResult()
        out_dir = Path("runs") / f"oracle-{task.id}"
        out_dir.mkdir(parents=True, exist_ok=True)
        m = self.config.get("model", {})
        cmd = ["python", "-m", "oracle.run",
               "--target", task.target,
               "--objective", task.intent or "find and validate vulnerabilities",
               "--model-base-url", m.get("base_url", "http://127.0.0.1:8000/v1"),
               "--model", m.get("name", "local"),
               "--output", str(out_dir.resolve())]  # absolute: subprocess runs in a different cwd
        res.log.append(f"[oracle] $ {' '.join(cmd)}")
        code, out = run_cmd(cmd, cwd=vendored("oracle"), timeout=task.params.get("timeout", 10800))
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
