"""
TALON engine — web application & API testing with validated PoCs.

TALON is SYNDRAKON's application-layer striker: developer-first, source-aware
web/API testing whose findings are confirmed by working proof-of-concepts (not
"possible" flags). It runs targets inside a sandboxed container and writes
structured results the platform ingests.
"""
from __future__ import annotations

import json
from pathlib import Path

from ._util import have, run_cmd, vendored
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


class TalonEngine(ToolAdapter):
    name = "talon"
    label = "TALON"
    capabilities = Capability.WEBAPP | Capability.EXPLOIT | Capability.RECON

    def available(self) -> bool:
        return have("talon") or (vendored("talon") / "pyproject.toml").exists()

    def _model_env(self) -> dict:
        m = self.config.get("model", {})
        return {
            "ENGINE_LLM": m.get("engine_llm", "openai/local"),
            "LLM_API_KEY": m.get("api_key", "EMPTY"),
            "OPENAI_BASE_URL": m.get("base_url", "http://127.0.0.1:8000/v1"),
        }

    def run(self, task: Task) -> AdapterResult:
        res = AdapterResult()
        run_name = f"sdk-{task.id}"
        ref = vendored("talon") / "talon_ref.py"
        base = (["talon"] if have("talon") else ["python", str(ref)])
        cmd = base + ["--target", task.target, "--scan-mode",
                      task.params.get("scan_mode", "standard"), "-n", "--run-name", run_name]
        if task.intent:
            cmd += ["--instruction", task.intent]
        res.log.append(f"[talon] $ {' '.join(cmd)}")
        code, out = run_cmd(cmd, timeout=task.params.get("timeout", 7200))
        res.log.extend(out.splitlines()[-40:])
        res.raw["exit_code"] = code

        fjson = Path("runs") / run_name / "findings.json"
        if fjson.exists():
            self._ingest(json.loads(fjson.read_text()), res)
        return res

    def _ingest(self, data: dict, res: AdapterResult) -> None:
        for f in data.get("findings", []):
            res.findings.append(Finding(
                title=f.get("title", "finding"),
                severity=_SEV.get(str(f.get("severity", "info")).lower(), Severity.INFO),
                target=f.get("target", ""), source=self.label,
                status=(FindingStatus.VALIDATED if f.get("validated") else FindingStatus.OPEN),
                cvss=f.get("cvss"), cwe=f.get("cwe"),
                evidence=f.get("poc", "")[:4000], remediation=f.get("remediation", "")))
        for a in data.get("assets", []):
            res.assets.append(Asset(kind=a.get("kind", "endpoint"),
                                    value=a.get("value", ""), source=self.label))
