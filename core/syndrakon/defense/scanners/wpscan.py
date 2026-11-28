"""WordPress scanning — BTL2 "Vulnerability Scanning With WPScan"."""
from __future__ import annotations

import json

from ...adapters.base import Finding, Severity
from .base import ScannerAdapter


class WpscanScanner(ScannerAdapter):
    name = "wpscan"
    binary = "wpscan"

    def _command(self, target: str, **opts) -> list[str]:
        return ["wpscan", "--url", target, "--format", "json", "--no-banner"]

    def parse(self, output: str, target: str) -> list[Finding]:
        try:
            data = json.loads(output)
        except json.JSONDecodeError:
            return []
        out: list[Finding] = []

        def _vulns(node: dict, where: str) -> None:
            for v in node.get("vulnerabilities", []) or []:
                out.append(self._f(v.get("title", "vuln WordPress"), target,
                                   Severity.HIGH,
                                   cwe=(v.get("references", {}) or {}).get("cwe", [None])[0]
                                   if isinstance(v.get("references"), dict) else None,
                                   evidence=f"{where}: {v.get('fixed_in', 'non corrigé')}"))

        _vulns(data.get("version", {}) or {}, "core")
        for slug, p in (data.get("plugins", {}) or {}).items():
            _vulns(p, f"plugin {slug}")
        for slug, t in (data.get("themes", {}) or {}).items():
            _vulns(t, f"theme {slug}")
        return out
