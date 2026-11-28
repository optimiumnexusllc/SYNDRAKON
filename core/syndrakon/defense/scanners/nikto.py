"""Nikto web-server scanning — BTL2 "Vulnerability Scanning With Nikto"."""
from __future__ import annotations

import json

from ...adapters.base import Finding, Severity
from .base import ScannerAdapter


class NiktoScanner(ScannerAdapter):
    name = "nikto"
    binary = "nikto"

    def _command(self, target: str, **opts) -> list[str]:
        return ["nikto", "-h", target, "-Format", "json", "-o", "-", "-nointeractive"]

    def parse(self, output: str, target: str) -> list[Finding]:
        try:
            data = json.loads(output)
        except json.JSONDecodeError:
            return []
        host = data.get("host", target)
        out: list[Finding] = []
        for v in data.get("vulnerabilities", []):
            msg = v.get("msg", "finding")
            osvdb = v.get("OSVDB") or v.get("id") or ""
            sev = Severity.MEDIUM if osvdb else Severity.LOW
            out.append(self._f(f"{msg}", f"{host}{v.get('url', '')}", sev,
                               evidence=v.get("method", "") + " " + v.get("url", "")))
        return out
