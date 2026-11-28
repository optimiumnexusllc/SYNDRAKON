"""
Vulnerability-scanner adapters — BTL2 "Vulnerability Management".

Each scanner is an honest runner around a real external tool: it checks the tool
is installed, runs it, and parses its output into SYNDRAKON ``Finding`` objects
(so results feed the attack-surface graph and the vulnerability manager). If the
tool is absent the adapter degrades gracefully — it never fabricates results.

Parsing is a pure function per scanner so it is unit-tested on sample output
without needing the tool present.
"""
from __future__ import annotations

import abc
from dataclasses import dataclass, field

from ...adapters._util import have, run_cmd
from ...adapters.base import Finding, Severity


@dataclass
class ScanResult:
    scanner: str
    target: str
    available: bool = True
    findings: list[Finding] = field(default_factory=list)
    note: str = ""
    raw: str = ""


class ScannerAdapter(abc.ABC):
    name: str = "scanner"
    binary: str = ""

    def available(self) -> bool:
        return have(self.binary)

    @abc.abstractmethod
    def _command(self, target: str, **opts) -> list[str]: ...

    @abc.abstractmethod
    def parse(self, output: str, target: str) -> list[Finding]: ...

    def scan(self, target: str, *, timeout: int = 1800, **opts) -> ScanResult:
        if not self.available():
            return ScanResult(self.name, target, available=False,
                              note=f"{self.binary} non installé")
        code, out = run_cmd(self._command(target, **opts), timeout=timeout)
        return ScanResult(self.name, target, findings=self.parse(out, target), raw=out[:200_000])

    def _f(self, title: str, target: str, severity: Severity, **kw) -> Finding:
        return Finding(title=title, severity=severity, target=target,
                       source=self.name.upper(), **kw)
