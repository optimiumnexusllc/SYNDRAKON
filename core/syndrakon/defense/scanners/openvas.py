"""OpenVAS/GVM network vulnerability scanning — BTL2 "...With OpenVAS"."""
from __future__ import annotations

from xml.etree import ElementTree as ET

from ...adapters.base import Finding, Severity
from .base import ScannerAdapter

# GVM threat label → severity
_THREAT = {"Critical": Severity.CRITICAL, "High": Severity.HIGH,
           "Medium": Severity.MEDIUM, "Low": Severity.LOW, "Log": Severity.INFO}


class OpenVasScanner(ScannerAdapter):
    name = "openvas"
    binary = "gvm-cli"

    def _command(self, target: str, **opts) -> list[str]:
        # Operators drive the scan/report via gvm-cli; here we fetch a report XML.
        report = opts.get("report_id", "")
        return ["gvm-cli", "socket", "--xml",
                f'<get_reports report_id="{report}" format_id="xml"/>']

    def parse(self, output: str, target: str) -> list[Finding]:
        findings: list[Finding] = []
        try:
            root = ET.fromstring(output)
        except ET.ParseError:
            return findings
        for result in root.iter("result"):
            name = (result.findtext("name") or "finding").strip()
            threat = (result.findtext("threat") or "Log").strip()
            cvss = result.findtext("severity")
            host = result.findtext("host") or target
            cve = None
            refs = result.find(".//ref[@type='cve']")
            if refs is not None:
                cve = refs.get("id")
            findings.append(self._f(
                name, host, _THREAT.get(threat, Severity.INFO),
                cvss=float(cvss) if cvss and cvss.replace(".", "").isdigit() else None,
                cwe=cve, evidence=(result.findtext("description") or "")[:2000]))
        return findings
