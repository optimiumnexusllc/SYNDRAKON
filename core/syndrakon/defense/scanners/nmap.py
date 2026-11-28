"""Nmap discovery (BTL2 "Active Discovery With Nmap") and NSE (BTL2 "...With NSE")."""
from __future__ import annotations

from xml.etree import ElementTree as ET

from ...adapters.base import Finding, Severity
from .base import ScannerAdapter

_NSE_SEV = {"CRITICAL": Severity.CRITICAL, "HIGH": Severity.HIGH,
            "MEDIUM": Severity.MEDIUM, "LOW": Severity.LOW}


def _parse_nmap_xml(output: str, target: str) -> list[Finding]:
    findings: list[Finding] = []
    try:
        root = ET.fromstring(output)
    except ET.ParseError:
        return findings
    for host in root.findall("host"):
        addr_el = host.find("address")
        addr = addr_el.get("addr") if addr_el is not None else target
        for port in host.findall(".//port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            pid = port.get("portid")
            proto = port.get("protocol")
            svc = port.find("service")
            sname = svc.get("name") if svc is not None else "?"
            product = (svc.get("product", "") + " " + svc.get("version", "")).strip() \
                if svc is not None else ""
            findings.append(Finding(
                title=f"Port ouvert {pid}/{proto} ({sname} {product})".strip(),
                severity=Severity.INFO, target=f"{addr}:{pid}", source="NMAP"))
            # NSE script output attached to the port
            for script in port.findall("script"):
                sid = script.get("id", "")
                sev = Severity.MEDIUM
                if "VULNERABLE" in script.get("output", "").upper():
                    sev = Severity.HIGH
                findings.append(Finding(
                    title=f"NSE {sid} sur {pid}/{proto}", severity=sev,
                    target=f"{addr}:{pid}", source="NSE",
                    evidence=script.get("output", "")[:2000]))
    return findings


class NmapScanner(ScannerAdapter):
    name = "nmap"
    binary = "nmap"

    def _command(self, target: str, **opts) -> list[str]:
        return ["nmap", "-sV", "-oX", "-", target]

    def parse(self, output: str, target: str) -> list[Finding]:
        return _parse_nmap_xml(output, target)


class NseScanner(ScannerAdapter):
    name = "nse"
    binary = "nmap"

    def _command(self, target: str, scripts: str = "vuln", **opts) -> list[str]:
        return ["nmap", "-sV", "--script", scripts, "-oX", "-", target]

    def parse(self, output: str, target: str) -> list[Finding]:
        return [f for f in _parse_nmap_xml(output, target) if f.source == "NSE"]
