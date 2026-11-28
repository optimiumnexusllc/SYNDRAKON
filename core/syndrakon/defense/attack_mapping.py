"""
syndrakon.defense.attack_mapping
================================

Map offensive activity to MITRE ATT&CK techniques. Used by the purple-team loop
to know which techniques an engagement exercised, so coverage can be measured
against the detections.
"""
from __future__ import annotations

from ..adapters.base import Finding

# keyword (lowercase) -> (technique id, technique name)
TECHNIQUE_MAP: dict[str, tuple[str, str]] = {
    "sql injection": ("T1190", "Exploit Public-Facing Application"),
    "sqli": ("T1190", "Exploit Public-Facing Application"),
    "rce": ("T1190", "Exploit Public-Facing Application"),
    "deserialization": ("T1190", "Exploit Public-Facing Application"),
    "ssrf": ("T1552.005", "Cloud Instance Metadata API"),
    "metadata": ("T1552.005", "Cloud Instance Metadata API"),
    "secret": ("T1552.001", "Credentials In Files"),
    "credential": ("T1552.001", "Credentials In Files"),
    "aws key": ("T1552.001", "Credentials In Files"),
    "idor": ("T1190", "Exploit Public-Facing Application"),
    "scan": ("T1595", "Active Scanning"),
    "recon": ("T1595", "Active Scanning"),
    "pivot": ("T1572", "Protocol Tunneling"),
    "lateral": ("T1021", "Remote Services"),
}


def technique_for_finding(finding: Finding) -> tuple[str, str] | None:
    hay = f"{finding.title}".lower()
    for kw, tech in TECHNIQUE_MAP.items():
        if kw in hay:
            return tech
    return None


def techniques_from_graph(graph) -> dict[str, str]:
    """{technique_id: technique_name} exercised by the engagement's findings."""
    out: dict[str, str] = {}
    for f in graph.findings.values():
        tech = technique_for_finding(f)
        if tech:
            out[tech[0]] = tech[1]
    return out
