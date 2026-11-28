"""Reporting: ATT&CK coverage in markdown + valid SARIF 2.1.0 export."""
import json

from syndrakon import reporting
from syndrakon.adapters.base import Finding, FindingStatus, Severity
from syndrakon.graph.attack_surface import AttackSurfaceGraph
from syndrakon.safety.scope import Scope


def _graph():
    g = AttackSurfaceGraph()
    g.add_finding(Finding("Injection SQL → RCE", Severity.CRITICAL, "api.x/v2", "TALON",
                          status=FindingStatus.VALIDATED, cvss=9.8, cwe="CWE-89"))
    g.add_finding(Finding("SSRF → métadonnées cloud", Severity.HIGH, "img.x", "ORACLE"))
    return g


def test_markdown_has_attack_section():
    md = reporting.to_markdown(_graph(), Scope("E", allow=["x"]))
    assert "Couverture MITRE ATT&CK" in md
    assert "T1190" in md and "T1552.005" in md


def test_sarif_is_valid_2_1_0():
    doc = json.loads(reporting.to_sarif(_graph(), Scope("ENG-9", allow=["x"])))
    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "SYNDRAKON"
    assert run["automationDetails"]["id"] == "ENG-9"
    assert len(run["results"]) == 2
    r0 = run["results"][0]
    assert r0["level"] in ("error", "warning", "note")
    assert r0["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    # ATT&CK technique surfaced in properties
    assert any(res["properties"].get("attack-technique") == "T1190" for res in run["results"])


def test_render_dispatches_formats():
    g, scope = _graph(), Scope("E", allow=["x"])
    assert reporting.render(g, scope, "json").startswith("{")
    assert '"version": "2.1.0"' in reporting.render(g, scope, "sarif")
    assert reporting.render(g, scope, "md").startswith("# Rapport")
