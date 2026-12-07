"""Rapports BTL2 / conformité / exécutif + thème commun."""
from syndrakon import reporting, reporting_docs
from syndrakon.adapters.base import Finding, FindingStatus, Severity
from syndrakon.graph.attack_surface import AttackSurfaceGraph
from syndrakon.safety.scope import Scope


def _graph():
    g = AttackSurfaceGraph()
    g.add_finding(Finding(title="SQL injection", severity=Severity.CRITICAL,
                          target="api.x/v2", source="DRAKE", cvss=9.8, cwe="CWE-89",
                          status=FindingStatus.VALIDATED, evidence="' OR 1=1--"))
    g.add_finding(Finding(title="SSRF metadata", severity=Severity.HIGH, target="img.x",
                          source="ORACLE", cvss=7.7, status=FindingStatus.REMEDIATION_READY))
    return g


def _malware_analysis(sev="HIGH"):
    return {"type": "pe",
            "triage": {"md5": "a"*32, "sha256": "b"*64, "size": 2048, "entropy": 7.4,
                       "strings_sample": ["http://c2.evil/x", "CreateRemoteThread"],
                       "iocs": {"url": ["http://c2.evil/x"], "domain": ["c2.evil"]},
                       "capabilities": ["process injection", "c2 beacon"], "severity": sev},
            "pe": {"is_dotnet": False, "suspicious_apis": ["VirtualAlloc"], "packer_hint": "UPX"}}


def test_malware_report_html_has_identity_and_verdict():
    html = reporting_docs.malware_analysis_report(_malware_analysis(), fmt="html",
                                                  filename="sample.exe")
    assert "<!DOCTYPE html>" in html and "sample.exe" in html
    assert "b"*64 in html                      # sha256
    assert "ÉLEVÉ" in html                     # verdict badge (HIGH)
    assert "VirtualAlloc" in html              # module PE wired
    assert "@media print" in html              # thème imprimable


def test_malware_report_md():
    md = reporting_docs.malware_analysis_report(_malware_analysis("INFO"), fmt="md",
                                                filename="clean.bin")
    assert md.startswith("# Rapport d'analyse BTL2")
    assert "INFO" in md


def test_entropy_packing_interpretation():
    hi = reporting_docs.malware_analysis_report(_malware_analysis(), fmt="html")
    assert "packer/crypter probable" in hi
    low = _malware_analysis()
    low["triage"]["entropy"] = 1.3
    assert "pas d'indice de packing" in reporting_docs.malware_analysis_report(low, fmt="html")


def test_compliance_report_maps_attack_to_csf():
    html = reporting_docs.compliance_report(_graph(), Scope("ENG-1", allow=["x"]), fmt="html")
    assert "Rapport de conformité" in html
    assert "NIST CSF" in html
    assert "T1190" in html                      # technique observée
    assert "Protect" in html or "Detect" in html


def test_executive_summary_posture():
    html = reporting_docs.executive_summary(_graph(), Scope("E", allow=["x"]), fmt="html")
    assert "CRITIQUE" in html                   # a un finding critique
    assert "SQL injection" in html


def test_engagement_html_uses_shared_theme():
    html = reporting.to_html(_graph(), Scope("E", allow=["x"]))
    assert "@media print" in html and "Rapport d'engagement" in html


def test_render_doc_dispatch():
    g, sc = _graph(), Scope("E", allow=["x"])
    assert "conformité" in reporting_docs.render_doc("compliance", g, sc, fmt="html")
    assert "exécutive" in reporting_docs.render_doc("executive", g, sc, fmt="html")
    assert reporting_docs.render_doc("engagement", g, sc, fmt="json").startswith("{")
