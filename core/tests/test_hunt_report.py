"""Rapport de chasse (Threat Hunting) aligné PEAK / TaHiTI / ATT&CK."""
from syndrakon import reporting_docs


def _lab(kind="defense"):
    return {"n": 20, "title": "Windows Program Execution", "domain": "Threat Hunting",
            "module": "Windows Exec", "attack": "T1204", "objective": "obj", "learn": "apprendre",
            "kind": kind, "command": "syndrakon defense"}


def _res():
    return {"kind": "defense", "input": "proc20/x.csv", "findings": [
        {"severity": "HIGH", "title": "Masq", "technique": "T1036.005", "detail": "Temp"},
        {"severity": "MEDIUM", "title": "Dossier suspect", "technique": "T1204", "detail": "Temp"},
        {"severity": "LOW", "title": "Rare", "technique": "T1057", "detail": "stacking"}]}


def test_report_for_routes_hunting_to_hunt_report():
    html = reporting_docs.report_for(_lab("defense"), _res())
    for s in ("Rapport de chasse", "Cadre PEAK", "TaHiTI", "Couverture MITRE ATT&CK",
              "Pyramid of Pain", "Règles de détection", "Recommandations"):
        assert s in html
    assert html.strip().endswith("</html>")


def test_hunt_report_attack_coverage_and_metrics():
    html = reporting_docs.hunt_report_html(_lab(), _res())
    assert "Defense Evasion" in html and "Execution" in html and "Discovery" in html
    assert "T1036.005" in html


def test_non_hunting_kind_uses_generic_report():
    lab = _lab("malware")
    html = reporting_docs.report_for(lab, {"kind": "malware", "input": "x", "type": "pe",
                                           "severity": "LOW", "scoring": {}})
    assert "Rapport de chasse" not in html and "Contexte de la procédure" in html


def test_beacons_findings_normalised():
    res = {"kind": "beacons", "input": "c.json",
           "rows": [{"src": "10.0.0.5", "dst": "c2.evil", "connections": 12, "interval_s": 60,
                     "jitter": 0.0, "score": 1.0, "is_beacon": True}]}
    html = reporting_docs.hunt_report_html(_lab("beacons"), res)
    assert "Balise C2 probable" in html and "T1071.001" in html


def test_production_rules_sigma_and_yara():
    """Les rapports de chasse livrent des règles Sigma + YARA prêtes production."""
    from syndrakon.defense.detections import load_sigma_yaml
    from syndrakon.defense.ruleset import rules_for
    rs = rules_for(["T1059.001", "T1036.005", "T1110", "T1071.001"])
    assert [r["technique"] for r in rs] == ["T1059", "T1036", "T1110", "T1071"]
    # YARA présent là où un contenu existe (PowerShell, loader), pas ailleurs
    assert rs[0]["yara"] and "T1059.001" in rs[0]["yara"]
    assert rs[2]["yara"] is None                      # brute force = pas de YARA
    # chaque Sigma est un YAML valide et stable (pas un brouillon)
    for r in rs:
        assert load_sigma_yaml(r["sigma"])
        assert "status: stable" in r["sigma"]
        assert "candidate" not in r["sigma"].lower()
