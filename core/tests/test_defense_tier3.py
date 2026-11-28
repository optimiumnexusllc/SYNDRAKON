"""Tier-3 tests: purple-team loop — exercised techniques, coverage, gap closing."""
from syndrakon.adapters.base import Finding, FindingStatus, Severity
from syndrakon.defense import Event, PurpleLoop
from syndrakon.graph.attack_surface import AttackSurfaceGraph


def _graph_with_findings():
    g = AttackSurfaceGraph()
    g.add_finding(Finding("Injection SQL authentifiée → RCE", Severity.CRITICAL,
                          "api.x/v2", "TALON", status=FindingStatus.VALIDATED))
    g.add_finding(Finding("SSRF → métadonnées cloud", Severity.HIGH, "img.x", "ORACLE"))
    g.add_finding(Finding("Pivot réseau interne", Severity.HIGH, "10.0.0.5", "DRAKE"))
    return g


def test_purple_loop_measures_coverage_and_gaps():
    g = _graph_with_findings()
    loop = PurpleLoop()
    # telemetry only shows the SQLi; the SSRF/pivot leave no logs this run
    telemetry = [Event("web", {"url": "/v2/orders?id=1' OR 1=1--"})]
    report = loop.run(g, telemetry)

    assert "T1190" in report.exercised and "T1552.005" in report.exercised
    assert "T1190" in report.detected            # built-in rule covers it
    # every exercised technique maps to a detection or a proposed one
    assert report.gaps == set(report.exercised) - report.detected
    assert len(report.proposed_detections) == len(report.gaps)
    assert 0 <= report.coverage_pct <= 100


def test_purple_loop_closes_gaps():
    g = _graph_with_findings()
    loop = PurpleLoop()
    r1 = loop.run(g, [])
    gaps_before = len(r1.gaps)
    added = loop.close_gaps(r1)
    assert added == gaps_before
    r2 = loop.run(g, [])
    assert len(r2.gaps) < gaps_before or gaps_before == 0   # coverage improved
