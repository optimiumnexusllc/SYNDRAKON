"""Pipeline: scan/findings → graph + store + vulnerability backlog."""
from syndrakon import pipeline
from syndrakon.adapters.base import Finding, FindingStatus, Severity
from syndrakon.defense.scanners.base import ScanResult
from syndrakon.graph.attack_surface import AttackSurfaceGraph
from syndrakon.store import Store


def _result():
    return ScanResult(scanner="nmap", target="10.0.0.5", available=True, findings=[
        Finding("Port ouvert 443 (https)", Severity.INFO, "10.0.0.5:443", "NMAP"),
        Finding("OpenSSL CCS Injection", Severity.HIGH, "10.0.0.5", "OPENVAS", cvss=7.5),
    ])


def test_ingest_scan_feeds_graph_and_store():
    g = AttackSurfaceGraph()
    s = Store(":memory:")
    pipeline.ingest_scan(g, "E1", _result(), store=s)
    assert g.counts()["findings"] == 2
    assert len(s.findings("E1")) == 2
    assert s._query("SELECT * FROM scan_results")[0]["findings"] == 2


def test_backlog_priority_from_store():
    s = Store(":memory:")
    s.save_finding("E2", Finding("RCE", Severity.CRITICAL, "api.x", "TALON",
                                 status=FindingStatus.VALIDATED))
    s.save_finding("E2", Finding("Missing header", Severity.LOW, "x", "NIKTO"))
    vm = pipeline.backlog(s, "E2")
    bl = vm.backlog()
    assert bl[0].finding.severity is Severity.CRITICAL
    assert bl[0].priority > bl[1].priority


def test_run_scan_unavailable_tool_is_graceful():
    res, g = pipeline.run_scan("wpscan", "https://blog.example")   # wpscan not installed in CI
    assert res.available is False and g.counts()["findings"] == 0
