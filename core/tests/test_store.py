"""SQLite persistence: round-trip of findings/assets, graph reload, scan results."""
from syndrakon.adapters.base import Asset, Finding, FindingStatus, Severity
from syndrakon.graph.attack_surface import AttackSurfaceGraph
from syndrakon.safety.scope import Scope
from syndrakon.store import Store


def test_finding_and_asset_roundtrip():
    s = Store(":memory:")
    s.save_asset("E1", Asset("host", "api.x", source="NMAP", attrs={"port": 443}))
    s.save_finding("E1", Finding("SQLi → RCE", Severity.CRITICAL, "api.x/v2", "TALON",
                                 status=FindingStatus.VALIDATED, cvss=9.8, cwe="CWE-89",
                                 corroborated_by=["WRAITH"]))
    fs = s.findings("E1")
    assert len(fs) == 1
    f = fs[0]
    assert f.severity is Severity.CRITICAL and f.status is FindingStatus.VALIDATED
    assert f.cvss == 9.8 and f.corroborated_by == ["WRAITH"]
    a = s.assets("E1")[0]
    assert a.value == "api.x" and a.attrs["port"] == 443


def test_graph_save_and_reload():
    s = Store(":memory:")
    g = AttackSurfaceGraph()
    g.add_asset(Asset("host", "web.x"))
    g.add_finding(Finding("SSRF", Severity.HIGH, "img.x", "ORACLE"))
    s.save_graph("E2", g)
    g2 = s.load_graph("E2")
    assert g2.counts()["findings"] == 1 and g2.counts()["assets"] == 1


def test_engagement_and_scope_persisted():
    s = Store(":memory:")
    s.save_engagement(Scope("ENG-9", allow=["x", "*.x"], deny=["pay.x"]))
    engs = s.engagements()
    assert engs and engs[0]["id"] == "ENG-9"


def test_scan_results_recorded():
    s = Store(":memory:")

    class R:  # minimal ScanResult-like
        scanner, target, available, findings, note = "nmap", "10.0.0.5", True, [1, 2], ""
    s.save_scan("E3", R())
    rows = s._query("SELECT * FROM scan_results WHERE engagement='E3'")
    assert rows and rows[0]["findings"] == 2 and rows[0]["available"] == 1


def test_history_roundtrip_and_stats():
    s = Store(":memory:")
    s.add_history("analyse", "TictacDrive.apk", severity="HIGH",
                  technique="T1430", detail="deadbeef", count=5)
    s.add_history("chasse", "P20 · Prefetch/Amcache", severity="MEDIUM", count=2)
    s.add_history("analyse", "sample.bin", severity="HIGH")
    rows = s.recent_history(10)
    assert len(rows) == 3
    assert rows[0]["title"] == "sample.bin"          # plus récent d'abord
    assert rows[0]["ts"] and rows[0]["ts"][:4].isdigit()
    st = s.history_stats()
    assert st["total"] == 3
    assert st["by_sev"]["HIGH"] == 2 and st["by_sev"]["MEDIUM"] == 1
