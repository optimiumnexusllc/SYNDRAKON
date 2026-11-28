"""Attack-path analysis: entry → crown jewel routing, ranking, weakest link."""
from syndrakon.adapters.base import Asset, Severity
from syndrakon.analysis import AttackPathAnalyzer
from syndrakon.graph.attack_surface import AttackSurfaceGraph


def _graph():
    g = AttackSurfaceGraph()
    dmz = g.add_asset(Asset("host", "web.acme", attrs={"entry": True}))
    app = g.add_asset(Asset("host", "app.acme"))
    db = g.add_asset(Asset("host", "db.acme", attrs={"crown_jewel": True}))
    jump = g.add_asset(Asset("host", "jump.acme"))
    # two routes to the DB: a direct high-severity chain and a longer one
    g.add_access(dmz, app, severity=Severity.CRITICAL)
    g.add_access(app, db, severity=Severity.HIGH)
    g.add_access(dmz, jump, severity=Severity.LOW)
    g.add_access(jump, db, severity=Severity.MEDIUM)
    return g, dmz, db


def test_paths_found_and_ranked():
    g, dmz, db = _graph()
    paths = AttackPathAnalyzer(g).paths()
    assert len(paths) == 2
    # all start at the entry and end at the crown jewel
    assert all(p.nodes[0] == dmz and p.nodes[-1] == db for p in paths)
    # the critical/high chain outranks the low/medium one
    assert paths[0].risk > paths[1].risk
    assert paths[0].hops == 2


def test_weakest_link_and_summary():
    g, _, _ = _graph()
    top = AttackPathAnalyzer(g).paths()[0]
    assert top.weakest_link is Severity.HIGH          # the easier-to-break step on the top route
    s = AttackPathAnalyzer(g).summary()
    assert s["paths"] == 2 and len(s["reachable_jewels"]) == 1
    assert s["top"][0]["route"][0] == "web.acme"


def test_no_jewel_no_paths():
    g = AttackSurfaceGraph()
    g.add_asset(Asset("host", "lonely.acme", attrs={"entry": True}))
    assert AttackPathAnalyzer(g).paths() == []
