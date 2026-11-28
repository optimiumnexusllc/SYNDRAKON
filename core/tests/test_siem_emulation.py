"""Advanced SIEM (28-29) + emulation/C2 (30-31)."""
from syndrakon.defense import (
    CalderaEmulator,
    Event,
    EventStore,
    HuntingApp,
    SearchApp,
    builtin_plan,
    detect_c2,
)


def test_search_app_query_and_stats():
    store = EventStore()
    for ip in ("1.1.1.1", "1.1.1.1", "2.2.2.2"):
        store.ingest(Event("web", {"src_ip": ip, "url": "/login"}))
    store.ingest(Event("web", {"src_ip": "1.1.1.1", "url": "/admin"}))
    app = SearchApp(store)
    assert len(app.search("source=web url=admin")) == 1
    top = app.top("src_ip")
    assert top[0] == ("1.1.1.1", 3)
    assert "src_ip" in app.report("src_ip")


def test_hunting_app_runs_library():
    store = EventStore()
    store.ingest(Event("edr", {"process": "chisel"}))
    hits = HuntingApp().run_all(store)
    assert any("pivot" in k.lower() or "tunnel" in k.lower() for k in hits)


def test_caldera_emulation_validates_detection():
    res = CalderaEmulator().run(builtin_plan())
    # built-in detections cover the baseline plan's techniques
    assert "T1190" in res.detected and "T1572" in res.detected
    assert set(res.executed) >= {"T1190", "T1552.005", "T1572", "T1595"}
    assert res.alerts >= len(res.detected)


def test_c2_detection_combines_beacon_and_empire():
    conns = [{"src": "10.0.0.5", "dst": "c2.evil", "ts": t * 30, "bytes": 256}
             for t in range(8)]
    http = [{"host": "web01", "url": "/admin/get.php", "user_agent": "empire"}]
    verdict = detect_c2(conns, http)
    assert verdict["verdict"] == "c2_suspected"
    assert verdict["beacons"] and verdict["empire"]
