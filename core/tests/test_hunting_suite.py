"""Threat-hunting suite (BTL2 20-27): beacon, logs, exec, system, sigma, C2."""
from syndrakon.adapters.base import Severity
from syndrakon.defense import Event, EventStore, Hunt
from syndrakon.defense.hunting import (
    analyze_auth_log,
    analyze_beacons,
    hunt_at_scale,
    hunt_empire,
    hunt_execution,
    hunt_linux,
    hunt_sigma,
    hunt_windows,
)


# --- 25. beacon detection (RITA) -------------------------------------------
def test_beacon_detects_regular_callback():
    # perfectly regular 60s callbacks → beacon; irregular browsing → not
    beacon = [{"src": "10.0.0.5", "dst": "c2.evil", "ts": t * 60, "bytes": 512}
              for t in range(10)]
    noise = [{"src": "10.0.0.5", "dst": "cdn.ok", "ts": t, "bytes": b}
             for t, b in [(0, 100), (3, 9000), (50, 200), (400, 40000), (405, 1200)]]
    res = analyze_beacons(beacon + noise)
    top = res[0]
    assert top.dst == "c2.evil" and top.is_beacon and top.interval_s == 60
    assert all(not r.is_beacon for r in res if r.dst == "cdn.ok")


# --- 23. Linux log analysis ------------------------------------------------
def test_auth_log_bruteforce_then_success():
    log = "\n".join(
        ["Failed password for admin from 203.0.113.9 port 2222 ssh2"] * 6
        + ["Accepted password for admin from 203.0.113.9 port 2222 ssh2"])
    findings = analyze_auth_log(log)
    assert any(f.severity is Severity.CRITICAL and "après" in f.title for f in findings)
    assert any("Bruteforce" in f.title for f in findings)


# --- 20. program execution -------------------------------------------------
def test_execution_hunt_masquerade_and_tempdir():
    events = [
        {"image": "C:/Users/x/AppData/Local/Temp/svchost.exe"},
        {"image": "C:/Windows/System32/svchost.exe"},
    ]
    f = hunt_execution(events)
    assert any(x.technique == "T1036.005" for x in f)      # masquerade
    assert any(x.technique == "T1204" for x in f)          # temp dir


# --- 21/22. system hunts ---------------------------------------------------
def test_system_hunts_win_and_linux():
    win = hunt_windows([{"type": "registry", "key": "HKLM\\...\\CurrentVersion\\Run\\x"}])
    assert win and win[0].technique == "T1547.001"
    lin = hunt_linux([{"type": "file", "path": "/home/u/.ssh/authorized_keys"}])
    assert lin and lin[0].technique == "T1098.004"


# --- 24. Chainsaw (Sigma over events) --------------------------------------
def test_sigma_hunt_over_events():
    rule = ("title: Pivot tool\nlevel: critical\nlogsource:\n  service: edr\n"
            "detection:\n  selection:\n    process: chisel\n  condition: selection\n"
            "tags:\n  - attack.t1572\n")
    events = [Event("edr", {"process": "chisel"}), Event("edr", {"process": "bash"})]
    alerts = hunt_sigma(events, rule)
    assert len(alerts) == 1 and alerts[0].technique == "T1572"


# --- 26/27. Empire C2 + hunt at scale --------------------------------------
def test_empire_c2_and_scale():
    events = [{"host": "web01", "url": "https://x/admin/get.php", "user_agent": "empire"}]
    f = hunt_empire(events)
    assert any(x.technique == "T1071.001" for x in f)

    s1, s2 = EventStore(), EventStore()
    s1.ingest(Event("edr", {"process": "chisel", "host": "web01"}))
    s2.ingest(Event("edr", {"process": "bash"}))
    hits = hunt_at_scale({"web01": s1, "web02": s2},
                         Hunt("pivot", "T1572", source="edr", filters={"process": "chisel"}))
    assert "web01" in hits and "web02" not in hits
