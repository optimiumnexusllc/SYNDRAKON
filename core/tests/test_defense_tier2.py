"""Tier-2 defensive tests: vuln management, Sigma round-trip, hunting, malware triage."""
from syndrakon.adapters.base import Finding, FindingStatus, Severity
from syndrakon.defense import (
    DetectionEngine,
    Event,
    EventStore,
    Hunt,
    VulnerabilityManager,
    VulnState,
    detection_to_sigma,
    dump_sigma_yaml,
    load_sigma_yaml,
    run_hunt,
    triage,
)


def test_vulnmgmt_priority_and_sla():
    vm = VulnerabilityManager()
    crit = vm.ingest(Finding("RCE", Severity.CRITICAL, "api.x", "DRAKE",
                             status=FindingStatus.VALIDATED,
                             corroborated_by=["WRAITH"])).finding
    vm.ingest(Finding("Missing header", Severity.LOW, "x", "AUGUR"))
    backlog = vm.backlog()
    assert backlog[0].finding.id == crit.id          # critical+validated+corroborated first
    assert backlog[0].priority > backlog[1].priority
    vm.transition(crit.id, VulnState.VERIFIED)
    assert all(v.finding.id != crit.id for v in vm.backlog())  # verified leaves backlog


def test_sigma_roundtrip_and_load_runs_in_engine():
    rule = """
title: Cloud metadata access
level: high
logsource:
  service: proxy
detection:
  selection:
    url: 169.254.169.254
  condition: selection
tags:
  - attack.t1552.005
"""
    dets = load_sigma_yaml(rule)
    assert dets[0].technique == "T1552.005" and dets[0].source == "proxy"
    # round-trip back to Sigma keeps the technique tag
    out = detection_to_sigma(dets[0])
    assert out["tags"] == ["attack.t1552.005"]
    assert "title:" in dump_sigma_yaml(dets)
    # a loaded rule actually fires in the engine
    store = EventStore()
    store.ingest(Event("proxy", {"url": "http://169.254.169.254/latest/meta-data/"}))
    alerts = DetectionEngine(dets).run(store.query())
    assert len(alerts) == 1 and alerts[0].technique == "T1552.005"


def test_hunt_finds_matching_events():
    store = EventStore()
    store.ingest(Event("edr", {"process": "chisel", "host": "web01"}))
    store.ingest(Event("edr", {"process": "bash", "host": "web01"}))
    res = run_hunt(store, Hunt("pivot", "T1572", source="edr", filters={"process": "chisel"}))
    assert res.found and len(res.matches) == 1


def test_malware_triage_extracts_iocs_and_caps():
    sample = b"MZ....WriteProcessMemory....http://evil.example/beacon 10.0.0.5 junk"
    rep = triage(sample)
    assert rep.sha256 and rep.md5
    assert "WriteProcessMemory" in rep.capabilities
    assert "http://evil.example/beacon" in rep.iocs["url"]
    assert "10.0.0.5" in rep.iocs["ip"]
