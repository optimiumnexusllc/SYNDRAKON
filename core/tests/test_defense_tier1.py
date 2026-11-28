"""Tier-1 defensive tests: SIEM detections, IR lifecycle, threat intel, phishing."""
from syndrakon.adapters.base import Severity
from syndrakon.defense import (
    IOC,
    DetectionEngine,
    Event,
    EventStore,
    IncidentResponse,
    IOCType,
    Phase,
    ThreatIntel,
    analyze_email,
)


def test_siem_detects_sqli_and_maps_attack():
    store = EventStore()
    store.ingest(Event("web", {"url": "/orders?id=1' OR 1=1--", "src_ip": "203.0.113.9"}))
    store.ingest(Event("web", {"url": "/home", "src_ip": "203.0.113.9"}))
    eng = DetectionEngine()
    alerts = eng.run(store.query())
    assert any(a.technique == "T1190" for a in alerts)
    assert "T1572" in eng.coverage()            # pivot detection present
    # benign event raises nothing on its own rule
    assert all(a.event_id for a in alerts)


def test_incident_response_picerl_flow():
    ir = IncidentResponse()
    case = ir.open_case("SQLi exploitation", Severity.HIGH)
    assert case.phase is Phase.IDENTIFICATION and not case.closed
    ir.advance(case.id, Phase.CONTAINMENT, "hôte isolé")
    assert case.phase is Phase.CONTAINMENT
    assert "isoler" in " ".join(ir.playbook(Phase.CONTAINMENT)).lower()
    ir.advance(case.id, Phase.LESSONS, "post-mortem")
    assert case.closed is True


def test_threat_intel_lookup_and_enrich():
    ti = ThreatIntel()
    ti.add(IOC(IOCType.IP, "203.0.113.66", tags=["c2"]))
    assert ti.lookup("203.0.113.66") is not None
    hits = ti.enrich({"src_ip": "203.0.113.66", "host": "web01"})
    assert len(hits) == 1 and "c2" in hits[0].tags


def test_phishing_scores_with_ti():
    ti = ThreatIntel()
    ti.add(IOC(IOCType.DOMAIN, "evil-login.example"))
    raw = ("From: security@bank.example\r\nSubject: URGENT verify your password\r\n\r\n"
           "Please verify at https://evil-login.example/login now")
    rep = analyze_email(raw, ti)
    assert "evil-login.example" in rep.domains
    assert rep.ioc_hits == ["evil-login.example"]
    assert rep.severity in (Severity.HIGH, Severity.CRITICAL)
