"""BTL1 modules (email auth, forensics, CTI) + white-label branding + HTML report."""
from datetime import UTC, datetime

from syndrakon.adapters.base import Finding, Severity
from syndrakon.branding import Brand, load_brand
from syndrakon.defense import (
    IOC,
    HashSet,
    IOCType,
    analyze_headers,
    build_timeline,
    extract_from_report,
    prioritize,
    to_stix,
    triage_files,
)
from syndrakon.graph.attack_surface import AttackSurfaceGraph
from syndrakon.safety.scope import Scope


# --- BTL1: email authentication --------------------------------------------
def test_email_auth_flags_spoofing_and_failures():
    raw = ("From: Bank Support <noreply@evil-login.test>\r\n"
           "Reply-To: attacker@other.test\r\n"
           "Authentication-Results: mx.test; spf=fail; dkim=none; dmarc=fail\r\n"
           "Received: from a\r\nReceived: from b\r\nSubject: verify\r\n\r\nbody")
    rep = analyze_headers(raw)
    assert rep.spf == "fail" and rep.dmarc == "fail"
    assert any("Reply-To" in s for s in rep.signals)
    assert rep.severity >= Severity.HIGH and rep.hops == 2


# --- BTL1: digital forensics -----------------------------------------------
def test_forensics_timeline_and_triage():
    t = datetime(2026, 1, 1, tzinfo=UTC)
    records = [{"path": "/x", "mtime": t, "crtime": t}]
    tl = build_timeline(records)
    assert len(tl) == 2 and tl[0].ts == t

    hs = HashSet(known_bad={"deadbeef"})
    flags = triage_files(
        [{"path": "C:/Users/x/AppData/Local/Temp/inv.pdf.exe", "sha256": "deadbeef"}], hs)
    assert flags and "double extension" in flags[0].reasons
    assert flags[0].hash_verdict == "malicious"


# --- BTL1: threat intelligence ---------------------------------------------
def test_cti_extract_pyramid_and_stix():
    report = ("C2 at hxxp://evil[.]test/panel from 203.0.113.9, "
              "hash d41d8cd98f00b204e9800998ecf8427e")
    iocs = extract_from_report(report)
    kinds = {i.type for i in iocs}
    assert IOCType.IP in kinds and IOCType.DOMAIN in kinds and IOCType.HASH in kinds
    # pyramid: domain hurts more than a hash
    ranked = prioritize(iocs)
    assert ranked[0]["rank"] >= ranked[-1]["rank"]
    bundle = to_stix([IOC(IOCType.IP, "203.0.113.9")]).to_dict()
    assert bundle["type"] == "bundle" and bundle["objects"][0]["type"] == "indicator"


# --- white-label -----------------------------------------------------------
def test_branding_defaults_and_override(tmp_path):
    b = load_brand("missing.yaml")
    assert b.product_name == "SYNDRAKON" and "--sdk-cyan" in b.to_css()

    cfg = tmp_path / "branding.yaml"
    cfg.write_text("product_name: ACME RedShield\ncolors:\n  cyan: '#00E5FF'\n")
    b2 = load_brand(cfg)
    assert b2.product_name == "ACME RedShield"
    assert b2.colors["cyan"] == "#00E5FF" and "#00E5FF" in b2.to_css()
    assert b2.colors["violet"] == "#8B5CF6"      # untouched default preserved


def test_html_report_is_branded():
    from syndrakon import reporting
    g = AttackSurfaceGraph()
    g.add_finding(Finding("Injection SQL → RCE", Severity.CRITICAL, "api.x", "TALON"))
    html = reporting.to_html(g, Scope("ENG-1", allow=["x"]),
                             brand=Brand(product_name="ACME RedShield"))
    assert "ACME RedShield" in html and "<!DOCTYPE html>" in html
    assert "T1190" in html and "--sdk-plasma" in html
