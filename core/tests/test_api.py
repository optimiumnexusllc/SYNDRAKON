"""Full REST API — status, engagements/findings/report, defense, scanners, malware, hunting."""
import base64
import os

os.environ["SYNDRAKON_DB"] = ":memory:"   # before importing the app

from fastapi.testclient import TestClient  # noqa: E402

from syndrakon.adapters.base import Finding, FindingStatus, Severity  # noqa: E402
from syndrakon.api import app, store  # noqa: E402
from syndrakon.safety.scope import Scope  # noqa: E402

client = TestClient(app)


def _seed():
    store.save_engagement(Scope("ENG-API", allow=["acme.test"], deny=[]))
    store.save_finding("ENG-API", Finding("Injection SQL → RCE", Severity.CRITICAL,
                                          "api.x/v2", "TALON",
                                          status=FindingStatus.VALIDATED, cvss=9.8))


def test_status_and_branding():
    assert client.get("/api/status").json()["engagement"]
    assert client.get("/api/branding").json()["product_name"] == "SYNDRAKON"
    assert "--sdk-cyan" in client.get("/branding.css").text


def test_engagements_findings_and_report():
    _seed()
    engs = client.get("/api/engagements").json()
    assert any(e["id"] == "ENG-API" for e in engs)
    fs = client.get("/api/engagements/ENG-API/findings").json()
    assert fs and fs[0]["severity"] == "critical" and fs[0]["technique"] == "T1190"
    sarif = client.get("/api/engagements/ENG-API/report?format=sarif").json()
    assert sarif["version"] == "2.1.0"
    html = client.get("/api/engagements/ENG-API/report?format=html")
    assert "text/html" in html.headers["content-type"] and "SYNDRAKON" in html.text


def test_tools_scanners_defense():
    assert len(client.get("/api/tools").json()) >= 1
    scan = client.get("/api/scanners").json()
    assert {s["name"] for s in scan} >= {"nmap", "nikto", "wpscan"}
    assert "T1190" in client.get("/api/defense").json()["attack_coverage"]


def test_hunting_beacons_endpoint():
    conns = [{"src": "10.0.0.5", "dst": "c2.evil", "ts": t * 60, "bytes": 256}
             for t in range(8)]
    res = client.post("/api/hunting/beacons", json={"connections": conns}).json()
    assert res and res[0]["is_beacon"]


def test_siem_search_endpoint():
    body = {"events": [{"source": "web", "url": "/admin"}, {"source": "web", "url": "/home"}],
            "query": "source=web url=admin"}
    res = client.post("/api/siem/search", json=body).json()
    assert res["count"] == 1


def test_malware_analyze_endpoint():
    pdf = b"%PDF-1.7\n<</OpenAction<</JS (x)/S/JavaScript>>>>\n%%EOF"
    res = client.post("/api/malware/analyze",
                      json={"data_b64": base64.b64encode(pdf).decode()}).json()
    assert res["type"] == "pdf" and "JavaScript" in res["pdf"]["suspicious"]


def test_history_records_analyses_and_feeds_overview():
    import base64 as _b64
    before = client.get("/api/history").json()["total"]
    # une analyse malware doit être journalisée
    data = _b64.b64encode(b"MZ\x90\x00powershell -enc ABCD").decode()
    client.post("/api/malware/analyze", json={"data_b64": data, "filename": "x.bin"})
    # une détection de balises C2 doit être journalisée
    conns = [{"src": "10.0.0.5", "dst": "c2.evil", "ts": t * 60, "bytes": 256}
             for t in range(8)]
    client.post("/api/hunting/beacons", json={"connections": conns})
    hist = client.get("/api/history").json()
    assert hist["total"] >= before + 2
    kinds = {i["kind"] for i in hist["items"]}
    assert "analyse" in kinds and "chasse" in kinds
    # la vue d'ensemble reflète l'historique
    ov = client.get("/api/overview").json()
    assert ov["kpis"]["analyses"] >= before + 2
    assert any("ts" in a for a in ov["activity"])
