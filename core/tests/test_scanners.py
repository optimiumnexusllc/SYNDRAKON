"""Vulnerability scanners (32-36): graceful-unavailable + real output parsing."""
import json

from syndrakon.adapters.base import Severity
from syndrakon.defense.scanners import (
    NiktoScanner,
    NmapScanner,
    NseScanner,
    OpenVasScanner,
    WpscanScanner,
    get_scanner,
)


def test_scanner_unavailable_is_graceful():
    # a binary that is not installed in CI → no fabricated results
    res = WpscanScanner().scan("https://blog.example")
    assert res.available is False and res.findings == [] and "non installé" in res.note


def test_nmap_xml_parsing():
    xml = """<nmaprun><host><address addr="10.0.0.5"/>
      <ports><port protocol="tcp" portid="443"><state state="open"/>
      <service name="https" product="nginx" version="1.25"/></port></ports>
      </host></nmaprun>"""
    findings = NmapScanner().parse(xml, "10.0.0.5")
    assert findings and findings[0].target == "10.0.0.5:443"
    assert "https" in findings[0].title and findings[0].severity is Severity.INFO


def test_nse_filters_script_findings():
    xml = """<nmaprun><host><address addr="10.0.0.5"/>
      <ports><port protocol="tcp" portid="80"><state state="open"/>
      <service name="http"/>
      <script id="http-sql-injection" output="VULNERABLE: SQL injection"/>
      </port></ports></host></nmaprun>"""
    findings = NseScanner().parse(xml, "10.0.0.5")
    assert len(findings) == 1 and findings[0].severity is Severity.HIGH
    assert findings[0].source == "NSE"


def test_nikto_json_parsing():
    out = json.dumps({"host": "app.example", "vulnerabilities": [
        {"msg": "X-Frame-Options header missing", "url": "/", "method": "GET", "OSVDB": "0"}]})
    findings = NiktoScanner().parse(out, "app.example")
    assert findings and "X-Frame-Options" in findings[0].title


def test_wpscan_json_parsing():
    out = json.dumps({"plugins": {"contact-form": {"vulnerabilities": [
        {"title": "Contact Form <1.2 SQLi", "fixed_in": "1.2"}]}}})
    findings = WpscanScanner().parse(out, "https://blog.example")
    assert findings and "SQLi" in findings[0].title and findings[0].severity is Severity.HIGH


def test_openvas_xml_parsing():
    xml = """<report><result><name>OpenSSL CCS Injection</name><threat>High</threat>
      <severity>7.5</severity><host>10.0.0.9</host>
      <description>vulnerable</description></result></report>"""
    findings = OpenVasScanner().parse(xml, "10.0.0.9")
    assert findings and findings[0].severity is Severity.HIGH and findings[0].cvss == 7.5


def test_registry_builds_all_five():
    for n in ("nmap", "openvas", "nikto", "wpscan", "nse"):
        assert get_scanner(n).name == n
