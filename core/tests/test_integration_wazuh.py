"""Connecteur Wazuh : analyse des réponses indexer + mapping SYNDRAKON."""
import os

os.environ["SYNDRAKON_DB"] = ":memory:"

from syndrakon.integrations import wazuh  # noqa: E402

# Échantillons conformes au schéma ECS Wazuh 4.8+ (indexer).
_VULN_RESP = {"hits": {"hits": [
    {"_source": {"vulnerability": {"id": "CVE-2024-3094", "severity": "Critical",
                                   "score": {"base": 10.0}},
                 "package": {"name": "xz-utils", "version": "5.6.0"},
                 "agent": {"id": "001", "name": "SRV-APP-02"}}},
    {"_source": {"vulnerability": {"id": "CVE-2023-1234", "severity": "Medium"},
                 "package": {"name": "python3-pip", "version": "22.0"},
                 "agent": {"name": "WIN-FIN-07"}}},
    {"_source": {"package": {"name": "noise"}}},   # sans CVE -> ignoré
]}}

_ALERT_RESP = {"hits": {"hits": [
    {"_source": {"rule": {"description": "SSH brute force", "level": 10,
                          "mitre": {"id": ["T1110"]}},
                 "agent": {"name": "SRV-APP-02"}, "timestamp": "2026-01-10T09:16:02Z"}},
    {"_source": {"rule": {"description": "PowerShell encodé", "level": 12,
                          "mitre": {"id": "T1059.001"}},   # id sous forme str
                 "agent": {"name": "WIN-FIN-07"}}},
]}}


def test_parse_vulnerabilities():
    v = wazuh.parse_vulnerabilities(_VULN_RESP)
    assert len(v) == 3
    assert v[0]["cve"] == "CVE-2024-3094" and v[0]["severity"] == "critical"
    assert v[0]["cvss"] == 10.0 and v[0]["agent"] == "SRV-APP-02"


def test_vulns_to_findings_maps_severity_and_skips_without_cve():
    f = wazuh.vulns_to_findings(wazuh.parse_vulnerabilities(_VULN_RESP))
    assert len(f) == 2                               # la ligne sans CVE est écartée
    assert f[0].severity.name == "CRITICAL" and f[0].cvss == 10.0
    assert f[0].cwe == "CVE-2024-3094" and f[0].source == "SENTINEL"
    assert f[1].severity.name == "MEDIUM"


def test_parse_alerts_and_mitre_coverage():
    a = wazuh.parse_alerts(_ALERT_RESP)
    assert len(a) == 2 and a[0]["mitre"] == ["T1110"]
    assert a[1]["mitre"] == ["T1059.001"]            # str normalisé en liste
    cov = wazuh.mitre_coverage(a)
    techs = {c["technique"] for c in cov}
    assert techs == {"T1110", "T1059.001"}


def test_config_roundtrip(tmp_path, monkeypatch):
    import importlib
    monkeypatch.setenv("SYNDRAKON_INTEGRATIONS", str(tmp_path / "integ.json"))
    importlib.reload(wazuh)
    wazuh.save_config({"api_url": "https://w:55000", "user": "wazuh",
                       "password": "secret", "indexer_url": "https://w:9200",
                       "indexer_user": "admin", "indexer_password": "adminpass"})
    pub = wazuh.public_config()
    assert pub["configured"] and pub["api_url"] == "https://w:55000"
    assert pub["indexer_user"] == "admin"
    assert "password" not in pub and "indexer_password" not in pub   # jamais exposés
    cli = wazuh.WazuhClient.from_config()
    assert cli and cli.password == "secret"
    assert cli.indexer_user == "admin" and cli.indexer_password == "adminpass"


def test_indexer_creds_fall_back_to_api_creds():
    cli = wazuh.WazuhClient("https://w:55000", "wazuh", "secret",
                            indexer_url="https://w:9200")
    assert cli.indexer_user == "wazuh" and cli.indexer_password == "secret"
