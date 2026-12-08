"""Règle YARA production-grade (meta + garde) et scan avec règles fournies."""
import base64

from syndrakon.defense.malware import combine_rules, scan, scan_detail, yargen


def test_yargen_production_quality():
    pe = b"MZ" + b"\x00" * 60 + b"CreateRemoteThread\x00EvilLoader_v3\x00"
    r = yargen(pe, "my sample.exe")
    assert r.name == "my_sample_exe"                       # identifiant YARA sanitisé
    assert "meta:" in r.text and "hash =" in r.text and "generator =" in r.text
    assert "uint16(0) == 0x5A4D" in r.text                 # garde PE
    assert "ascii wide" in r.text
    assert r.meta["sha256"] and r.meta["sample_type"] == "pe"
    assert "my_sample_exe" in scan(pe, r.text)


def test_scan_detail_builtin_matches_and_tags():
    data = b"hello EVILMARKER world payload"
    rule = 'rule R : alpha beta { strings: $a="EVILMARKER" condition: $a }'
    res = scan_detail(data, rule)
    assert res["matches"] and res["matches"][0]["rule"] == "R"
    assert "alpha" in res["matches"][0]["tags"]
    assert res["matches"][0]["strings"] == ["$a"]


def test_scan_no_match():
    res = scan_detail(b"clean data", 'rule X { strings: $a="NOPE" condition: $a }')
    assert res["matches"] == []


def test_combine_rules():
    txt = combine_rules(['rule A { condition: true }', '', 'rule B { condition: true }'])
    assert "rule A" in txt and "rule B" in txt


def test_yara_scan_endpoint():
    from fastapi.testclient import TestClient

    from syndrakon.api import app
    c = TestClient(app)
    data = base64.b64encode(b"has SECRETTOKEN inside").decode()
    rb = base64.b64encode(b'rule Hit { strings: $a="SECRETTOKEN" condition: $a }').decode()
    j = c.post("/api/malware/yara-scan",
               json={"data_b64": data, "rules_b64": [rb]}).json()
    assert j["matches"][0]["rule"] == "Hit" and j["rule_files"] == 1
    assert c.post("/api/malware/yara-scan", json={"data_b64": data}).status_code == 400
